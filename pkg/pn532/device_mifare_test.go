package pn532

import (
	"bytes"
	"testing"
)

func responseFrameFor(data []byte) []byte {
	length := byte(len(data))
	lcs := checksum(length)
	dcs := checksumBytes(data)
	frame := []byte{0x00, 0x00, 0xff, length, lcs}
	frame = append(frame, data...)
	frame = append(frame, dcs, 0x00)
	return frame
}

// TestNestedAuthAttackPattern simulates the core loop of the mfoc attack tool.
//
// The attack exploits two weaknesses in MIFARE Classic:
//  1. Crypto1 is a 48-bit proprietary cipher — its state can be brute-forced.
//  2. When you authenticate a second sector while a Crypto1 session is already
//     open, the card encrypts its nonce (nt2) with the current keystream.
//     An attacker who knows the first key can recover the keystream, decrypt nt2,
//     and use it to dramatically reduce the search space for the second key.
//
// This test simulates the brute-force loop itself (not the crypto math).
// Real mfoc collects ~50-200 encrypted nonces from nested auths and runs
// algebraic attacks — here we just show the command sequence.
//
// Setup:
//   Sector 0 → Key A = FFFFFFFFFFFF  (still factory default — known)
//   Sector 1 → Key A = D3F7D3F7D3F7  (changed — unknown, we want to find it)
func TestNestedAuthAttackPattern(t *testing.T) {
	uid      := []byte{0xde, 0xad, 0xbe, 0xef}
	knownKey := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff} // sector 0 key A (known)

	// Candidates mfoc would try. In reality mfoc derives a small set of candidates
	// from the leaked keystream — it doesn't iterate all 2^48 possibilities blindly.
	candidates := [][]byte{
		{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}, // wrong
		{0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5}, // wrong (common NFC key)
		{0xd3, 0xf7, 0xd3, 0xf7, 0xd3, 0xf7}, // correct (NFC Forum MAD key)
	}

	authOK   := responseFrameFor([]byte{pn532ToHost, CommandInDataExchange + 1, 0x00})
	authFail := responseFrameFor([]byte{pn532ToHost, CommandInDataExchange + 1, 0x27})

	withACK := func(frame []byte) []byte {
		return append(append([]byte(nil), ackFrame...), frame...)
	}

	// Two SendCommands per candidate attempt:
	//   [0] re-auth sector 0 → always OK (session reopen)
	//   [1] nested auth sector 1 with candidate → OK only on the 3rd try
	transport := &fakeTransport{
		reads: [][]byte{
			withACK(authOK),   // attempt 1: sector 0 open       → OK
			withACK(authFail), // attempt 1: sector 1, 000000...  → FAIL 0x27
			withACK(authOK),   // attempt 2: sector 0 reopen      → OK
			withACK(authFail), // attempt 2: sector 1, a0a1a2...  → FAIL 0x27
			withACK(authOK),   // attempt 3: sector 0 reopen      → OK
			withACK(authOK),   // attempt 3: sector 1, d3f7d3...  → SUCCESS
		},
	}
	device := New(transport)

	var foundKey []byte
	for _, candidate := range candidates {
		// Re-auth sector 0 on every iteration to reopen the Crypto1 session.
		// This is the "nested" in nested auth: sector 1 auth happens while
		// the sector 0 session is still active, so the card's nonce is
		// encrypted with the current keystream — leaking information.
		//
		// Sector 0 trailer = block 3  (sector * 4 + 3)
		if err := device.AuthenticateBlock(0x01, 0x03, MifareCommandAuthenticateKeyA, knownKey, uid); err != nil {
			t.Fatalf("known sector auth failed: %v", err)
		}

		// Sector 1 trailer = block 7. Status 0x27 = wrong key, try next candidate.
		if err := device.AuthenticateBlock(0x01, 0x07, MifareCommandAuthenticateKeyA, candidate, uid); err == nil {
			foundKey = candidate
			break
		}
	}

	want := []byte{0xd3, 0xf7, 0xd3, 0xf7, 0xd3, 0xf7}
	if !bytes.Equal(foundKey, want) {
		t.Fatalf("found key = % x, want % x", foundKey, want)
	}

	// 6 commands total: 2 per candidate (re-auth known + probe unknown)
	if got := len(transport.writes); got != 6 {
		t.Fatalf("command count = %d, want 6", got)
	}

	// Every even write must be the sector 0 re-auth with the known key.
	// This is what mfoc does on each iteration to reopen the cipher session.
	wantKnownAuth := BuildFrame(CommandInDataExchange,
		0x01, MifareCommandAuthenticateKeyA, 0x03, // sector 0 trailer
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff,        // known Key A
		0xde, 0xad, 0xbe, 0xef,                    // UID
	)
	for i := 0; i < 6; i += 2 {
		if !bytes.Equal(transport.writes[i], wantKnownAuth) {
			t.Fatalf("write[%d] (known-sector re-auth):\n got  % x\n want % x", i, transport.writes[i], wantKnownAuth)
		}
	}
}

func TestDeviceReadBlockReturnsPayload(t *testing.T) {
	transport := &fakeTransport{
		reads: [][]byte{
			append(append([]byte(nil), ackFrame...), responseFrameFor([]byte{pn532ToHost, CommandInDataExchange + 1, 0x00, 0xde, 0xad, 0xbe, 0xef})...),
		},
	}
	device := New(transport)

	payload, err := device.ReadBlock(0x01, 0x04)
	if err != nil {
		t.Fatalf("ReadBlock() error = %v", err)
	}

	want := []byte{0xde, 0xad, 0xbe, 0xef}
	if !bytes.Equal(payload, want) {
		t.Fatalf("ReadBlock() payload = % x, want % x", payload, want)
	}
}

func TestDeviceWriteBlockRequires16Bytes(t *testing.T) {
	transport := &fakeTransport{}
	device := New(transport)

	if err := device.WriteBlock(0x01, 0x04, []byte{0x01, 0x02, 0x03}); err == nil {
		t.Fatal("WriteBlock() error = nil, want validation error")
	}
}

// TestReadSector demonstrates the full MIFARE Classic sector read flow:
//
//  Sector 1 memory layout:
//   Block 4  — data
//   Block 5  — data
//   Block 6  — data
//   Block 7  — Sector Trailer: [ Key A (6) | Access Bits (4) | Key B (6) ]
//
//  Rules:
//   1. You MUST authenticate against the sector trailer before reading any block in that sector.
//   2. Authentication uses Key A (0x60) or Key B (0x61) stored in the trailer.
//   3. After auth, the PN532 keeps the session open — you can read all blocks in the sector.
//   4. For a different sector you need to authenticate again with that sector's trailer.
func TestReadSector(t *testing.T) {
	uid := []byte{0xde, 0xad, 0xbe, 0xef} // 4-byte UID from the card
	key := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff} // factory default Key A

	// Simulated data in each block (16 bytes each — MIFARE block size).
	block4 := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	block5 := []byte{0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f, 0x20}
	block6 := []byte{0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30}

	// The PN532 always sends ACK (6 bytes) before the actual response frame.
	// authResp: status byte 0x00 means "authentication succeeded".
	authResp := responseFrameFor([]byte{pn532ToHost, CommandInDataExchange + 1, 0x00})

	// readResp: status 0x00 followed by the 16 data bytes of the block.
	readResp := func(data []byte) []byte {
		return responseFrameFor(append([]byte{pn532ToHost, CommandInDataExchange + 1, 0x00}, data...))
	}

	// fakeTransport returns one entry per SendCommand call (ACK + response in one chunk).
	// Order matches the sequence of commands we'll send: auth, read4, read5, read6.
	transport := &fakeTransport{
		reads: [][]byte{
			append(append([]byte(nil), ackFrame...), authResp...),          // 1. auth block 7
			append(append([]byte(nil), ackFrame...), readResp(block4)...),  // 2. read block 4
			append(append([]byte(nil), ackFrame...), readResp(block5)...),  // 3. read block 5
			append(append([]byte(nil), ackFrame...), readResp(block6)...),  // 4. read block 6
		},
	}
	device := New(transport)

	// Step 1: authenticate using the sector trailer (block 7).
	// Key A unlocks read access to data blocks per default access bits.
	if err := device.AuthenticateBlock(0x01, 0x07, MifareCommandAuthenticateKeyA, key, uid); err != nil {
		t.Fatalf("AuthenticateBlock() error = %v", err)
	}

	// Step 2: read the 3 data blocks. No re-auth needed within the same sector.
	gotBlock4, err := device.ReadBlock(0x01, 0x04)
	if err != nil {
		t.Fatalf("ReadBlock(4) error = %v", err)
	}
	gotBlock5, err := device.ReadBlock(0x01, 0x05)
	if err != nil {
		t.Fatalf("ReadBlock(5) error = %v", err)
	}
	gotBlock6, err := device.ReadBlock(0x01, 0x06)
	if err != nil {
		t.Fatalf("ReadBlock(6) error = %v", err)
	}

	if !bytes.Equal(gotBlock4, block4) {
		t.Fatalf("block4 = % x, want % x", gotBlock4, block4)
	}
	if !bytes.Equal(gotBlock5, block5) {
		t.Fatalf("block5 = % x, want % x", gotBlock5, block5)
	}
	if !bytes.Equal(gotBlock6, block6) {
		t.Fatalf("block6 = % x, want % x", gotBlock6, block6)
	}

	// Verify the exact bytes sent to the PN532 — this is what would go over UART to the chip.
	if got, want := len(transport.writes), 4; got != want {
		t.Fatalf("command count = %d, want %d", got, want)
	}

	// Auth frame bytes: [InDataExchange | targetNum | keyType | block | key×6 | uid×4]
	wantAuth := BuildFrame(CommandInDataExchange,
		0x01,                                           // target number (from Scan)
		MifareCommandAuthenticateKeyA,                  // 0x60 = Key A
		0x07,                                           // sector trailer block
		0xff, 0xff, 0xff, 0xff, 0xff, 0xff,            // Key A (factory default)
		0xde, 0xad, 0xbe, 0xef,                        // UID (4 bytes only — MIFARE spec)
	)
	if !bytes.Equal(transport.writes[0], wantAuth) {
		t.Fatalf("auth frame:\n got  % x\n want % x", transport.writes[0], wantAuth)
	}

	// Read frames: [InDataExchange | targetNum | MifareRead | block]
	for i, block := range []byte{0x04, 0x05, 0x06} {
		wantRead := BuildFrame(CommandInDataExchange, 0x01, MifareCommandRead, block)
		if !bytes.Equal(transport.writes[i+1], wantRead) {
			t.Fatalf("read frame[%d]:\n got  % x\n want % x", i, transport.writes[i+1], wantRead)
		}
	}
}

func TestDeviceAuthenticateBlockIncludesUID(t *testing.T) {
	transport := &fakeTransport{
		reads: [][]byte{
			append(append([]byte(nil), ackFrame...), responseFrameFor([]byte{pn532ToHost, CommandInDataExchange + 1, 0x00})...),
		},
	}
	device := New(transport)

	key := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	uid := []byte{0x7b, 0x0e, 0x1b, 0x50}
	if err := device.AuthenticateBlock(0x01, 0x04, MifareCommandAuthenticateKeyA, key, uid); err != nil {
		t.Fatalf("AuthenticateBlock() error = %v", err)
	}

	want := BuildFrame(CommandInDataExchange, 0x01, MifareCommandAuthenticateKeyA, 0x04, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7b, 0x0e, 0x1b, 0x50)
	if len(transport.writes) != 1 {
		t.Fatalf("writes = %d, want 1", len(transport.writes))
	}
	if !bytes.Equal(transport.writes[0], want) {
		t.Fatalf("write = % x, want % x", transport.writes[0], want)
	}
}
