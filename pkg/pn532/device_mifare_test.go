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
