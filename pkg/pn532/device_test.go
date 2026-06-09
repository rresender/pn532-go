package pn532

import (
	"bytes"
	"testing"
)

type fakeTransport struct {
	writes [][]byte
	reads  [][]byte
}

func (f *fakeTransport) Write(data []byte) error {
	f.writes = append(f.writes, append([]byte(nil), data...))
	return nil
}

func (f *fakeTransport) Read() ([]byte, error) {
	if len(f.reads) == 0 {
		return nil, nil
	}
	next := f.reads[0]
	f.reads = f.reads[1:]
	return next, nil
}

func (f *fakeTransport) Close() error {
	return nil
}

func TestSendCommandParsesResponseAfterACKInSameRead(t *testing.T) {
	response := []byte{0x00, 0x00, 0xff, 0x0c, 0xf4, 0xd5, 0x4b, 0x01, 0x01, 0x04, 0x00, 0x08, 0x04, 0xde, 0xad, 0xbe, 0xef, 0x96, 0x00}
	transport := &fakeTransport{
		reads: [][]byte{append(append([]byte(nil), ackFrame...), response...)},
	}
	device := New(transport)

	frame, err := device.SendCommand(CommandInListPassiveTarget, 0x01, 0x00)
	if err != nil {
		t.Fatalf("SendCommand() error = %v", err)
	}

	payload, err := ResponsePayload(frame, CommandInListPassiveTarget)
	if err != nil {
		t.Fatalf("ResponsePayload() error = %v", err)
	}

	targets, err := ParseInListPassiveTargetResponse(payload)
	if err != nil {
		t.Fatalf("ParseInListPassiveTargetResponse() error = %v", err)
	}
	if got, want := targets[0].UID, []byte{0xde, 0xad, 0xbe, 0xef}; !bytes.Equal(got, want) {
		t.Fatalf("UID = % x, want % x", got, want)
	}
	if len(transport.writes) != 1 {
		t.Fatalf("writes = %d, want 1", len(transport.writes))
	}
}
