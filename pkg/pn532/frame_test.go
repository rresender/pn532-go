package pn532

import (
	"bytes"
	"testing"
)

func TestBuildFrame(t *testing.T) {
	got := BuildFrame(CommandInListPassiveTarget, 0x01, 0x00)
	want := []byte{0x00, 0x00, 0xff, 0x04, 0xfc, 0xd4, 0x4a, 0x01, 0x00, 0xe1, 0x00}
	if !bytes.Equal(got, want) {
		t.Fatalf("BuildFrame() = % x, want % x", got, want)
	}
}

func TestParseFrameValidatesChecksum(t *testing.T) {
	raw := []byte{0x00, 0x00, 0xff, 0x0c, 0xf4, 0xd5, 0x4b, 0x01, 0x01, 0x04, 0x00, 0x08, 0x04, 0xde, 0xad, 0xbe, 0xef, 0x96, 0x00}

	frame, err := ParseFrame(raw)
	if err != nil {
		t.Fatalf("ParseFrame() error = %v", err)
	}

	payload, err := ResponsePayload(frame, CommandInListPassiveTarget)
	if err != nil {
		t.Fatalf("ResponsePayload() error = %v", err)
	}

	targets, err := ParseInListPassiveTargetResponse(payload)
	if err != nil {
		t.Fatalf("ParseInListPassiveTargetResponse() error = %v", err)
	}
	if len(targets) != 1 {
		t.Fatalf("len(targets) = %d, want 1", len(targets))
	}
	if got, want := targets[0].UID, []byte{0xde, 0xad, 0xbe, 0xef}; !bytes.Equal(got, want) {
		t.Fatalf("UID = % x, want % x", got, want)
	}
}

func TestParseFrameRejectsBadDCS(t *testing.T) {
	raw := []byte{0x00, 0x00, 0xff, 0x03, 0xfd, 0xd5, 0x4b, 0x00, 0x00, 0x00}

	_, err := ParseFrame(raw)
	if err == nil {
		t.Fatal("ParseFrame() error = nil, want checksum error")
	}
}
