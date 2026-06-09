package pn532

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
)

var (
	ErrInvalidFrame    = errors.New("invalid pn532 frame")
	ErrChecksum        = errors.New("invalid pn532 checksum")
	ErrNotEnoughBytes  = errors.New("not enough bytes for pn532 frame")
	ErrUnexpectedFrame = errors.New("unexpected pn532 frame")
)

var ackFrame = []byte{0x00, 0x00, 0xff, 0x00, 0xff, 0x00}

const (
	hostToPN532 = 0xd4
	pn532ToHost = 0xd5
)

type Frame struct {
	Data []byte
}

func BuildFrame(command byte, payload ...byte) []byte {
	data := append([]byte{hostToPN532, command}, payload...)
	length := byte(len(data))
	lcs := checksum(length)
	dcs := checksumBytes(data)

	frame := []byte{0x00, 0x00, 0xff, length, lcs}
	frame = append(frame, data...)
	frame = append(frame, dcs, 0x00)
	return frame
}

func IsACK(data []byte) bool {
	return bytes.Equal(data, ackFrame)
}

func ParseFrame(raw []byte) (Frame, error) {
	if len(raw) < 6 {
		return Frame{}, ErrNotEnoughBytes
	}
	if IsACK(raw) {
		return Frame{}, ErrUnexpectedFrame
	}
	if raw[0] != 0x00 || raw[1] != 0x00 || raw[2] != 0xff {
		return Frame{}, fmt.Errorf("%w: missing preamble/start code", ErrInvalidFrame)
	}

	length := raw[3]
	lcs := raw[4]
	if byte(length+lcs) != 0x00 {
		return Frame{}, fmt.Errorf("%w: LEN/LCS mismatch", ErrChecksum)
	}

	expectedLen := int(7 + length)
	if len(raw) < expectedLen {
		return Frame{}, ErrNotEnoughBytes
	}

	data := raw[5 : 5+length]
	dcs := raw[5+length]
	postamble := raw[6+length]

	if checksumBytes(data) != dcs {
		return Frame{}, fmt.Errorf("%w: DCS mismatch", ErrChecksum)
	}
	if postamble != 0x00 {
		return Frame{}, fmt.Errorf("%w: invalid postamble", ErrInvalidFrame)
	}

	return Frame{Data: append([]byte(nil), data...)}, nil
}

func ResponsePayload(frame Frame, command byte) ([]byte, error) {
	if len(frame.Data) < 2 {
		return nil, fmt.Errorf("%w: response data too short", ErrInvalidFrame)
	}
	if frame.Data[0] != pn532ToHost {
		return nil, fmt.Errorf("%w: unexpected direction byte 0x%s", ErrUnexpectedFrame, hex.EncodeToString(frame.Data[:1]))
	}
	expectedResponseCode := command + 1
	if frame.Data[1] != expectedResponseCode {
		return nil, fmt.Errorf("%w: expected response 0x%02x, got 0x%02x", ErrUnexpectedFrame, expectedResponseCode, frame.Data[1])
	}
	return append([]byte(nil), frame.Data[2:]...), nil
}

func checksum(value byte) byte {
	return ^value + 1
}

func checksumBytes(data []byte) byte {
	var sum byte
	for _, b := range data {
		sum += b
	}
	return checksum(sum)
}
