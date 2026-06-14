package pn532

import "fmt"

const (
	CommandGetFirmwareVersion  byte = 0x02
	CommandSAMConfiguration    byte = 0x14
	CommandRFConfiguration     byte = 0x32
	CommandInListPassiveTarget byte = 0x4a
	CommandInDataExchange      byte = 0x40

	MifareCommandRead             byte = 0x30
	MifareCommandWrite            byte = 0xa0
	MifareCommandAuthenticateKeyA byte = 0x60
	MifareCommandAuthenticateKeyB byte = 0x61
)

const MifareBlockSize = 16

type FirmwareVersion struct {
	IC      byte
	Version byte
	Rev     byte
	Support byte
}

type Target struct {
	Number      byte
	SENSRes     []byte
	SELRes      byte
	UID         []byte
	RawResponse []byte
}

func InListPassiveTargetFrame() []byte {
	return BuildFrame(CommandInListPassiveTarget, 0x01, 0x00)
}

func ParseFirmwareVersionResponse(payload []byte) (FirmwareVersion, error) {
	if len(payload) < 4 {
		return FirmwareVersion{}, ErrNotEnoughBytes
	}
	return FirmwareVersion{
		IC:      payload[0],
		Version: payload[1],
		Rev:     payload[2],
		Support: payload[3],
	}, nil
}

func ParseMifareStatusPayload(payload []byte) ([]byte, error) {
	if len(payload) < 1 {
		return nil, ErrNotEnoughBytes
	}
	if payload[0] != 0x00 {
		return nil, fmt.Errorf("%w: MIFARE exchange failed (status 0x%02x: %s)", ErrUnexpectedFrame, payload[0], mifareStatusText(payload[0]))
	}
	return append([]byte(nil), payload[1:]...), nil
}

func mifareStatusText(status byte) string {
	switch status {
	case 0x27:
		return "authentication failed (wrong key, wrong block, or not a readable MIFARE card)"
	case 0x25:
		return "MIFARE command not supported"
	case 0x29:
		return "MIFARE block not available"
	default:
		return "unknown MIFARE status"
	}
}

func ParseInListPassiveTargetResponse(payload []byte) ([]Target, error) {
	if len(payload) < 1 {
		return nil, ErrNotEnoughBytes
	}
	count := int(payload[0])
	offset := 1

	targets := make([]Target, 0, count)
	for i := 0; i < count; i++ {
		if len(payload[offset:]) < 6 {
			return nil, ErrNotEnoughBytes
		}

		targetNumber := payload[offset]
		sensRes := append([]byte(nil), payload[offset+1:offset+3]...)
		selRes := payload[offset+3]
		uidLen := int(payload[offset+4])
		offset += 5

		if len(payload[offset:]) < uidLen {
			return nil, ErrNotEnoughBytes
		}

		uid := append([]byte(nil), payload[offset:offset+uidLen]...)
		offset += uidLen

		targets = append(targets, Target{
			Number:      targetNumber,
			SENSRes:     sensRes,
			SELRes:      selRes,
			UID:         uid,
			RawResponse: append([]byte(nil), payload...),
		})
	}

	return targets, nil
}
