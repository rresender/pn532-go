package pn532

const (
	CommandGetFirmwareVersion  byte = 0x02
	CommandSAMConfiguration    byte = 0x14
	CommandRFConfiguration     byte = 0x32
	CommandInListPassiveTarget byte = 0x4a
)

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
