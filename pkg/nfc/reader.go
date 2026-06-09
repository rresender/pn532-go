package nfc

import (
	"encoding/hex"

	"github.com/rresender/pn532-go/pkg/pn532"
	"github.com/rresender/pn532-go/pkg/transport/uart"
)

type Reader struct {
	device *pn532.Device
}

type Tag struct {
	UID    []byte `json:"-"`
	UIDHex string `json:"uid"`
}

type Info struct {
	IC      byte `json:"ic"`
	Version byte `json:"version"`
	Rev     byte `json:"rev"`
	Support byte `json:"support"`
}

func NewUARTReader(path string) (*Reader, error) {
	transport, err := uart.Open(path)
	if err != nil {
		return nil, err
	}
	device := pn532.New(transport)
	if err := device.Init(); err != nil {
		_ = transport.Close()
		return nil, err
	}
	return &Reader{device: device}, nil
}

func (r *Reader) Close() error {
	return r.device.Close()
}

func (r *Reader) Info() (Info, error) {
	version, err := r.device.FirmwareVersion()
	if err != nil {
		return Info{}, err
	}
	return Info{
		IC:      version.IC,
		Version: version.Version,
		Rev:     version.Rev,
		Support: version.Support,
	}, nil
}

func (r *Reader) Scan() ([]Tag, error) {
	targets, err := r.device.Scan()
	if err != nil {
		return nil, err
	}

	tags := make([]Tag, 0, len(targets))
	for _, target := range targets {
		tags = append(tags, Tag{
			UID:    append([]byte(nil), target.UID...),
			UIDHex: hex.EncodeToString(target.UID),
		})
	}
	return tags, nil
}
