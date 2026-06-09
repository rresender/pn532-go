package pn532

import (
	"bytes"
	"fmt"
	"time"

	"github.com/rresender/pn532-go/pkg/transport"
)

type Device struct {
	transport transport.Transport
	timeout   time.Duration
}

var wakeUpFrame = []byte{0x55, 0x55, 0x00, 0x00, 0x00}

func New(transport transport.Transport) *Device {
	return &Device{
		transport: transport,
		timeout:   2 * time.Second,
	}
}

func (d *Device) Close() error {
	return d.transport.Close()
}

func (d *Device) Init() error {
	if err := d.WakeUp(); err != nil {
		return err
	}

	frame, err := d.SendCommand(CommandSAMConfiguration, 0x01, 0x14, 0x01)
	if err != nil {
		return err
	}

	_, err = ResponsePayload(frame, CommandSAMConfiguration)
	if err != nil {
		return err
	}

	return d.SetPassiveActivationRetries(0xff)
}

func (d *Device) WakeUp() error {
	if err := d.transport.Write(wakeUpFrame); err != nil {
		return err
	}
	time.Sleep(100 * time.Millisecond)
	return nil
}

func (d *Device) FirmwareVersion() (FirmwareVersion, error) {
	frame, err := d.SendCommand(CommandGetFirmwareVersion)
	if err != nil {
		return FirmwareVersion{}, err
	}

	payload, err := ResponsePayload(frame, CommandGetFirmwareVersion)
	if err != nil {
		return FirmwareVersion{}, err
	}

	return ParseFirmwareVersionResponse(payload)
}

func (d *Device) SetPassiveActivationRetries(maxRetries byte) error {
	frame, err := d.SendCommand(CommandRFConfiguration, 0x05, 0xff, 0x01, maxRetries)
	if err != nil {
		return err
	}

	_, err = ResponsePayload(frame, CommandRFConfiguration)
	return err
}

func (d *Device) Scan() ([]Target, error) {
	previousTimeout := d.timeout
	d.timeout = 10 * time.Second
	defer func() {
		d.timeout = previousTimeout
	}()

	frame, err := d.SendCommand(CommandInListPassiveTarget, 0x01, 0x00)
	if err != nil {
		return nil, err
	}

	payload, err := ResponsePayload(frame, CommandInListPassiveTarget)
	if err != nil {
		return nil, err
	}

	return ParseInListPassiveTargetResponse(payload)
}

func (d *Device) SendCommand(command byte, payload ...byte) (Frame, error) {
	if err := d.transport.Write(BuildFrame(command, payload...)); err != nil {
		return Frame{}, err
	}

	deadline := time.Now().Add(d.timeout)
	receivedACK := false
	var buf []byte

	for time.Now().Before(deadline) {
		chunk, err := d.transport.Read()
		if err != nil {
			return Frame{}, err
		}
		if len(chunk) == 0 {
			continue
		}

		buf = append(buf, chunk...)
		if !receivedACK {
			idx := bytes.Index(buf, ackFrame)
			if idx >= 0 {
				receivedACK = true
				buf = append([]byte(nil), buf[idx+len(ackFrame):]...)
			}
			if !receivedACK || len(buf) == 0 {
				continue
			}
		}

		frame, err := parseFirstCompleteFrame(buf)
		if err == nil {
			return frame, nil
		}
		if err != ErrNotEnoughBytes {
			return Frame{}, err
		}
	}

	return Frame{}, fmt.Errorf("timeout waiting for pn532 response")
}

func parseFirstCompleteFrame(buf []byte) (Frame, error) {
	start := bytes.Index(buf, []byte{0x00, 0x00, 0xff})
	if start < 0 {
		return Frame{}, ErrNotEnoughBytes
	}
	return ParseFrame(buf[start:])
}
