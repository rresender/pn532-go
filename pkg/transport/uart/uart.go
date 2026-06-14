package uart

import (
	"fmt"
	"strings"
	"time"

	"go.bug.st/serial"
)

const defaultBaudRate = 115200

type Transport struct {
	port serial.Port
}

func Open(path string) (*Transport, error) {
	return OpenWithBaud(path, defaultBaudRate)
}

func OpenWithBaud(path string, baudRate int) (*Transport, error) {
	mode := &serial.Mode{
		BaudRate: baudRate,
		DataBits: 8,
		Parity:   serial.NoParity,
		StopBits: serial.OneStopBit,
	}

	port, err := serial.Open(path, mode)
	if err != nil {
		return nil, fmt.Errorf("open uart %q: %w%s", path, err, availablePortsHint())
	}

	if err := port.SetReadTimeout(500 * time.Millisecond); err != nil {
		_ = port.Close()
		return nil, fmt.Errorf("set uart read timeout: %w", err)
	}

	return &Transport{port: port}, nil
}

func availablePortsHint() string {
	ports, err := serial.GetPortsList()
	if err != nil || len(ports) == 0 {
		return ""
	}
	return fmt.Sprintf("; available serial ports: %s", strings.Join(ports, ", "))
}

func (t *Transport) Write(data []byte) error {
	if _, err := t.port.Write(data); err != nil {
		return fmt.Errorf("uart write: %w", err)
	}
	return nil
}

func (t *Transport) Read() ([]byte, error) {
	buf := make([]byte, 256)
	n, err := t.port.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("uart read: %w", err)
	}
	return buf[:n], nil
}

func (t *Transport) Close() error {
	return t.port.Close()
}
