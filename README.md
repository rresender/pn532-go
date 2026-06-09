# pn532-go

NFC toolkit for PN532-based readers, with a reusable Go SDK and a debugging-oriented CLI.

## Current scope

- UART transport for PN532 modules.
- PN532 frame builder and parser.
- ACK handling followed by full response parsing.
- Checksum validation for LEN/LCS and DATA/DCS.
- ISO14443A polling with `InListPassiveTarget`.
- UID extraction.
- One-shot and continuous scan modes.
- Optional JSON output.

## CLI

```sh
go run ./cmd/pn532-go info /dev/ttyUSB0
go run ./cmd/pn532-go scan /dev/ttyUSB0
go run ./cmd/pn532-go scan /dev/ttyUSB0 --json
go run ./cmd/pn532-go scan /dev/ttyUSB0 --watch
```

On macOS, the serial device often looks like `/dev/tty.usbserial-*`.

## SDK

```go
reader, err := nfc.NewUARTReader("/dev/ttyUSB0")
if err != nil {
	panic(err)
}
defer reader.Close()

tags, err := reader.Scan()
if err != nil {
	panic(err)
}
```

## Architecture

```text
transport -> pn532 driver -> nfc SDK -> pn532-go CLI
```

The transport layer exposes a small interface:

```go
type Transport interface {
	Write([]byte) error
	Read() ([]byte, error)
	Close() error
}
```

This keeps the PN532 driver independent from UART and makes later I2C/SPI transports easier to add.
