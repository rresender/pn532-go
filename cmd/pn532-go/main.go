package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/rresender/pn532-go/pkg/nfc"
	"github.com/rresender/pn532-go/pkg/pn532"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	if len(os.Args) < 3 {
		usage()
		os.Exit(2)
	}

	command := os.Args[1]
	port := os.Args[2]
	jsonOutput := hasArg("--json")
	watch := hasArg("--watch")

	switch command {
	case "info":
		if err := info(port, jsonOutput); err != nil {
			logger.Error("info failed", "err", err)
			os.Exit(1)
		}
	case "scan":
		if err := scan(logger, port, jsonOutput, watch); err != nil {
			logger.Error("scan failed", "err", err)
			os.Exit(1)
		}
	case "auth":
		if err := auth(port, os.Args[3:]); err != nil {
			logger.Error("auth failed", "err", err)
			os.Exit(1)
		}
	case "read":
		if err := readBlock(port, os.Args[3:]); err != nil {
			logger.Error("read failed", "err", err)
			os.Exit(1)
		}
	case "write":
		if err := writeBlock(port, os.Args[3:]); err != nil {
			logger.Error("write failed", "err", err)
			os.Exit(1)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", command)
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: pn532-go <info|scan|auth|read|write> <port> [--json] [--watch]")
	fmt.Fprintln(os.Stderr, "  auth <target> <block> <A|B> <keyHex>")
	fmt.Fprintln(os.Stderr, "  auth <block> <A|B> <keyHex>            # auto-detect first tag")
	fmt.Fprintln(os.Stderr, "  read <target> <block>")
	fmt.Fprintln(os.Stderr, "  read <block>                           # auto-detect first tag")
	fmt.Fprintln(os.Stderr, "  write <target> <block> <dataHex>")
	fmt.Fprintln(os.Stderr, "  write <block> <dataHex>                # auto-detect first tag")
}

func info(port string, jsonOutput bool) error {
	reader, err := nfc.NewUARTReader(port)
	if err != nil {
		return err
	}
	defer reader.Close()

	deviceInfo, err := reader.Info()
	if err != nil {
		return err
	}

	if jsonOutput {
		return json.NewEncoder(os.Stdout).Encode(deviceInfo)
	}

	fmt.Printf("PN532 firmware: IC=0x%02x version=%d.%d support=0x%02x\n", deviceInfo.IC, deviceInfo.Version, deviceInfo.Rev, deviceInfo.Support)
	return nil
}

func scan(logger *slog.Logger, port string, jsonOutput bool, watch bool) error {
	reader, err := nfc.NewUARTReader(port)
	if err != nil {
		return err
	}
	defer reader.Close()

	for {
		tags, err := reader.Scan()
		if err != nil {
			logger.Debug("scan attempt failed", "err", err)
		} else if jsonOutput {
			if err := json.NewEncoder(os.Stdout).Encode(tags); err != nil {
				return err
			}
		} else {
			for _, tag := range tags {
				fmt.Println(tag.UIDHex)
			}
		}

		if !watch {
			return err
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func auth(port string, args []string) error {
	cfg, err := parseMifareAuthArgs(args)
	if err != nil {
		return err
	}

	reader, err := nfc.NewUARTReader(port)
	if err != nil {
		return err
	}
	defer reader.Close()

	tag, err := resolveTarget(reader, cfg.targetNumber, cfg.autoTarget)
	if err != nil {
		return err
	}

	return reader.Authenticate(tag.TargetNumber, cfg.block, cfg.keyType, cfg.key, tag.UID)
}

func readBlock(port string, args []string) error {
	cfg, err := parseMifareReadArgs(args)
	if err != nil {
		return err
	}

	reader, err := nfc.NewUARTReader(port)
	if err != nil {
		return err
	}
	defer reader.Close()

	targetNumber, err := resolveTargetNumber(reader, cfg.targetNumber, cfg.autoTarget)
	if err != nil {
		return err
	}

	data, err := reader.ReadBlock(targetNumber, cfg.block)
	if err != nil {
		return err
	}

	fmt.Printf("%x\n", data)
	return nil
}

func writeBlock(port string, args []string) error {
	cfg, err := parseMifareWriteArgs(args)
	if err != nil {
		return err
	}

	reader, err := nfc.NewUARTReader(port)
	if err != nil {
		return err
	}
	defer reader.Close()

	targetNumber, err := resolveTargetNumber(reader, cfg.targetNumber, cfg.autoTarget)
	if err != nil {
		return err
	}

	return reader.WriteBlock(targetNumber, cfg.block, cfg.data)
}

type mifareAuthArgs struct {
	targetNumber byte
	block        byte
	keyType      byte
	key          []byte
	autoTarget   bool
}

type mifareReadArgs struct {
	targetNumber byte
	block        byte
	autoTarget   bool
}

type mifareWriteArgs struct {
	targetNumber byte
	block        byte
	data         []byte
	autoTarget   bool
}

func parseMifareAuthArgs(args []string) (mifareAuthArgs, error) {
	if len(args) == 3 {
		block, err := parseByte(args[0])
		if err != nil {
			return mifareAuthArgs{}, err
		}
		keyType := byte('A')
		switch args[1] {
		case "A":
			keyType = pn532.MifareCommandAuthenticateKeyA
		case "B":
			keyType = pn532.MifareCommandAuthenticateKeyB
		default:
			return mifareAuthArgs{}, fmt.Errorf("key type must be A or B")
		}
		key, err := parseHex(args[2], 6)
		if err != nil {
			return mifareAuthArgs{}, err
		}
		return mifareAuthArgs{block: block, keyType: keyType, key: key, autoTarget: true}, nil
	}

	if len(args) != 4 {
		return mifareAuthArgs{}, fmt.Errorf("usage: auth <target> <block> <A|B> <keyHex> or auth <block> <A|B> <keyHex>")
	}

	targetNumber, err := parseByte(args[0])
	if err != nil {
		return mifareAuthArgs{}, err
	}

	block, err := parseByte(args[1])
	if err != nil {
		return mifareAuthArgs{}, err
	}

	keyType := byte('A')
	switch args[2] {
	case "A":
		keyType = pn532.MifareCommandAuthenticateKeyA
	case "B":
		keyType = pn532.MifareCommandAuthenticateKeyB
	default:
		return mifareAuthArgs{}, fmt.Errorf("key type must be A or B")
	}

	key, err := parseHex(args[3], 6)
	if err != nil {
		return mifareAuthArgs{}, err
	}

	return mifareAuthArgs{targetNumber: targetNumber, block: block, keyType: keyType, key: key}, nil
}

func parseMifareReadArgs(args []string) (mifareReadArgs, error) {
	if len(args) == 1 {
		block, err := parseByte(args[0])
		if err != nil {
			return mifareReadArgs{}, err
		}
		return mifareReadArgs{block: block, autoTarget: true}, nil
	}

	if len(args) != 2 {
		return mifareReadArgs{}, fmt.Errorf("usage: read <target> <block> or read <block>")
	}

	targetNumber, err := parseByte(args[0])
	if err != nil {
		return mifareReadArgs{}, err
	}

	block, err := parseByte(args[1])
	if err != nil {
		return mifareReadArgs{}, err
	}

	return mifareReadArgs{targetNumber: targetNumber, block: block}, nil
}

func parseMifareWriteArgs(args []string) (mifareWriteArgs, error) {
	if len(args) == 2 {
		block, err := parseByte(args[0])
		if err != nil {
			return mifareWriteArgs{}, err
		}
		data, err := parseHex(args[1], 16)
		if err != nil {
			return mifareWriteArgs{}, err
		}
		return mifareWriteArgs{block: block, data: data, autoTarget: true}, nil
	}

	if len(args) != 3 {
		return mifareWriteArgs{}, fmt.Errorf("usage: write <target> <block> <dataHex> or write <block> <dataHex>")
	}

	targetNumber, err := parseByte(args[0])
	if err != nil {
		return mifareWriteArgs{}, err
	}

	block, err := parseByte(args[1])
	if err != nil {
		return mifareWriteArgs{}, err
	}

	data, err := parseHex(args[2], 16)
	if err != nil {
		return mifareWriteArgs{}, err
	}

	return mifareWriteArgs{targetNumber: targetNumber, block: block, data: data}, nil
}

func resolveTargetNumber(reader *nfc.Reader, targetNumber byte, autoTarget bool) (byte, error) {
	if !autoTarget {
		return targetNumber, nil
	}

	tag, err := resolveTarget(reader, targetNumber, autoTarget)
	if err != nil {
		return 0, err
	}
	return tag.TargetNumber, nil
}

func resolveTarget(reader *nfc.Reader, targetNumber byte, autoTarget bool) (nfc.Tag, error) {
	tags, err := reader.Scan()
	if err != nil {
		return nfc.Tag{}, fmt.Errorf("scan for target detection failed: %w", err)
	}
	if len(tags) == 0 {
		return nfc.Tag{}, fmt.Errorf("no tags found for MIFARE operation")
	}

	if autoTarget {
		return tags[0], nil
	}

	for _, tag := range tags {
		if tag.TargetNumber == targetNumber {
			return tag, nil
		}
	}

	return nfc.Tag{}, fmt.Errorf("target %d not found; detected targets: %s", targetNumber, formatDetectedTargets(tags))
}

func formatDetectedTargets(tags []nfc.Tag) string {
	parts := make([]string, 0, len(tags))
	for _, tag := range tags {
		parts = append(parts, fmt.Sprintf("%d/%s", tag.TargetNumber, tag.UIDHex))
	}
	return strings.Join(parts, ", ")
}

func parseByte(value string) (byte, error) {
	n, err := strconv.Atoi(value)
	if err != nil || n < 0 || n > 255 {
		return 0, fmt.Errorf("invalid byte value: %q", value)
	}
	return byte(n), nil
}

func parseHex(value string, wantLen int) ([]byte, error) {
	data, err := hex.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("invalid hex value: %w", err)
	}
	if len(data) != wantLen {
		return nil, fmt.Errorf("expected %d hex bytes, got %d", wantLen, len(data))
	}
	return data, nil
}

func hasArg(want string) bool {
	for _, arg := range os.Args[3:] {
		if arg == want {
			return true
		}
	}
	return false
}
