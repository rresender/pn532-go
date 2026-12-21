package main

import "testing"

func TestParseMifareAuthArgsAutoTarget(t *testing.T) {
	cfg, err := parseMifareAuthArgs([]string{"4", "A", "ffffffffffff"})
	if err != nil {
		t.Fatalf("parseMifareAuthArgs returned error: %v", err)
	}
	if !cfg.autoTarget {
		t.Fatal("expected autoTarget=true for shorthand auth args")
	}
	if cfg.block != 4 {
		t.Fatalf("block = %d, want 4", cfg.block)
	}
}

func TestParseMifareReadArgsAutoTarget(t *testing.T) {
	cfg, err := parseMifareReadArgs([]string{"4"})
	if err != nil {
		t.Fatalf("parseMifareReadArgs returned error: %v", err)
	}
	if !cfg.autoTarget {
		t.Fatal("expected autoTarget=true for shorthand read args")
	}
	if cfg.block != 4 {
		t.Fatalf("block = %d, want 4", cfg.block)
	}
}

func TestParseMifareWriteArgsAutoTarget(t *testing.T) {
	cfg, err := parseMifareWriteArgs([]string{"4", "00112233445566778899aabbccddeeff"})
	if err != nil {
		t.Fatalf("parseMifareWriteArgs returned error: %v", err)
	}
	if !cfg.autoTarget {
		t.Fatal("expected autoTarget=true for shorthand write args")
	}
	if cfg.block != 4 {
		t.Fatalf("block = %d, want 4", cfg.block)
	}
}
