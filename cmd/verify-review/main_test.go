package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequiredTrustInputs(t *testing.T) {
	for _, args := range [][]string{
		nil, {"--bundle", "receipt.json"}, {"--config", "config.json"},
		{"--bundle", "r", "--config", "c"},
		{"--bundle", "r", "--config", "c", "--runtime", "m"},
		{"--bundle", "r", "--config", "c", "--platform", "p"},
		{"--bundle", "r", "--config", "c", "--runtime", "m", "--platform", "p", "positional"},
	} {
		if err := run(args, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage:") {
			t.Fatalf("expected usage error for %v, got %v", args, err)
		}
	}
}
func TestInvalidReceiptFailsClosed(t *testing.T) {
	dir := t.TempDir()
	bundle := filepath.Join(dir, "receipt.json")
	config := filepath.Join(dir, "config.json")
	if err := os.WriteFile(bundle, []byte(`{"version":1,"verified_at":"2000-01-01"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, []byte(`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"--bundle", bundle, "--config", config, "--runtime", config, "--platform", config}, &out); err == nil || !strings.Contains(err.Error(), "decode bundle") {
		t.Fatalf("expected rejected unchecked metadata, got %v", err)
	}
	if out.Len() != 0 {
		t.Fatal("printed success output on failure")
	}
}
func TestBoundedFileReads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(path, []byte("12345"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readBounded(path, 4); err == nil {
		t.Fatal("accepted oversized input")
	}
	if raw, err := readBounded(path, 5); err != nil || string(raw) != "12345" {
		t.Fatalf("exact-size read: %q %v", raw, err)
	}
}
