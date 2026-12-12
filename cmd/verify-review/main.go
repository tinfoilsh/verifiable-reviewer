// verify-review checks a saved receipt entirely offline. No archive URL is
// fetched, and no environment file, registry, Rekor or TSA is contacted.
package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/tinfoilsh/verifiable-reviewer/internal/receipt"
)

// Base64 evidence plus the signed statement/log can exceed 64 MiB within
// the server's individual evidence limits. Keep a bounded aggregate budget.
const maxBundleBytes int64 = 96 << 20

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "receipt verification failed:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("verify-review", flag.ContinueOnError)
	bundlePath := flags.String("bundle", "", "saved review receipt JSON (required)")
	configPath := flags.String("config", "", "independently trusted exact private JSON config (required)")
	runtimePath := flags.String("runtime", "", "independently trusted runtime manifest (required)")
	platformPath := flags.String("platform", "", "independently trusted platform policy (required)")
	nonceHex := flags.String("nonce", "", "optional independently saved expected attestation nonce, 32-byte lowercase hex")
	rekorKeyPath := flags.String("rekor-key", "", "independently trusted Rekor PEM public key; require offline inclusion/checkpoint/SET verification")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *bundlePath == "" || *configPath == "" || *runtimePath == "" || *platformPath == "" {
		return fmt.Errorf("usage: verify-review --bundle receipt.json --config trusted.json --runtime manifest.json --platform policy.json [--nonce hex] [--rekor-key log.pem]")
	}
	raw, err := readBounded(*bundlePath, maxBundleBytes)
	if err != nil {
		return err
	}
	bundle, err := receipt.DecodeBundle(raw)
	if err != nil {
		return fmt.Errorf("decode bundle: %w", err)
	}
	config, err := readBounded(*configPath, 1<<20)
	if err != nil {
		return err
	}
	opts := receipt.VerifyOptions{Config: config, Now: time.Now()}
	opts.Runtime, err = readBounded(*runtimePath, 4<<20)
	if err != nil {
		return err
	}
	opts.Platform, err = readBounded(*platformPath, 4<<20)
	if err != nil {
		return err
	}
	if *nonceHex != "" {
		opts.ExpectedNonce, err = hex.DecodeString(*nonceHex)
		if err != nil || len(opts.ExpectedNonce) != 32 || hex.EncodeToString(opts.ExpectedNonce) != *nonceHex {
			return fmt.Errorf("--nonce must be 32 bytes of lowercase hex")
		}
	}
	if *rekorKeyPath != "" {
		raw, err := readBounded(*rekorKeyPath, 1<<20)
		if err != nil {
			return err
		}
		opts.RekorKey, err = receipt.ParseRekorKey(raw)
		if err != nil {
			return err
		}
	}
	result, err := receipt.Verify(bundle, opts)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	if len(raw) == 0 || int64(len(raw)) > max {
		return nil, fmt.Errorf("%s is empty or exceeds %d bytes", path, max)
	}
	return raw, nil
}
