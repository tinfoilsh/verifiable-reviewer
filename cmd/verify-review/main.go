// verify-review checks a saved bundle entirely offline. Nothing is fetched,
// and no environment file or registry is contacted.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/tinfoilsh/verifiable-reviewer/verify"
)

// The base64 saved bytes can exceed 64 MiB within the server's individual
// limits. Keep a bounded aggregate budget.
const maxBundleBytes int64 = 96 << 20

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "review verification failed:", err)
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("verify-review", flag.ContinueOnError)
	bundlePath := flags.String("bundle", "", "saved review bundle JSON (required)")
	configPath := flags.String("config", "", "independently trusted exact private JSON config (required)")
	runtimePath := flags.String("runtime", "", "independently trusted runtime manifest (required)")
	platformPath := flags.String("platform", "", "independently trusted platform policy (required)")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || *bundlePath == "" || *configPath == "" || *runtimePath == "" || *platformPath == "" {
		return fmt.Errorf("usage: verify-review --bundle bundle.json --config trusted.json --runtime manifest.json --platform policy.json")
	}
	raw, err := readBounded(*bundlePath, maxBundleBytes)
	if err != nil {
		return err
	}
	bundle, err := verify.DecodeBundle(raw)
	if err != nil {
		return fmt.Errorf("decode bundle: %w", err)
	}
	config, err := readBounded(*configPath, 1<<20)
	if err != nil {
		return err
	}
	opts := verify.VerifyOptions{Config: config}
	opts.Runtime, err = readBounded(*runtimePath, 4<<20)
	if err != nil {
		return err
	}
	opts.Platform, err = readBounded(*platformPath, 4<<20)
	if err != nil {
		return err
	}
	result, err := verify.Verify(bundle, opts)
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
