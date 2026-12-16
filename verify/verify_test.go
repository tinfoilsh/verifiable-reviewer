package verify

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	sdkverify "github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

// The attestation document carries a PARSABLE but unauthenticated CPU quote.
// Valid reference files let Verify reach the hardware check, which must
// reject it. Checking a genuine CPU signature needs a real enclave bundle.
func fixture(t *testing.T) (receipt.Bundle, VerifyOptions) {
	t.Helper()
	b := bundleFor(t, []byte(`{"diff":"ZGlmZg==","truncated":false,"omitted_files":[]}`))
	zero := strings.Repeat("0", 96)
	runtime := []byte(fmt.Sprintf(`{
		"version": "v0.15.8",
		"igvm": {
			"format_version": 1,
			"snp_launch": {"measurement": "%s"},
			"tdx_launch": {
				"mrtd": "%s",
				"rtmr0": "%s", "rtmr1": "%s", "rtmr2": "%s", "rtmr3": "%s"
			}
		}
	}`, strings.Repeat("a", 96), strings.Repeat("b", 96), zero, zero, zero, zero))
	return b, VerifyOptions{
		Config:   []byte(fmt.Sprintf(`{"cvm-version":"0.15.8@sha256:%s"}`, receipt.Hash(runtime))),
		Runtime:  runtime,
		Platform: []byte(`{"format":"https://tinfoil.sh/predicate/platform-endorsements/v2"}`),
	}
}

// bundleFor returns a bundle whose statement and document bind github.
func bundleFor(t *testing.T, github []byte) receipt.Bundle {
	t.Helper()
	statement, err := json.Marshal(receipt.Statement{Timestamp: time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC), Repo: "org/repo", PrevTag: "v1", CurrentTag: "v2", GitHubSHA256: receipt.Hash(github), Malicious: "no", Reasoning: "only a rename"})
	if err != nil {
		t.Fatal(err)
	}
	return receipt.Bundle{Statement: statement, Attestation: fakeDocument(t, document.BuildInput{Nonce: receipt.Nonce(statement)}), GitHub: github, Trace: receipt.Trace{Request: []byte("request"), Response: []byte("response")}}
}

func fakeDocument(t *testing.T, in document.BuildInput) []byte {
	t.Helper()
	in.CollateralFormat = collateral.FormatV3
	raw, err := document.Build(in, func([64]byte) (string, []byte, error) {
		return document.SEVSNPReportV1Format, []byte("fake report"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func requireRejectedAt(t *testing.T, err error, layer sdkverify.Layer) {
	t.Helper()
	var rejected *sdkverify.VerificationError
	if !errors.As(err, &rejected) || rejected.Layer != layer {
		t.Fatalf("expected rejection at %s, got %v", layer, err)
	}
}

func TestVerifyRejectsSyntheticBundle(t *testing.T) {
	b, opts := fixture(t)
	_, err := Verify(b, opts)
	requireRejectedAt(t, err, sdkverify.LayerQuote)
	if !strings.Contains(err.Error(), "no amd-vcek endorsement") {
		t.Fatalf("expected missing vendor evidence, got %v", err)
	}
}

func TestVerifyBindsTheStatementAndTheGitHubBytes(t *testing.T) {
	b, opts := fixture(t)
	changed := b
	changed.Statement = []byte(strings.Replace(string(b.Statement), `"malicious":"no"`, `"malicious":"yes"`, 1))
	_, err := Verify(changed, opts)
	requireRejectedAt(t, err, sdkverify.LayerEnvelope)

	changed = b
	changed.GitHub = []byte(`{"diff":"ZGlmZg==","truncated":true,"omitted_files":[]}`)
	if _, err := Verify(changed, opts); err == nil || !strings.Contains(err.Error(), "GitHub bytes") {
		t.Fatalf("expected a GitHub binding failure, got %v", err)
	}

	// The saved diff is small, so packing it leaves nothing out.
	for _, github := range []string{
		`{"diff":"ZGlmZg==","truncated":true,"omitted_files":[]}`,
		`{"diff":"ZGlmZg==","truncated":false,"omitted_files":["large.go"]}`,
	} {
		if _, err := Verify(bundleFor(t, []byte(github)), opts); err == nil || !strings.Contains(err.Error(), "leave out") {
			t.Fatalf("expected a packing mismatch for %s, got %v", github, err)
		}
	}

	// The checks run at the statement's timestamp, so a statement needs one.
	undated := bundleFor(t, b.GitHub)
	undated.Statement = []byte(strings.Replace(string(undated.Statement), `"timestamp":"2026-12-11T18:00:00Z"`, `"timestamp":"0001-01-01T00:00:00Z"`, 1))
	undated.Attestation = fakeDocument(t, document.BuildInput{Nonce: receipt.Nonce(undated.Statement)})
	if _, err := Verify(undated, opts); err == nil || !strings.Contains(err.Error(), "verification time") {
		t.Fatalf("expected a missing timestamp failure, got %v", err)
	}
}

func TestAuditorArtifactsAreRequired(t *testing.T) {
	b, opts := fixture(t)
	for _, name := range []string{"config", "runtime", "platform"} {
		candidate := opts
		switch name {
		case "config":
			candidate.Config = nil
		case "runtime":
			candidate.Runtime = nil
		case "platform":
			candidate.Platform = nil
		}
		if _, err := Verify(b, candidate); err == nil || !strings.Contains(err.Error(), "trusted "+name) {
			t.Fatalf("missing trust input accepted or wrong error: %v", err)
		}
	}
}

func TestDecodeRejectsAmbiguousJSON(t *testing.T) {
	for _, raw := range []string{
		`{"statement":"","statement":""}`, `{"statement":"","Statement":"AA=="}`,
		`{"verified_at":"2020-01-01"}`, `{} {}`, `null`,
	} {
		if _, err := DecodeBundle([]byte(raw)); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	b, opts := fixture(t)
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeBundle(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Verify(decoded, opts)
	requireRejectedAt(t, err, sdkverify.LayerQuote)

	aliased := b
	aliased.Statement = []byte(strings.Replace(string(b.Statement), `"malicious":`, `"Malicious":"yes","malicious":`, 1))
	if _, err := Verify(aliased, opts); err == nil || !strings.Contains(err.Error(), "decode statement") {
		t.Fatalf("accepted a case-variant statement field: %v", err)
	}
}

func spkiHex(t *testing.T, public any) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(der)
}

func TestSignatureMustComeFromTheEndorsedKey(t *testing.T) {
	generate := func(curve elliptic.Curve) *ecdsa.PrivateKey {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	key, other, p384 := generate(elliptic.P256()), generate(elliptic.P256()), generate(elliptic.P384())
	edPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	statement := []byte(`{"malicious":"no"}`)
	digest := sha256.Sum256(statement)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	wideSignature, err := ecdsa.SignASN1(rand.Reader, p384, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	endorsed := spkiHex(t, &key.PublicKey)
	if err := checkSignature(endorsed, statement, signature); err != nil {
		t.Fatal(err)
	}
	for name, check := range map[string]error{
		"another statement": checkSignature(endorsed, []byte(`{"malicious":"yes"}`), signature),
		"another key":       checkSignature(spkiHex(t, &other.PublicKey), statement, signature),
		"no signature":      checkSignature(endorsed, statement, nil),
		"another curve":     checkSignature(spkiHex(t, &p384.PublicKey), statement, wideSignature),
		"another kind":      checkSignature(spkiHex(t, edPublic), statement, signature),
		"not a key":         checkSignature("00", statement, signature),
		"not hex":           checkSignature("receipts", statement, signature),
	} {
		if check == nil {
			t.Errorf("accepted a signature with %s", name)
		}
	}
}
