package verify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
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

func bindingFixture(t *testing.T) (receipt.Bundle, VerifyOptions, receipt.Statement) {
	t.Helper()
	now := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	evidence := receipt.Evidence{Config: []byte(`{"cvm-version":"0.15.8@sha256:` + strings.Repeat("a", 64) + `"}`), Attestation: []byte("not a quote"), SystemPrompt: []byte("system prompt"), FileContext: []byte("diff plus omissions"), Request: []byte("request"), Response: []byte("response")}
	s := receipt.Statement{Type: receipt.StatementType, PredicateType: receipt.PredicateType, Subject: []receipt.Subject{{Name: "org/repo@v2", Digest: map[string]string{"sha256": receipt.Hash(evidence.FileContext)}}}, Predicate: receipt.Predicate{
		Repo: "org/repo", CurrentTag: "v2", FileContextSHA256: receipt.Hash(evidence.FileContext), FileContextBytes: len(evidence.FileContext),
		SystemPromptSHA256: receipt.Hash(evidence.SystemPrompt), ReviewText: "A short final answer", Malicious: "no",
		ConfigSHA256: receipt.Hash(evidence.Config), AttestationSHA256: receipt.Hash(evidence.Attestation), RequestSHA256: receipt.Hash(evidence.Request), ResponseSHA256: receipt.Hash(evidence.Response),
		SigningKeyID: receipt.SigningKeyID, AttestationNonce: strings.Repeat("01", 32),
		StartedAt: now.Add(-2 * time.Second).Format(time.RFC3339Nano), CompletedAt: now.Add(-time.Second).Format(time.RFC3339Nano), TS: now.Format(time.RFC3339Nano),
	}}
	b := receipt.Bundle{Version: receipt.BundleVersion, Evidence: evidence, Envelope: receipt.Envelope{PayloadType: receipt.PayloadType}}
	setTestStatement(t, &b, s)
	return b, VerifyOptions{Config: append([]byte(nil), evidence.Config...), Runtime: []byte(`{}`), Platform: []byte(`{}`), Now: now}, s
}
func setTestStatement(t *testing.T, b *receipt.Bundle, s receipt.Statement) {
	t.Helper()
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	b.Envelope.Payload = base64.StdEncoding.EncodeToString(raw)
}

func TestReceiptBindings(t *testing.T) {
	b, opts, _ := bindingFixture(t)
	if _, _, _, err := checkReceiptBindings(b, opts); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*receipt.Bundle, *VerifyOptions){
		"config":         func(b *receipt.Bundle, _ *VerifyOptions) { b.Evidence.Config = []byte("changed") },
		"auditor config": func(_ *receipt.Bundle, o *VerifyOptions) { o.Config = []byte("untrusted") },
		"quote":          func(b *receipt.Bundle, _ *VerifyOptions) { b.Evidence.Attestation = []byte("changed") },
		"context":        func(b *receipt.Bundle, _ *VerifyOptions) { b.Evidence.FileContext = []byte("changed") },
		"prompt":         func(b *receipt.Bundle, _ *VerifyOptions) { b.Evidence.SystemPrompt = []byte("changed") },
		"request":        func(b *receipt.Bundle, _ *VerifyOptions) { b.Evidence.Request = []byte("changed") },
		"result":         func(b *receipt.Bundle, _ *VerifyOptions) { b.Evidence.Response = []byte("changed") },
		"version":        func(b *receipt.Bundle, _ *VerifyOptions) { b.Version++ },
		"payload type":   func(b *receipt.Bundle, _ *VerifyOptions) { b.Envelope.PayloadType = "other" },
		"missing now":    func(_ *receipt.Bundle, o *VerifyOptions) { o.Now = time.Time{} },
		"future":         func(_ *receipt.Bundle, o *VerifyOptions) { o.Now = o.Now.Add(-time.Nanosecond) },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			b, o, _ := bindingFixture(t)
			mutate(&b, &o)
			if _, _, _, err := checkReceiptBindings(b, o); err == nil {
				t.Fatal("accepted changed binding")
			}
		})
	}
}

func TestSignedStatementSemantics(t *testing.T) {
	tests := map[string]func(*receipt.Statement){
		"signer key ID":   func(s *receipt.Statement) { s.Predicate.SigningKeyID = "tls" },
		"nonce encoding":  func(s *receipt.Statement) { s.Predicate.AttestationNonce = strings.Repeat("AA", 32) },
		"nonce size":      func(s *receipt.Statement) { s.Predicate.AttestationNonce = "00" },
		"context count":   func(s *receipt.Statement) { s.Predicate.FileContextBytes++ },
		"empty final":     func(s *receipt.Statement) { s.Predicate.ReviewText = "" },
		"large final":     func(s *receipt.Statement) { s.Predicate.ReviewText = strings.Repeat("x", receipt.MaxReviewTextBytes+1) },
		"bad verdict":     func(s *receipt.Statement) { s.Predicate.Malicious = "maybe" },
		"subject":         func(s *receipt.Statement) { s.Subject[0].Digest["sha256"] = strings.Repeat("0", 64) },
		"subject name":    func(s *receipt.Statement) { s.Subject[0].Name = "other" },
		"reverse work":    func(s *receipt.Statement) { s.Predicate.StartedAt = "2099-01-01T00:00:00Z" },
		"reverse quote":   func(s *receipt.Statement) { s.Predicate.TS = "2020-01-01T00:00:00Z" },
		"missing time":    func(s *receipt.Statement) { s.Predicate.CompletedAt = "" },
		"wrong predicate": func(s *receipt.Statement) { s.PredicateType = "old" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			b, o, s := bindingFixture(t)
			mutate(&s)
			setTestStatement(t, &b, s)
			if _, _, _, err := checkReceiptBindings(b, o); err == nil {
				t.Fatal("accepted invalid statement")
			}
		})
	}
}

func signTestEnvelope(t *testing.T, b *receipt.Bundle, key *ecdsa.PrivateKey) string {
	t.Helper()
	payload, err := base64.StdEncoding.DecodeString(b.Envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(receipt.PAE(b.Envelope.PayloadType, payload))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b.Envelope.Signatures = []receipt.Signature{{Sig: base64.StdEncoding.EncodeToString(sig)}}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(der)
}
func TestExactDSSESignature(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, _, _ := bindingFixture(t)
	spki := signTestEnvelope(t, &b, key)
	if err := checkEnvelopeSignature(b.Envelope, spki); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*receipt.Envelope){
		"payload":           func(e *receipt.Envelope) { e.Payload = base64.StdEncoding.EncodeToString([]byte("changed")) },
		"signature":         func(e *receipt.Envelope) { e.Signatures[0].Sig = base64.StdEncoding.EncodeToString([]byte("bad")) },
		"key ID":            func(e *receipt.Envelope) { e.Signatures[0].KeyID = "tls" },
		"missing signature": func(e *receipt.Envelope) { e.Signatures = nil },
		"extra signature":   func(e *receipt.Envelope) { e.Signatures = append(e.Signatures, e.Signatures[0]) },
		"payload type":      func(e *receipt.Envelope) { e.PayloadType = "other" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			b, _, _ := bindingFixture(t)
			signTestEnvelope(t, &b, key)
			mutate(&b.Envelope)
			if err := checkEnvelopeSignature(b.Envelope, spki); err == nil {
				t.Fatal("accepted modified envelope")
			}
		})
	}
	wrong, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&wrong.PublicKey)
	if err := checkEnvelopeSignature(b.Envelope, hex.EncodeToString(der)); err == nil {
		t.Fatal("accepted other key")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	spki384 := signTestEnvelope(t, &b, p384)
	if err := checkEnvelopeSignature(b.Envelope, spki384); err == nil {
		t.Fatal("accepted P384")
	}
}

func TestDecodeRejectsAmbiguousJSON(t *testing.T) {
	for _, raw := range []string{
		`{"version":1,"version":1}`, `{"version":0,"Version":1}`,
		`{"version":1,"verified_at":"2020-01-01"}`, `{} {}`, `null`,
		`{"envelope":{"payload":"a","payload":"b"}}`,
		`{"envelope":{"Payload":"a"}}`,
		`{"evidence":{"config":"","Config":"AA=="}}`,
	} {
		_, err := DecodeBundle([]byte(raw))
		if err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
	b, _, _ := bindingFixture(t)
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeBundle(raw); err != nil {
		t.Fatal(err)
	}
}

// A valid receipt signature is not enough. Valid reference files must let this
// test reach the hardware check, which must reject missing vendor evidence.
// Checking a genuine CPU signature still needs a real enclave receipt.
func TestVerifyRejectsSyntheticArchive(t *testing.T) {
	b, opts, s := bindingFixture(t)
	zero := strings.Repeat("0", 96)
	opts.Runtime = []byte(fmt.Sprintf(`{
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
	opts.Config = []byte(fmt.Sprintf(`{"cvm-version":"0.15.8@sha256:%s"}`, receipt.Hash(opts.Runtime)))
	opts.Platform = []byte(`{"format":"https://tinfoil.sh/predicate/platform-endorsements/v2"}`)
	b.Evidence.Config = opts.Config
	s.Predicate.ConfigSHA256 = receipt.Hash(opts.Config)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	nonce, _ := hex.DecodeString(s.Predicate.AttestationNonce)
	raw, err := document.Build(document.BuildInput{Nonce: nonce, CollateralFormat: collateral.FormatV3, CryptoMaterial: []document.CryptoMaterialItem{{ID: receipt.SigningKeyID, Format: receipt.SigningKeyFormat, Data: hex.EncodeToString(der)}}}, func([64]byte) (string, []byte, error) {
		return document.SEVSNPReportV1Format, []byte("fake report"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	b.Evidence.Attestation = raw
	s.Predicate.AttestationSHA256 = receipt.Hash(raw)
	setTestStatement(t, &b, s)
	signTestEnvelope(t, &b, key)
	_, err = Verify(b, opts)
	var rejected *sdkverify.VerificationError
	if !errors.As(err, &rejected) || rejected.Layer != sdkverify.LayerQuote {
		t.Fatalf("expected rejection at the CPU evidence check, got %v", err)
	}
	if !strings.Contains(err.Error(), "no amd-vcek endorsement") {
		t.Fatalf("expected missing vendor evidence, got %v", err)
	}
	// Removing the CLI override must not remove the signed receipt's binding
	// to the challenge in the CPU document.
	s.Predicate.AttestationNonce = strings.Repeat("02", 32)
	setTestStatement(t, &b, s)
	signTestEnvelope(t, &b, key)
	if _, err := Verify(b, opts); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("expected CPU-document nonce mismatch, got %v", err)
	}
	s.Predicate.AttestationNonce = hex.EncodeToString(nonce)

	// Even before hardware appraisal, reject reusing the TLS key as receipts.
	raw, err = document.Build(document.BuildInput{Nonce: nonce, CollateralFormat: collateral.FormatV3, CryptoMaterial: []document.CryptoMaterialItem{
		{ID: receipt.SigningKeyID, Format: receipt.SigningKeyFormat, Data: hex.EncodeToString(der)},
		{ID: document.CryptoMaterialIDTLS, Format: document.KeySPKIFPSHA256V1Format, Data: receipt.Hash(der)},
	}}, func([64]byte) (string, []byte, error) {
		return document.SEVSNPReportV1Format, []byte("fake report"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	b.Evidence.Attestation = raw
	s.Predicate.AttestationSHA256 = receipt.Hash(raw)
	setTestStatement(t, &b, s)
	signTestEnvelope(t, &b, key)
	if _, err := Verify(b, opts); err == nil || !strings.Contains(err.Error(), "separate from the TLS key") {
		t.Fatalf("expected dedicated key rejection, got %v", err)
	}
}
