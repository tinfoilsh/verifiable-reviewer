package receipt

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/tinfoil-go/verify/document/collateral"
)

func bindingFixture(t *testing.T) (Bundle, VerifyOptions, Statement) {
	t.Helper()
	now := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	evidence := Evidence{Config: []byte(`{"cvm-version":"0.15.8@sha256:` + strings.Repeat("a", 64) + `"}`), Attestation: []byte("not a quote"), Diff: []byte("diff"), Request: []byte("request"), Response: []byte("response")}
	s := Statement{Type: StatementType, PredicateType: PredicateType, Subject: []Subject{{Name: "org/repo@v2", Digest: map[string]string{"sha256": Hash(evidence.Diff)}}}, Predicate: Predicate{
		Repo: "org/repo", CurrentTag: "v2", DiffSHA256: Hash(evidence.Diff), DiffBytes: len(evidence.Diff),
		ConfigSHA256: Hash(evidence.Config), AttestationSHA256: Hash(evidence.Attestation), RequestSHA256: Hash(evidence.Request), ResponseSHA256: Hash(evidence.Response),
		SigningKeyID: SigningKeyID, AttestationNonce: strings.Repeat("01", 32),
		StartedAt: now.Add(-2 * time.Second).Format(time.RFC3339Nano), CompletedAt: now.Add(-time.Second).Format(time.RFC3339Nano), TS: now.Format(time.RFC3339Nano),
	}}
	b := Bundle{Version: BundleVersion, Evidence: evidence, Envelope: Envelope{PayloadType: PayloadType}}
	setTestStatement(t, &b, s)
	return b, VerifyOptions{Config: append([]byte(nil), evidence.Config...), Runtime: []byte(`{}`), Platform: []byte(`{}`), Now: now}, s
}
func setTestStatement(t *testing.T, b *Bundle, s Statement) {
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
	tests := map[string]func(*Bundle, *VerifyOptions){
		"config":         func(b *Bundle, _ *VerifyOptions) { b.Evidence.Config = []byte("changed") },
		"auditor config": func(_ *Bundle, o *VerifyOptions) { o.Config = []byte("untrusted") },
		"quote":          func(b *Bundle, _ *VerifyOptions) { b.Evidence.Attestation = []byte("changed") },
		"diff":           func(b *Bundle, _ *VerifyOptions) { b.Evidence.Diff = []byte("changed") },
		"request":        func(b *Bundle, _ *VerifyOptions) { b.Evidence.Request = []byte("changed") },
		"result":         func(b *Bundle, _ *VerifyOptions) { b.Evidence.Response = []byte("changed") },
		"nonce":          func(_ *Bundle, o *VerifyOptions) { o.ExpectedNonce = make([]byte, 32) },
		"version":        func(b *Bundle, _ *VerifyOptions) { b.Version++ },
		"payload type":   func(b *Bundle, _ *VerifyOptions) { b.Envelope.PayloadType = "other" },
		"missing now":    func(_ *Bundle, o *VerifyOptions) { o.Now = time.Time{} },
		"future":         func(_ *Bundle, o *VerifyOptions) { o.Now = o.Now.Add(-time.Nanosecond) },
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
	tests := map[string]func(*Statement){
		"signer key ID":   func(s *Statement) { s.Predicate.SigningKeyID = "tls" },
		"nonce encoding":  func(s *Statement) { s.Predicate.AttestationNonce = strings.Repeat("AA", 32) },
		"nonce size":      func(s *Statement) { s.Predicate.AttestationNonce = "00" },
		"diff count":      func(s *Statement) { s.Predicate.DiffBytes++ },
		"subject":         func(s *Statement) { s.Subject[0].Digest["sha256"] = strings.Repeat("0", 64) },
		"subject name":    func(s *Statement) { s.Subject[0].Name = "other" },
		"reverse work":    func(s *Statement) { s.Predicate.StartedAt = "2099-01-01T00:00:00Z" },
		"reverse quote":   func(s *Statement) { s.Predicate.TS = "2020-01-01T00:00:00Z" },
		"missing time":    func(s *Statement) { s.Predicate.CompletedAt = "" },
		"wrong predicate": func(s *Statement) { s.PredicateType = "old" },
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

func signTestEnvelope(t *testing.T, b *Bundle, key *ecdsa.PrivateKey) string {
	t.Helper()
	payload, err := base64.StdEncoding.DecodeString(b.Envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(PAE(b.Envelope.PayloadType, payload))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b.Envelope.Signatures = []Signature{{Sig: base64.StdEncoding.EncodeToString(sig)}}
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
	tests := map[string]func(*Envelope){
		"payload":           func(e *Envelope) { e.Payload = base64.StdEncoding.EncodeToString([]byte("changed")) },
		"signature":         func(e *Envelope) { e.Signatures[0].Sig = base64.StdEncoding.EncodeToString([]byte("bad")) },
		"key ID":            func(e *Envelope) { e.Signatures[0].KeyID = "tls" },
		"missing signature": func(e *Envelope) { e.Signatures = nil },
		"extra signature":   func(e *Envelope) { e.Signatures = append(e.Signatures, e.Signatures[0]) },
		"payload type":      func(e *Envelope) { e.PayloadType = "other" },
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

// A valid application signature over a self-consistent v3-shaped document is
// NOT sufficient. This deliberately incomplete synthetic archive must fail.
// A successful full hardware-authentication test still needs a real enclave.
func TestVerifyRejectsSyntheticArchive(t *testing.T) {
	b, opts, s := bindingFixture(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	nonce, _ := hex.DecodeString(s.Predicate.AttestationNonce)
	raw, err := document.Build(document.BuildInput{Nonce: nonce, CollateralFormat: collateral.FormatV3, CryptoMaterial: []document.CryptoMaterialItem{{ID: SigningKeyID, Format: SigningKeyFormat, Data: hex.EncodeToString(der)}}}, func([64]byte) (string, []byte, error) {
		return document.SEVSNPReportV1Format, []byte("fake report"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	b.Evidence.Attestation = raw
	s.Predicate.AttestationSHA256 = Hash(raw)
	setTestStatement(t, &b, s)
	signTestEnvelope(t, &b, key)
	if _, err := Verify(b, opts); err == nil {
		t.Fatal("accepted synthetic unauthenticated hardware")
	}
	// Even before hardware appraisal, reject reusing the TLS key as receipts.
	raw, err = document.Build(document.BuildInput{Nonce: nonce, CollateralFormat: collateral.FormatV3, CryptoMaterial: []document.CryptoMaterialItem{
		{ID: SigningKeyID, Format: SigningKeyFormat, Data: hex.EncodeToString(der)},
		{ID: document.CryptoMaterialIDTLS, Format: document.KeySPKIFPSHA256V1Format, Data: Hash(der)},
	}}, func([64]byte) (string, []byte, error) {
		return document.SEVSNPReportV1Format, []byte("fake report"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	b.Evidence.Attestation = raw
	s.Predicate.AttestationSHA256 = Hash(raw)
	setTestStatement(t, &b, s)
	signTestEnvelope(t, &b, key)
	if _, err := Verify(b, opts); err == nil || !strings.Contains(err.Error(), "separate from the TLS key") {
		t.Fatalf("expected dedicated key rejection, got %v", err)
	}
}
