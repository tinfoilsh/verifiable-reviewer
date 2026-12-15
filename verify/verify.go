package verify

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"fmt"
	"time"

	sdkverify "github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

// VerifyOptions contains required auditor-owned trust and clock inputs, never
// values taken from the archive. There is no registry or artifact-approval
// fallback: the auditor must independently supply all three trust artifacts.
type VerifyOptions struct {
	Config   []byte
	Runtime  []byte
	Platform []byte
	RekorKey crypto.PublicKey
	Now      time.Time
}

// Validate rejects missing trust artifacts before parsing any archive.
func (o VerifyOptions) Validate() error {
	for _, artifact := range []struct {
		name string
		data []byte
	}{{"config", o.Config}, {"runtime", o.Runtime}, {"platform", o.Platform}} {
		if len(artifact.data) == 0 {
			return fmt.Errorf("independently trusted %s bytes are required", artifact.name)
		}
	}
	if o.Now.IsZero() {
		return fmt.Errorf("auditor current time is required")
	}
	return nil
}

type VerifyResult struct {
	Statement         receipt.Statement             `json:"statement"`
	Report            *sdkverify.VerificationReport `json:"attestation_verification"`
	RuntimeTrust      string                        `json:"runtime_trust"`
	PlatformTrust     string                        `json:"platform_trust"`
	TimeMeaning       string                        `json:"time_meaning"`
	RekorStatus       string                        `json:"rekor_status"`
	RekorIntegratedAt *time.Time                    `json:"rekor_integrated_at,omitempty"`
	RekorExistingBy   *time.Time                    `json:"rekor_existing_by,omitempty"`
}

// DecodeBundle rejects ambiguous JSON, unknown fields, and trailing data. It
// preserves the exact base64-decoded evidence and DSSE payload bytes.
func DecodeBundle(raw []byte) (receipt.Bundle, error) {
	var b receipt.Bundle
	err := decodeReceiptJSON(raw, &b)
	return b, err
}

// Verify re-appraises the actual archived hardware evidence at the signed
// enclave-clock time. An old SDK report is neither accepted nor consulted.
// Success authenticates an enclave program's statement, not the correctness
// or internal execution of an external model provider.
func Verify(b receipt.Bundle, opts VerifyOptions) (*VerifyResult, error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	s, nonce, at, err := checkReceiptBindings(b, opts)
	if err != nil {
		return nil, err
	}
	// Parsing yields only a candidate key. Neither this key nor the statement
	// is trusted until VerifyV3At authenticates its quote binding below.
	doc, err := document.Parse(b.Evidence.Attestation, nonce)
	if err != nil {
		return nil, fmt.Errorf("parse archived v3 document: %w", err)
	}
	item, ok := doc.CryptoMaterialItem(receipt.SigningKeyID)
	if !ok || item.Format != receipt.SigningKeyFormat {
		return nil, fmt.Errorf("attestation has no receipts SPKI key")
	}
	if tls, ok := doc.CryptoMaterialItem(document.CryptoMaterialIDTLS); ok && tls.Format == document.KeySPKIFPSHA256V1Format {
		der, err := hex.DecodeString(item.Data)
		if err != nil {
			return nil, fmt.Errorf("invalid receipts SPKI encoding")
		}
		if tls.Data == receipt.Hash(der) {
			return nil, fmt.Errorf("receipts key must be separate from the TLS key")
		}
	}
	if err := checkEnvelopeSignature(b.Envelope, item.Data); err != nil {
		return nil, err
	}
	policy := sdkverify.Policy{Artifacts: sdkverify.EmbeddedArtifacts{Runtime: opts.Runtime, Platform: opts.Platform}}
	verifier, err := sdkverify.NewVerifier(sdkverify.EmbeddedConfig{Bytes: opts.Config}, policy)
	if err != nil {
		return nil, fmt.Errorf("auditor trust configuration: %w", err)
	}
	report, err := verifier.VerifyV3At(b.Evidence.Attestation, nonce, sdkverify.Pin{}, at)
	if err != nil {
		return nil, fmt.Errorf("archived v3 authentication: %w", err)
	}
	if report == nil || report.VerifiedFacts == nil {
		return nil, fmt.Errorf("verifier returned no authenticated facts")
	}
	endorsed, ok := report.VerifiedFacts.CryptoMaterialData(receipt.SigningKeyID, document.KeySPKIV1Format)
	if !ok || endorsed != item.Data {
		return nil, fmt.Errorf("receipt signer does not match authenticated receipts key")
	}
	result := &VerifyResult{Statement: s, Report: report,
		RuntimeTrust: "auditor-supplied exact runtime manifest", PlatformTrust: "auditor-supplied exact platform policy",
		TimeMeaning: "signed enclave-clock claim; not an independently authenticated wall-clock time",
		RekorStatus: "absent; no independent existing-by time verified"}
	if b.Rekor != nil {
		result.RekorStatus = "present but UNVERIFIED; no independent existing-by time verified"
	}
	if opts.RekorKey != nil {
		integrated, err := verifyRekor(b, opts.RekorKey, endorsed, at, opts.Now)
		if err != nil {
			return nil, err
		}
		result.RekorIntegratedAt = &integrated
		existingBy := integrated.Add(time.Second)
		result.RekorExistingBy = &existingBy
		result.RekorStatus = "verified inclusion, signed checkpoint and signed entry timestamp against auditor-pinned log key"
		result.TimeMeaning = "ts is a signed enclave-clock claim; rekor_existing_by is the end of the log-asserted integration-time second, a separate existing-by upper bound, not proof of event wall time"
	}
	return result, nil
}

func checkReceiptBindings(b receipt.Bundle, opts VerifyOptions) (receipt.Statement, []byte, time.Time, error) {
	var s receipt.Statement
	fail := func(err error) (receipt.Statement, []byte, time.Time, error) { return s, nil, time.Time{}, err }
	if b.Version != receipt.BundleVersion {
		return fail(fmt.Errorf("unsupported receipt version %d", b.Version))
	}
	if b.Envelope.PayloadType != receipt.PayloadType {
		return fail(fmt.Errorf("unexpected DSSE payload type"))
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(b.Envelope.Payload)
	if err != nil {
		return fail(fmt.Errorf("decode DSSE payload: %w", err))
	}
	if err := decodeReceiptJSON(payload, &s); err != nil {
		return fail(fmt.Errorf("decode signed statement: %w", err))
	}
	if s.Type != receipt.StatementType || s.PredicateType != receipt.PredicateType {
		return fail(fmt.Errorf("unexpected statement or predicate type"))
	}
	p := s.Predicate
	if p.SigningKeyID != receipt.SigningKeyID {
		return fail(fmt.Errorf("unexpected receipt signing key ID"))
	}
	if len(p.ReviewText) == 0 || len(p.ReviewText) > receipt.MaxReviewTextBytes || (p.Malicious != "yes" && p.Malicious != "no" && p.Malicious != "unclear") {
		return fail(fmt.Errorf("invalid short final response or verdict"))
	}
	if len(b.Evidence.SystemPrompt) == 0 || len(b.Evidence.FileContext) == 0 {
		return fail(fmt.Errorf("saved prompt and file context are required"))
	}
	if !bytes.Equal(b.Evidence.Config, opts.Config) {
		return fail(fmt.Errorf("archived config differs from independently trusted config"))
	}
	for _, check := range []struct {
		name, hash string
		data       []byte
	}{
		{"config", p.ConfigSHA256, opts.Config}, {"attestation", p.AttestationSHA256, b.Evidence.Attestation},
		{"system prompt", p.SystemPromptSHA256, b.Evidence.SystemPrompt}, {"file context", p.FileContextSHA256, b.Evidence.FileContext},
		{"request", p.RequestSHA256, b.Evidence.Request}, {"response", p.ResponseSHA256, b.Evidence.Response},
	} {
		if check.hash != receipt.Hash(check.data) {
			return fail(fmt.Errorf("%s SHA256 mismatch", check.name))
		}
	}
	if p.FileContextBytes != len(b.Evidence.FileContext) {
		return fail(fmt.Errorf("file context byte length mismatch"))
	}
	if len(s.Subject) != 1 || s.Subject[0].Name != p.Repo+"@"+p.CurrentTag || len(s.Subject[0].Digest) != 1 || s.Subject[0].Digest["sha256"] != p.FileContextSHA256 {
		return fail(fmt.Errorf("subject does not bind the file context"))
	}
	nonce, err := hex.DecodeString(p.AttestationNonce)
	if err != nil || len(nonce) != document.NonceSize || hex.EncodeToString(nonce) != p.AttestationNonce {
		return fail(fmt.Errorf("attestation nonce must be 32 bytes of lowercase hex"))
	}
	started, err := time.Parse(time.RFC3339Nano, p.StartedAt)
	if err != nil || started.IsZero() {
		return fail(fmt.Errorf("invalid started_at"))
	}
	completed, err := time.Parse(time.RFC3339Nano, p.CompletedAt)
	if err != nil || completed.IsZero() {
		return fail(fmt.Errorf("invalid completed_at"))
	}
	at, err := time.Parse(time.RFC3339Nano, p.TS)
	if err != nil || at.IsZero() {
		return fail(fmt.Errorf("invalid signed enclave-clock ts"))
	}
	if completed.Before(started) || at.Before(completed) {
		return fail(fmt.Errorf("receipt times must satisfy started_at <= completed_at <= ts"))
	}
	if opts.Now.IsZero() || at.After(opts.Now) {
		return fail(fmt.Errorf("signed enclave-clock time is in the future or auditor clock missing"))
	}
	return s, nonce, at, nil
}

func checkEnvelopeSignature(env receipt.Envelope, spkiHex string) error {
	if env.PayloadType != receipt.PayloadType || len(env.Signatures) != 1 {
		return fmt.Errorf("expected exactly one receipt DSSE signature")
	}
	// Legacy Rekor intoto/v0.0.1 requires an empty envelope keyid. It is a
	// routing hint only: the signed predicate and attested item MUST say receipts.
	if env.Signatures[0].KeyID != "" {
		return fmt.Errorf("unexpected DSSE signature key ID")
	}
	der, err := hex.DecodeString(spkiHex)
	if err != nil || hex.EncodeToString(der) != spkiHex {
		return fmt.Errorf("invalid receipts SPKI encoding")
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return fmt.Errorf("parse receipts SPKI: %w", err)
	}
	pub, ok := parsed.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return fmt.Errorf("receipt key must be ECDSA P-256")
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return fmt.Errorf("decode DSSE payload: %w", err)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(env.Signatures[0].Sig)
	if err != nil {
		return fmt.Errorf("decode DSSE signature: %w", err)
	}
	digest := sha256.Sum256(receipt.PAE(env.PayloadType, payload))
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return fmt.Errorf("invalid receipt DSSE signature")
	}
	return nil
}

func decodeReceiptJSON(raw []byte, target any) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return fmt.Errorf("expected a JSON object")
	}
	// JSON v2 matches field names exactly and rejects duplicate names and
	// trailing data by default. Unknown members are rejected at every level.
	return jsonv2.Unmarshal(raw, target, jsonv2.RejectUnknownMembers(true))
}
