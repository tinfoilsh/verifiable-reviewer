package verify

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"fmt"
	"slices"
	"time"

	sdkverify "github.com/tinfoilsh/tinfoil-go/verify"
	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/verifiable-reviewer/diffpack"
	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

// VerifyOptions contains required auditor-owned trust inputs, never values
// taken from the bundle. There is no registry or artifact-approval fallback:
// the auditor must independently supply all three trust artifacts.
type VerifyOptions struct {
	Config   []byte
	Runtime  []byte
	Platform []byte
}

// Validate rejects missing trust artifacts before parsing any bundle.
func (o VerifyOptions) Validate() error {
	for _, artifact := range []struct {
		name string
		data []byte
	}{{"config", o.Config}, {"runtime", o.Runtime}, {"platform", o.Platform}} {
		if len(artifact.data) == 0 {
			return fmt.Errorf("independently trusted %s bytes are required", artifact.name)
		}
	}
	return nil
}

// VerifyResult is what a bundle proved: the enclave running the auditor's
// config signed Statement and attested it at IssuedAt, by that enclave's
// clock.
type VerifyResult struct {
	Statement receipt.Statement             `json:"statement"`
	IssuedAt  time.Time                     `json:"issued_at"`
	Report    *sdkverify.VerificationReport `json:"attestation_verification"`
}

// DecodeBundle rejects ambiguous JSON, unknown fields, and trailing data. It
// preserves the exact base64-decoded bytes.
func DecodeBundle(raw []byte) (receipt.Bundle, error) {
	var b receipt.Bundle
	err := decodeStrictJSON(raw, &b)
	return b, err
}

// Verify checks that the bundle's attestation document binds its exact
// statement bytes, that the statement binds its GitHub bytes, that packing
// the saved diff again leaves out the files those bytes name, that the
// document passes every attestation check at the time it binds, and that the
// key the document endorses signed the statement. Success
// authenticates an enclave program's statement, not the correctness of an
// external model provider's answer.
func Verify(b receipt.Bundle, opts VerifyOptions) (*VerifyResult, error) {
	if err := opts.Validate(); err != nil {
		return nil, err
	}
	var statement receipt.Statement
	if err := decodeStrictJSON(b.Statement, &statement); err != nil {
		return nil, fmt.Errorf("decode statement: %w", err)
	}
	if statement.GitHubSHA256 != receipt.Hash(b.GitHub) {
		return nil, fmt.Errorf("statement does not bind the saved GitHub bytes")
	}
	var github receipt.GitHub
	if err := decodeStrictJSON(b.GitHub, &github); err != nil {
		return nil, fmt.Errorf("decode GitHub bytes: %w", err)
	}
	_, truncated, omitted := diffpack.Pack(diffpack.Split(github.Diff))
	if truncated != github.Truncated || !slices.Equal(omitted, github.OmittedFiles) {
		return nil, fmt.Errorf("saved diff does not leave out the files the GitHub bytes name")
	}
	policy := sdkverify.Policy{Artifacts: sdkverify.EmbeddedArtifacts{Runtime: opts.Runtime, Platform: opts.Platform}}
	verifier, err := sdkverify.NewVerifier(sdkverify.EmbeddedConfig{Bytes: opts.Config}, policy)
	if err != nil {
		return nil, fmt.Errorf("auditor trust configuration: %w", err)
	}
	report, issuedAt, err := verifier.VerifyV3Dated(b.Attestation, receipt.Nonce(b.Statement), sdkverify.Pin{})
	if err != nil {
		return nil, fmt.Errorf("attestation document: %w", err)
	}
	key, ok := report.VerifiedFacts.CryptoMaterialData(receipt.SigningKeyID, document.KeySPKIV1Format)
	if !ok {
		return nil, fmt.Errorf("attestation document endorses no %s key", receipt.SigningKeyID)
	}
	if err := checkSignature(key, b.Statement, b.Signature); err != nil {
		return nil, err
	}
	return &VerifyResult{Statement: statement, IssuedAt: issuedAt, Report: report}, nil
}

// checkSignature checks signature over the SHA-256 of statement. spkiHex is
// an endorsed key: the hex of a DER SubjectPublicKeyInfo.
func checkSignature(spkiHex string, statement, signature []byte) error {
	der, err := hex.DecodeString(spkiHex)
	if err != nil {
		return fmt.Errorf("decode signing key: %w", err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return fmt.Errorf("parse signing key: %w", err)
	}
	key, ok := parsed.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return fmt.Errorf("signing key must be ECDSA P-256")
	}
	digest := sha256.Sum256(statement)
	if !ecdsa.VerifyASN1(key, digest[:], signature) {
		return fmt.Errorf("the endorsed key did not sign the statement")
	}
	return nil
}

func decodeStrictJSON(raw []byte, target any) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || raw[0] != '{' {
		return fmt.Errorf("expected a JSON object")
	}
	// JSON v2 matches field names exactly and rejects duplicate names and
	// trailing data by default. Unknown members are rejected at every level.
	return jsonv2.Unmarshal(raw, target, jsonv2.RejectUnknownMembers(true))
}
