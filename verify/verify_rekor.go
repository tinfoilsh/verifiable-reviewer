package verify

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"time"

	"github.com/sigstore/rekor/pkg/generated/models"
	"github.com/sigstore/rekor/pkg/util"
	rekorverify "github.com/sigstore/rekor/pkg/verify"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

// verifyRekor uses an auditor-pinned log key and the official Rekor verifier;
// it performs no key discovery, root download, or other network operation.
// This version deliberately supports only our publisher's intoto/v0.0.1.
func verifyRekor(b receipt.Bundle, key crypto.PublicKey, signerHex string, signedAt, now time.Time) (time.Time, error) {
	if b.Rekor == nil {
		return time.Time{}, fmt.Errorf("Rekor key supplied but archive has no log entry")
	}
	var entries map[string]models.LogEntryAnon
	if err := decodeReceiptJSON(b.Rekor.Entry, &entries); err != nil {
		return time.Time{}, fmt.Errorf("decode Rekor response: %w", err)
	}
	if len(entries) != 1 {
		return time.Time{}, fmt.Errorf("expected exactly one Rekor entry")
	}
	var entry models.LogEntryAnon
	for _, v := range entries {
		entry = v
	}
	if entry.LogID == nil || entry.LogIndex == nil || *entry.LogIndex < 0 || entry.IntegratedTime == nil || *entry.IntegratedTime <= 0 || entry.Verification == nil || entry.Verification.InclusionProof == nil {
		return time.Time{}, fmt.Errorf("Rekor entry is missing signed metadata or inclusion proof")
	}
	// entry.LogIndex is the SET-signed virtual index across shards. The
	// inclusion proof carries a different, physical shard-local leaf index.
	// Bound only the physical index by this shard's tree size; the official
	// verifier authenticates each index in its respective signed structure.
	proof := entry.Verification.InclusionProof
	if proof.Checkpoint == nil || proof.RootHash == nil || proof.TreeSize == nil || *proof.TreeSize <= 0 || proof.LogIndex == nil || *proof.LogIndex < 0 || *proof.LogIndex >= *proof.TreeSize {
		return time.Time{}, fmt.Errorf("invalid Rekor inclusion metadata")
	}
	body64, ok := entry.Body.(string)
	if !ok {
		return time.Time{}, fmt.Errorf("invalid Rekor body encoding")
	}
	body, err := base64.StdEncoding.Strict().DecodeString(body64)
	if err != nil {
		return time.Time{}, fmt.Errorf("decode Rekor body: %w", err)
	}
	keyDER, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return time.Time{}, fmt.Errorf("marshal trusted Rekor key: %w", err)
	}
	if *entry.LogID != receipt.Hash(keyDER) {
		return time.Time{}, fmt.Errorf("Rekor log ID does not match auditor key")
	}
	verifier, err := signature.LoadVerifier(key, crypto.SHA256)
	if err != nil {
		return time.Time{}, fmt.Errorf("load trusted Rekor key: %w", err)
	}
	if err := rekorverify.VerifyLogEntry(context.Background(), &entry, verifier); err != nil {
		return time.Time{}, fmt.Errorf("authenticate Rekor entry: %w", err)
	}
	var checkpoint util.SignedCheckpoint
	if err := checkpoint.UnmarshalText([]byte(*proof.Checkpoint)); err != nil || checkpoint.Size != uint64(*proof.TreeSize) {
		return time.Time{}, fmt.Errorf("Rekor checkpoint tree size does not match inclusion proof")
	}
	if err := checkRekorBody(body, b.Envelope, signerHex); err != nil {
		return time.Time{}, err
	}
	at := time.Unix(*entry.IntegratedTime, 0).UTC()
	// Rekor's second-resolution integratedTime may round down a subsecond TS.
	if at.Add(time.Second).Before(signedAt) || at.After(now) {
		return time.Time{}, fmt.Errorf("Rekor time is inconsistent with signed time or auditor clock")
	}
	return at, nil
}

func checkRekorBody(body []byte, env receipt.Envelope, signerHex string) error {
	var committed struct {
		Kind       string `json:"kind"`
		APIVersion string `json:"apiVersion"`
		Spec       struct {
			PublicKey string `json:"publicKey"`
			Content   struct {
				Hash struct {
					Algorithm string `json:"algorithm"`
					Value     string `json:"value"`
				} `json:"hash"`
				PayloadHash struct {
					Algorithm string `json:"algorithm"`
					Value     string `json:"value"`
				} `json:"payloadHash"`
			} `json:"content"`
		} `json:"spec"`
	}
	if err := decodeReceiptJSON(body, &committed); err != nil {
		return fmt.Errorf("decode committed Rekor body: %w", err)
	}
	if committed.Kind != "intoto" || committed.APIVersion != "0.0.1" {
		return fmt.Errorf("only Rekor intoto/v0.0.1 is supported")
	}
	rawEnvelope, err := json.Marshal(env)
	if err != nil {
		return err
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return err
	}
	content := committed.Spec.Content
	if content.Hash.Algorithm != "sha256" || content.Hash.Value != receipt.Hash(rawEnvelope) || content.PayloadHash.Algorithm != "sha256" || content.PayloadHash.Value != receipt.Hash(payload) {
		return fmt.Errorf("Rekor body does not bind this exact receipt envelope and payload")
	}
	keyPEM, err := base64.StdEncoding.Strict().DecodeString(committed.Spec.PublicKey)
	if err != nil {
		return fmt.Errorf("decode Rekor receipt key: %w", err)
	}
	block, rest := pem.Decode(keyPEM)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return fmt.Errorf("invalid Rekor receipt public key")
	}
	expected, err := hex.DecodeString(signerHex)
	if err != nil || !bytes.Equal(expected, block.Bytes) {
		return fmt.Errorf("Rekor receipt key does not match attested receipts key")
	}
	return nil
}

// ParseRekorKey parses an independently obtained PEM PKIX public key. The
// archive's URL and logID never select a trust root.
func ParseRekorKey(raw []byte) (crypto.PublicKey, error) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("Rekor key must be one PEM PUBLIC KEY")
	}
	return x509.ParsePKIXPublicKey(block.Bytes)
}
