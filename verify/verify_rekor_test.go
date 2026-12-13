package verify

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cyberphone/json-canonicalization/go/src/webpki.org/jsoncanonicalizer"
	"github.com/go-openapi/runtime"
	"github.com/sigstore/rekor/pkg/generated/models"
	intotov001 "github.com/sigstore/rekor/pkg/types/intoto/v0.0.1"
	"github.com/sigstore/rekor/pkg/util"
	"github.com/sigstore/sigstore/pkg/signature"
	"github.com/tinfoilsh/verifiable-reviewer/receipt"
	"github.com/transparency-dev/merkle/rfc6962"
)

func ptr[T any](v T) *T { return &v }

// Exercise the exact POST shape used by Publisher through Rekor's official
// model parser, intoto DSSE verifier, and committed-entry canonicalizer.
func officialIntotoBody(t *testing.T, env receipt.Envelope, spkiHex string) []byte {
	t.Helper()
	rawEnvelope, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	der, err := hex.DecodeString(spkiHex)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	proposed, err := json.Marshal(map[string]any{"kind": "intoto", "apiVersion": "0.0.1", "spec": map[string]any{
		"publicKey": base64.StdEncoding.EncodeToString(pubPEM), "content": map[string]any{"envelope": string(rawEnvelope)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := models.UnmarshalProposedEntry(bytes.NewReader(proposed), runtime.JSONConsumer())
	if err != nil {
		t.Fatal(err)
	}
	entry := intotov001.NewEntry()
	if err := entry.Unmarshal(parsed); err != nil {
		t.Fatalf("official Rekor intoto/v0.0.1 rejected publisher POST: %v", err)
	}
	body, err := entry.Canonicalize(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestOfficialIntotoCanonicalizationBindsPublisherEnvelope(t *testing.T) {
	for _, text := range []string{"plain receipt", "<script> & \\\"quoted\\\" \\n日本語 \\u2028"} {
		t.Run(text, func(t *testing.T) {
			b, _, s := bindingFixture(t)
			s.Predicate.ReviewText = text
			setTestStatement(t, &b, s)
			key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			spki := signTestEnvelope(t, &b, key)
			body := officialIntotoBody(t, b.Envelope, spki)
			if err := checkRekorBody(body, b.Envelope, spki); err != nil {
				t.Fatalf("official canonicalized body incompatible with checker: %v", err)
			}
			changed := b.Envelope
			changed.Signatures = append([]receipt.Signature(nil), b.Envelope.Signatures...)
			changed.Signatures[0].Sig = base64.StdEncoding.EncodeToString([]byte("different"))
			if err := checkRekorBody(body, changed, spki); err == nil {
				t.Fatal("accepted different signature for official committed entry")
			}
		})
	}
}

// All log keys and signatures here are synthetic. This tests our binding and
// official-library integration, not any public Rekor service or trust root.
func logFixture(t *testing.T) (receipt.Bundle, crypto.PublicKey, string, time.Time, time.Time) {
	t.Helper()
	return logFixtureWithIndex(t, 0)
}

func logFixtureWithIndex(t *testing.T, virtualIndex int64) (receipt.Bundle, crypto.PublicKey, string, time.Time, time.Time) {
	t.Helper()
	b, opts, s := bindingFixture(t)
	receiptKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signerHex := signTestEnvelope(t, &b, receiptKey)
	body := officialIntotoBody(t, b.Envelope, signerHex)
	logKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	signer, err := signature.LoadECDSASignerVerifier(logKey, crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	logDER, _ := x509.MarshalPKIXPublicKey(&logKey.PublicKey)
	leaf := rfc6962.DefaultHasher.HashLeaf(body)
	checkpoint, err := util.CreateAndSignCheckpoint(context.Background(), "test-log", 0, 1, leaf, signer)
	if err != nil {
		t.Fatal(err)
	}
	entry := models.LogEntryAnon{Body: base64.StdEncoding.EncodeToString(body), IntegratedTime: ptr(opts.Now.Add(time.Second).Unix()), LogID: ptr(receipt.Hash(logDER)), LogIndex: ptr(virtualIndex), Verification: &models.LogEntryAnonVerification{InclusionProof: &models.InclusionProof{Checkpoint: ptr(string(checkpoint)), Hashes: []string{}, LogIndex: ptr(int64(0)), TreeSize: ptr(int64(1)), RootHash: ptr(hex.EncodeToString(leaf))}}}
	setPayload, _ := json.Marshal(map[string]any{"body": entry.Body, "integratedTime": *entry.IntegratedTime, "logIndex": *entry.LogIndex, "logID": *entry.LogID})
	canonical, err := jsoncanonicalizer.Transform(setPayload)
	if err != nil {
		t.Fatal(err)
	}
	entry.Verification.SignedEntryTimestamp, err = signer.SignMessage(bytes.NewReader(canonical))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]models.LogEntryAnon{"entry": entry})
	b.Rekor = &receipt.RekorReceipt{URL: "https://untrusted.invalid", Entry: raw}
	signedAt, _ := time.Parse(time.RFC3339Nano, s.Predicate.TS)
	return b, &logKey.PublicKey, signerHex, signedAt, opts.Now.Add(2 * time.Second)
}

func TestOfflineRekorVerification(t *testing.T) {
	b, key, spki, signedAt, now := logFixture(t)
	if _, err := verifyRekor(b, key, spki, signedAt, now); err != nil {
		t.Fatal(err)
	}
	wrongKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := verifyRekor(b, &wrongKey.PublicKey, spki, signedAt, now); err == nil {
		t.Fatal("accepted other log key")
	}
	if _, err := verifyRekor(b, key, spki, signedAt, now.Add(-time.Hour)); err == nil {
		t.Fatal("accepted future log time")
	}
	if _, err := verifyRekor(b, key, spki, signedAt.Add(time.Hour), now); err == nil {
		t.Fatal("accepted inconsistent clock")
	}
	changed := b
	changed.Envelope.Payload = base64.StdEncoding.EncodeToString([]byte("changed"))
	if _, err := verifyRekor(changed, key, spki, signedAt, now); err == nil {
		t.Fatal("accepted log for another receipt")
	}
	tests := map[string]func(*models.LogEntryAnon){
		"SET":                     func(e *models.LogEntryAnon) { e.Verification.SignedEntryTimestamp = []byte("bad") },
		"SET missing":             func(e *models.LogEntryAnon) { e.Verification.SignedEntryTimestamp = nil },
		"checkpoint":              func(e *models.LogEntryAnon) { e.Verification.InclusionProof.Checkpoint = ptr("bad") },
		"body":                    func(e *models.LogEntryAnon) { e.Body = base64.StdEncoding.EncodeToString([]byte("changed")) },
		"index":                   func(e *models.LogEntryAnon) { e.LogIndex = ptr(int64(3)) },
		"negative virtual index":  func(e *models.LogEntryAnon) { e.LogIndex = ptr(int64(-1)) },
		"negative physical index": func(e *models.LogEntryAnon) { e.Verification.InclusionProof.LogIndex = ptr(int64(-1)) },
		"physical index outside tree": func(e *models.LogEntryAnon) {
			e.Verification.InclusionProof.LogIndex = e.Verification.InclusionProof.TreeSize
		},
		"root": func(e *models.LogEntryAnon) {
			e.Verification.InclusionProof.RootHash = ptr(receipt.Hash([]byte("bad")))
		},
		"proof absent":    func(e *models.LogEntryAnon) { e.Verification.InclusionProof = nil },
		"metadata absent": func(e *models.LogEntryAnon) { e.IntegratedTime = nil },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			var entries map[string]models.LogEntryAnon
			if err := json.Unmarshal(b.Rekor.Entry, &entries); err != nil {
				t.Fatal(err)
			}
			e := entries["entry"]
			mutate(&e)
			raw, _ := json.Marshal(map[string]models.LogEntryAnon{"entry": e})
			changed := b
			changed.Rekor = &receipt.RekorReceipt{Entry: raw}
			if _, err := verifyRekor(changed, key, spki, signedAt, now); err == nil {
				t.Fatal("accepted tampered log evidence")
			}
		})
	}
}

func TestRekorDirectAPIRejectsDuplicateMetadata(t *testing.T) {
	b, key, spki, signedAt, now := logFixture(t)
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(b.Rekor.Entry, &entries); err != nil {
		t.Fatal(err)
	}
	rawEntry := entries["entry"]
	cases := map[string][]byte{
		"entry":           []byte(fmt.Sprintf(`{"entry":%s,"entry":%s}`, rawEntry, rawEntry)),
		"integrated time": []byte(strings.Replace(string(b.Rekor.Entry), `"integratedTime":`, `"integratedTime":0,"integratedTime":`, 1)),
		"SET":             []byte(strings.Replace(string(b.Rekor.Entry), `"signedEntryTimestamp":`, `"signedEntryTimestamp":null,"signedEntryTimestamp":`, 1)),
		"proof size":      []byte(strings.Replace(string(b.Rekor.Entry), `"treeSize":`, `"treeSize":999,"treeSize":`, 1)),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			changed := b
			changed.Rekor = &receipt.RekorReceipt{Entry: raw}
			if _, err := verifyRekor(changed, key, spki, signedAt, now); err == nil || !strings.Contains(err.Error(), "duplicate") {
				t.Fatalf("direct API accepted duplicate metadata or wrong rejection: %v", err)
			}
			serialized, err := json.Marshal(changed)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeBundle(serialized); err == nil {
				t.Fatal("DecodeBundle accepted duplicate metadata in raw Rekor entry")
			}
		})
	}
}

func TestParseRekorKey(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	raw := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if _, err := ParseRekorKey(raw); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseRekorKey(append(raw, raw...)); err == nil {
		t.Fatal("accepted multiple trust keys")
	}
	if _, err := ParseRekorKey([]byte("url")); err == nil {
		t.Fatal("accepted non-key")
	}
}
