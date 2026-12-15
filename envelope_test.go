package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

type sourceFunc func(context.Context, []byte) ([]byte, error)

func (f sourceFunc) Collect(ctx context.Context, nonce []byte) ([]byte, error) { return f(ctx, nonce) }

func testSigner(t *testing.T) *Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	signer, err := loadSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// This is explicitly a PARSABLE but unauthenticated CPU quote for local unit
// tests. The real offline verifier must reject it; these tests never forge or
// bypass hardware trust.
func testDocument(t *testing.T, pub, nonce []byte) []byte {
	t.Helper()
	raw, err := document.Build(document.BuildInput{
		Nonce:          nonce,
		CryptoMaterial: []document.CryptoMaterialItem{{ID: receipt.SigningKeyID, Format: receipt.SigningKeyFormat, Data: hex.EncodeToString(pub)}},
	}, func(data [64]byte) (string, []byte, error) {
		report := make([]byte, 1184)
		copy(report[0x50:], data[:])
		return document.SEVSNPReportV1Format, report, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func testPublisher(t *testing.T) (*Publisher, *ReviewInput) {
	t.Helper()
	signer := testSigner(t)
	base := time.Date(2026, 12, 11, 18, 0, 0, 0, time.UTC)
	pub, err := NewPublisher(signer, sourceFunc(func(_ context.Context, nonce []byte) ([]byte, error) {
		return testDocument(t, signer.pubKeyDER, nonce), nil
	}), []byte("{\n  \"example\": true\n}\n"), "", "")
	if err != nil {
		t.Fatal(err)
	}
	pub.now = func() time.Time { return base.Add(3 * time.Second) }
	pub.random = bytes.NewReader(bytes.Repeat([]byte{7}, 32))
	in := &ReviewInput{Repo: "owner/project", PrevTag: "v1", CurrentTag: "v2", SystemPrompt: []byte("test system prompt\n"), FileContext: []byte("diff --git a/a b/a\n-old\n+new\n"), StartedAt: base, CompletedAt: base.Add(time.Second), Result: &ReviewResult{
		Provider: "openai", Endpoint: "https://api.openai.com", Model: "test-model", Summary: "a change", Malicious: "unclear",
		RequestBody: []byte(`{"model":"test-model","messages":[]}`), ResponseBody: []byte(`{"choices":[]}`),
	}}
	return pub, in
}

func TestSignReviewBundleWithoutUploads(t *testing.T) {
	pub, in := testPublisher(t)
	pub.rekorURL, pub.mockLogURL = "https://rekor.invalid", "https://capture.invalid"
	pub.httpClient = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Fatal("signing made a log request")
		return nil, nil
	})}
	bundle, err := pub.SignReview(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Rekor != nil || bundle.Version != receipt.BundleVersion {
		t.Fatalf("unexpected bundle: %+v", bundle)
	}
	payload, err := base64.StdEncoding.DecodeString(bundle.Envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var statement receipt.Statement
	if err := json.Unmarshal(payload, &statement); err != nil {
		t.Fatal(err)
	}
	p := statement.Predicate
	if p.ConfigSHA256 != receipt.Hash(pub.config) || p.AttestationSHA256 != receipt.Hash(bundle.Evidence.Attestation) || p.RequestSHA256 != receipt.Hash(in.Result.RequestBody) || p.ResponseSHA256 != receipt.Hash(in.Result.ResponseBody) || p.FileContextSHA256 != receipt.Hash(in.FileContext) || p.SystemPromptSHA256 != receipt.Hash(in.SystemPrompt) {
		t.Fatal("evidence hashes do not bind exact saved bytes")
	}
	if p.TS != pub.now().Format(time.RFC3339Nano) || p.StartedAt != in.StartedAt.Format(time.RFC3339Nano) {
		t.Fatal("did not record enclave clock")
	}
	sig, err := base64.StdEncoding.DecodeString(bundle.Envelope.Signatures[0].Sig)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(receipt.PAE(bundle.Envelope.PayloadType, payload))
	if !ecdsa.VerifyASN1(&pub.signer.key.PublicKey, digest[:], sig) {
		t.Fatal("invalid DSSE signature")
	}
	payload[len(payload)-1] ^= 1
	digest = sha256.Sum256(receipt.PAE(bundle.Envelope.PayloadType, payload))
	if ecdsa.VerifyASN1(&pub.signer.key.PublicKey, digest[:], sig) {
		t.Fatal("altered payload still verifies")
	}
	// Archive encoding must preserve every byte, including config whitespace.
	encoded, _ := json.Marshal(bundle)
	var decoded receipt.Bundle
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.Evidence.Config, pub.config) || !bytes.Equal(decoded.Evidence.Attestation, bundle.Evidence.Attestation) {
		t.Fatal("JSON round trip rewrote evidence")
	}
}

func TestLogRecordStaysSmallWithLargeSavedContextAndReply(t *testing.T) {
	pub, in := testPublisher(t)
	in.SystemPrompt = []byte(strings.Repeat("system prompt\n", 10000))
	omitted := make([]string, 10000)
	for i := range omitted {
		omitted[i] = fmt.Sprintf("%05d-%s.go", i, strings.Repeat("long-name-", 20))
	}
	var err error
	in.FileContext, err = json.Marshal(receipt.FileContext{Diff: []byte(strings.Repeat("+changed code\n", 100000)), OmittedFiles: omitted})
	if err != nil {
		t.Fatal(err)
	}
	final := "Final answer unchanged: <safe> λ\n"
	answer, err := json.Marshal(map[string]string{"malicious": "no", "malicious_reasoning": strings.Repeat("visible reasoning ", 100000), "summary": final})
	if err != nil {
		t.Fatal(err)
	}
	in.Result.ResponseBody, err = json.Marshal(map[string]any{"choices": []any{map[string]any{"message": chatMessage{Role: "assistant", Content: string(answer)}}}})
	if err != nil {
		t.Fatal(err)
	}
	in.Result.Summary, in.Result.Malicious = final, "no"
	in.Result.Truncated, in.Result.OmittedFiles = true, omitted
	bundle, err := pub.SignReview(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pub.LogRequest(bundle.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if len(packet) > 8<<10 {
		t.Fatalf("large source data leaked into log request: %d bytes", len(packet))
	}
	payload, _ := base64.StdEncoding.DecodeString(bundle.Envelope.Payload)
	var statement receipt.Statement
	if err := json.Unmarshal(payload, &statement); err != nil {
		t.Fatal(err)
	}
	p := statement.Predicate
	if p.ReviewText != final || p.Malicious != "no" || p.ResponseSHA256 != receipt.Hash(in.Result.ResponseBody) || p.SystemPromptSHA256 != receipt.Hash(in.SystemPrompt) || p.FileContextSHA256 != receipt.Hash(in.FileContext) {
		t.Fatal("lost exact final answer or saved-data hashes")
	}
	if bytes.Contains(payload, []byte("omitted_files")) || bytes.Contains(payload, []byte("malicious_reasoning")) || bytes.Contains(payload, []byte("visible reasoning")) {
		t.Fatal("log contains full omissions or reasoning")
	}
	if !bytes.Equal(bundle.Evidence.FileContext, in.FileContext) || !bytes.Equal(bundle.Evidence.SystemPrompt, in.SystemPrompt) || !bytes.Equal(bundle.Evidence.Response, in.Result.ResponseBody) {
		t.Fatal("registry evidence changed original bytes")
	}
	t.Logf("log request %d bytes; context %d; prompt %d; full reply %d", len(packet), len(in.FileContext), len(in.SystemPrompt), len(in.Result.ResponseBody))
}

func TestSignReviewCollectsFreshPostReviewQuote(t *testing.T) {
	publisher, input := testPublisher(t)
	publisher.random = bytes.NewReader(append(bytes.Repeat([]byte{7}, 32), bytes.Repeat([]byte{9}, 32)...))
	var nonces [][]byte
	var quotes [][]byte
	publisher.attestation = sourceFunc(func(ctx context.Context, nonce []byte) ([]byte, error) {
		if len(input.Result.ResponseBody) == 0 || input.CompletedAt.IsZero() {
			t.Error("collected quote before review completed")
		}
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 45*time.Second {
			t.Error("quote collection has no bounded deadline")
		}
		nonces = append(nonces, bytes.Clone(nonce))
		quote := testDocument(t, publisher.signer.pubKeyDER, nonce)
		quotes = append(quotes, quote)
		return quote, nil
	})
	timestamps := 0
	publisher.now = func() time.Time {
		timestamps++
		if len(quotes) != timestamps {
			t.Error("issued receipt timestamp before collecting a fresh quote")
		}
		return input.CompletedAt.Add(time.Second)
	}
	for i := 0; i < 2; i++ {
		bundle, err := publisher.SignReview(context.Background(), input)
		if err != nil {
			t.Fatal(err)
		}
		payload, err := base64.StdEncoding.DecodeString(bundle.Envelope.Payload)
		if err != nil {
			t.Fatal(err)
		}
		var statement receipt.Statement
		if err := json.Unmarshal(payload, &statement); err != nil {
			t.Fatal(err)
		}
		if statement.Predicate.AttestationNonce != hex.EncodeToString(nonces[i]) || statement.Predicate.AttestationSHA256 != receipt.Hash(quotes[i]) || !bytes.Equal(bundle.Evidence.Attestation, quotes[i]) {
			t.Fatal("receipt did not bind the fresh quote and nonce")
		}
	}
	if len(nonces) != 2 || len(nonces[0]) != 32 || bytes.Equal(nonces[0], nonces[1]) {
		t.Fatal("reused quote nonce")
	}
}

func TestSignReviewRefusesIncompleteOrMismatchedEvidence(t *testing.T) {
	for _, name := range []string{"nil input", "missing result", "missing context", "missing prompt", "empty final", "large final", "bad verdict", "missing request", "missing response", "wrong key", "wrong nonce", "bad quote", "quote failure", "random failure", "clock backwards", "zero start", "completion before start"} {
		t.Run(name, func(t *testing.T) {
			pub, in := testPublisher(t)
			switch name {
			case "nil input":
				in = nil
			case "missing context":
				in.FileContext = nil
			case "missing prompt":
				in.SystemPrompt = nil
			case "empty final":
				in.Result.Summary = ""
			case "large final":
				in.Result.Summary = strings.Repeat("x", receipt.MaxReviewTextBytes+1)
			case "bad verdict":
				in.Result.Malicious = "maybe"
			case "missing request":
				in.Result.RequestBody = nil
			case "missing result":
				in.Result = nil
			case "missing response":
				in.Result.ResponseBody = nil
			case "wrong key":
				other := testSigner(t)
				pub.attestation = sourceFunc(func(_ context.Context, n []byte) ([]byte, error) { return testDocument(t, other.pubKeyDER, n), nil })
			case "wrong nonce":
				pub.attestation = sourceFunc(func(context.Context, []byte) ([]byte, error) {
					return testDocument(t, pub.signer.pubKeyDER, bytes.Repeat([]byte{9}, 32)), nil
				})
			case "zero start":
				in.StartedAt = time.Time{}
			case "completion before start":
				in.CompletedAt = in.StartedAt.Add(-time.Second)
			case "bad quote":
				pub.attestation = sourceFunc(func(context.Context, []byte) ([]byte, error) { return []byte(`{}`), nil })
			case "quote failure":
				pub.attestation = sourceFunc(func(context.Context, []byte) ([]byte, error) { return nil, errors.New("no collateral") })
			case "random failure":
				pub.random = strings.NewReader("")
			case "clock backwards":
				pub.now = func() time.Time { return in.StartedAt.Add(-time.Second) }
			}
			if b, err := pub.SignReview(context.Background(), in); err == nil || b != nil {
				t.Fatal("signed without valid local evidence")
			}
		})
	}
}

func TestExplicitRekorPublication(t *testing.T) {
	pub, in := testPublisher(t)
	var got map[string]any
	uuid := strings.Repeat("a", 80)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/v1/log/entries" {
			t.Errorf("bad log request %s %s", r.Method, r.URL)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{uuid: map[string]any{"logIndex": 1}})
	}))
	defer server.Close()
	pub.rekorURL = server.URL
	bundle, err := pub.SignReview(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := pub.LogRequest(bundle.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	bundle.Rekor, err = pub.UploadLog(context.Background(), packet)
	if err != nil {
		t.Fatal(err)
	}
	if bundle.Rekor == nil || !strings.HasSuffix(bundle.Rekor.URL, uuid) || got["kind"] != "intoto" {
		t.Fatal("did not retain log receipt")
	}
	if strings.Contains(string(bundle.Rekor.Entry), "Bearer") {
		t.Fatal("credential in log receipt")
	}
}

func TestFailedUploadDoesNotMutateSignedBundle(t *testing.T) {
	pub, in := testPublisher(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(503) }))
	defer server.Close()
	pub.rekorURL = server.URL
	bundle, err := pub.SignReview(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	before, _ := json.Marshal(bundle)
	packet, err := pub.LogRequest(bundle.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if entry, err := pub.UploadLog(context.Background(), packet); err == nil || entry != nil {
		t.Fatal("claimed publication succeeded")
	}
	after, _ := json.Marshal(bundle)
	if !bytes.Equal(before, after) {
		t.Fatal("upload mutated saved bundle")
	}
}

func TestSignerRejectsBadKeysAndDigests(t *testing.T) {
	p := filepath.Join(t.TempDir(), "bad.pem")
	for _, data := range []string{"no pem", "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----"} {
		if err := os.WriteFile(p, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadSigner(p); err == nil {
			t.Fatal("accepted bad key")
		}
	}
	if _, err := testSigner(t).SignDigest([]byte("short")); err == nil {
		t.Fatal("accepted wrong digest size")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSocketAttestationRequestAndLimit(t *testing.T) {
	source := newSocketAttestation()
	nonce := bytes.Repeat([]byte{8}, 32)
	source.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/.well-known/tinfoil-attestation/v3" || r.URL.Query().Get("nonce") != hex.EncodeToString(nonce) {
			t.Fatalf("wrong attestation request: %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("raw proof"))}, nil
	})
	got, err := source.Collect(context.Background(), nonce)
	if err != nil || string(got) != "raw proof" {
		t.Fatal(got, err)
	}
	if _, err := source.Collect(context.Background(), nonce[:3]); err == nil {
		t.Fatal("accepted short nonce")
	}
	if _, err := readLimited(strings.NewReader("1234"), 3); err == nil {
		t.Fatal("accepted oversized response")
	}
}
