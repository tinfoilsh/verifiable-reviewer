package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

type sourceFunc func(context.Context, []byte) ([]byte, error)

func (f sourceFunc) Collect(ctx context.Context, nonce []byte) ([]byte, error) { return f(ctx, nonce) }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// This is explicitly a PARSABLE but unauthenticated CPU quote for local unit
// tests. The real offline verifier must reject it; these tests never forge or
// bypass hardware trust.
func testDocument(t *testing.T, in document.BuildInput) []byte {
	t.Helper()
	raw, err := document.Build(in, func(data [64]byte) (string, []byte, error) {
		report := make([]byte, 1184)
		copy(report[0x50:], data[:])
		return document.SEVSNPReportV1Format, report, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func internalDocument(t *testing.T, nonce []byte) []byte {
	return testDocument(t, document.BuildInput{Internal: true, Nonce: nonce, IssuedAt: time.Now()})
}

func TestSocketAttestationRequestAndLimit(t *testing.T) {
	source := newSocketAttestation()
	nonce := bytes.Repeat([]byte{8}, 32)
	source.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != "/.well-known/tinfoil-attestation/v3/internal" || r.URL.Query().Get("nonce") != hex.EncodeToString(nonce) {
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

func TestAttestKeepsOnlyADocumentThatBindsTheStatement(t *testing.T) {
	statement := []byte(`{"repo":"owner/project"}`)
	var asked []byte
	raw, err := attest(context.Background(), sourceFunc(func(_ context.Context, nonce []byte) ([]byte, error) {
		asked = nonce
		return internalDocument(t, nonce), nil
	}), statement)
	if err != nil || !bytes.Equal(asked, receipt.Nonce(statement)) {
		t.Fatal("did not ask for a document that binds the statement", err)
	}
	if _, err := document.ParseInternal(raw, receipt.Nonce(statement)); err != nil {
		t.Fatal(err)
	}
	for name, answer := range map[string]func(nonce []byte) []byte{
		"another statement": func([]byte) []byte { return internalDocument(t, receipt.Nonce([]byte("other"))) },
		"no time":           func(nonce []byte) []byte { return testDocument(t, document.BuildInput{Nonce: nonce}) },
		"not a document":    func([]byte) []byte { return []byte("raw proof") },
	} {
		if _, err := attest(context.Background(), sourceFunc(func(_ context.Context, nonce []byte) ([]byte, error) {
			return answer(nonce), nil
		}), statement); err == nil {
			t.Fatalf("kept a document that binds %s", name)
		}
	}
}
