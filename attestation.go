package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

const (
	attestationSocket = "/tinfoil/attestation.sock"
	// Only workloads inside the enclave can reach this route. Its document
	// binds the caller's nonce and the enclave's time.
	internalDocumentURL = "http://cvm/.well-known/tinfoil-attestation/v3/internal?nonce="
	maxAttestationBytes = 32 << 20
)

type attestationSource interface {
	Collect(context.Context, []byte) ([]byte, error)
}

type socketAttestation struct{ client *http.Client }

func newSocketAttestation() *socketAttestation {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", attestationSocket)
		},
	}
	return &socketAttestation{client: &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (s *socketAttestation) Collect(ctx context.Context, nonce []byte) ([]byte, error) {
	if len(nonce) != document.NonceSize {
		return nil, fmt.Errorf("attestation nonce must be %d bytes", document.NonceSize)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, internalDocumentURL+hex.EncodeToString(nonce), nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("local attestation: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("local attestation HTTP status %d", resp.StatusCode)
	}
	return readLimited(resp.Body, maxAttestationBytes)
}

// attest returns a document that binds statement and the enclave's time. It
// refuses an answer that binds anything else.
func attest(ctx context.Context, source attestationSource, statement []byte) ([]byte, error) {
	nonce := receipt.Nonce(statement)
	raw, err := source.Collect(ctx, nonce)
	if err != nil {
		return nil, err
	}
	if _, err := document.ParseInternal(raw, nonce); err != nil {
		return nil, fmt.Errorf("local attestation document: %w", err)
	}
	return raw, nil
}

func readLimited(reader io.Reader, max int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(reader, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, fmt.Errorf("response exceeds %d bytes", max)
	}
	return data, nil
}
