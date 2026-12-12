package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"

	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/verifiable-reviewer/internal/receipt"
)

const (
	attestationSocket   = "/tinfoil/attestation.sock"
	workloadConfigPath  = "/tinfoil/config.json"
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
	if len(nonce) != 32 {
		return nil, fmt.Errorf("attestation nonce must be 32 bytes")
	}
	u := "http://cvm/.well-known/tinfoil-attestation/v3?nonce=" + hex.EncodeToString(nonce)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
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

// checkOwnKey catches a missing/mis-mounted key before signing. Parsing is NOT
// CPU authentication: the independent auditor still runs full VerifyV3At.
func checkOwnKey(raw, nonce, publicKey []byte) error {
	doc, err := document.Parse(raw, nonce)
	if err != nil {
		return fmt.Errorf("parsing local v3 document: %w", err)
	}
	item, ok := doc.CryptoMaterialItem(receipt.SigningKeyID)
	if !ok || item.Format != receipt.SigningKeyFormat {
		return fmt.Errorf("local v3 document does not name the receipt signing key")
	}
	der, err := hex.DecodeString(item.Data)
	if err != nil || !bytes.Equal(der, publicKey) {
		return fmt.Errorf("local v3 receipt key does not match the mounted private key")
	}
	return nil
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
