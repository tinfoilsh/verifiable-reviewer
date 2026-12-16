package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

const signingKeyPath = "/run/tinfoil/keys/" + receipt.SigningKeyID + "/private_key.pem"

// Signer holds the key the enclave makes for this workload at each boot. Every
// attestation document endorses its public half.
type Signer struct{ key *ecdsa.PrivateKey }

func loadSigner(path string) (*Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading signing key: %w", err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("signing key must be one PKCS#8 PRIVATE KEY block")
	}
	private, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing signing key: %w", err)
	}
	key, ok := private.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("signing key must be ECDSA P-256")
	}
	return &Signer{key: key}, nil
}

// Sign signs the SHA-256 of statement.
func (s *Signer) Sign(statement []byte) ([]byte, error) {
	digest := sha256.Sum256(statement)
	return ecdsa.SignASN1(rand.Reader, s.key, digest[:])
}
