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
)

const receiptKeyPath = "/run/tinfoil/keys/receipts/private_key.pem"

// Signer holds the dedicated per-boot workload key, not the TLS key. Its public
// half must appear as "receipts" in each saved v3 document.
type Signer struct {
	key       *ecdsa.PrivateKey
	pubKeyDER []byte
}

func NewSigner() (*Signer, error) { return loadSigner(receiptKeyPath) }

func loadSigner(path string) (*Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading receipt key: %w", err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("receipt key must be one PKCS#8 PRIVATE KEY block")
	}
	private, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing receipt key: %w", err)
	}
	key, ok := private.(*ecdsa.PrivateKey)
	if !ok || key.Curve != elliptic.P256() {
		return nil, fmt.Errorf("receipt key must be ECDSA P-256")
	}
	pub, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, err
	}
	return &Signer{key: key, pubKeyDER: pub}, nil
}

func (s *Signer) SignDigest(digest []byte) ([]byte, error) {
	if len(digest) != sha256.Size {
		return nil, fmt.Errorf("receipt digest must be SHA-256")
	}
	return ecdsa.SignASN1(rand.Reader, s.key, digest)
}

func (s *Signer) PublicKeyPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: s.pubKeyDER})
}
