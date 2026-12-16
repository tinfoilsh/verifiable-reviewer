package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

func testSigner(t *testing.T) *Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &Signer{key: key}
}

func keyFile(t *testing.T, key any, blockType string, trailer string) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "private_key.pem")
	data := append(pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), trailer...)
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSignerSignsTheStatementHashWithTheKeyOnDisk(t *testing.T) {
	key := testSigner(t).key
	signer, err := loadSigner(keyFile(t, key, "PRIVATE KEY", "\n"))
	if err != nil {
		t.Fatal(err)
	}
	statement := []byte(`{"repo":"owner/project"}`)
	signature, err := signer.Sign(statement)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(statement)
	if !ecdsa.VerifyASN1(&key.PublicKey, digest[:], signature) {
		t.Fatal("the key on disk did not sign the statement hash")
	}
	other := sha256.Sum256([]byte(`{"repo":"other/project"}`))
	if ecdsa.VerifyASN1(&key.PublicKey, other[:], signature) {
		t.Fatal("the signature covers another statement")
	}
}

func TestSignerRefusesOtherKeyFiles(t *testing.T) {
	p256 := testSigner(t).key
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{
		"missing":       filepath.Join(t.TempDir(), "private_key.pem"),
		"another curve": keyFile(t, p384, "PRIVATE KEY", ""),
		"another kind":  keyFile(t, ed, "PRIVATE KEY", ""),
		"another block": keyFile(t, p256, "EC PRIVATE KEY", ""),
		"trailing data": keyFile(t, p256, "PRIVATE KEY", "more"),
	} {
		if _, err := loadSigner(path); err == nil {
			t.Errorf("loaded a key file with %s", name)
		}
	}
}
