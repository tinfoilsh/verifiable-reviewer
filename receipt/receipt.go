// Package receipt defines the shared receipt format, without verification code.
// Byte slices are base64 in JSON so saving a bundle preserves its exact bytes.
package receipt

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

const (
	BundleVersion      = 2
	StatementType      = "https://in-toto.io/Statement/v1"
	PayloadType        = "application/vnd.in-toto+json"
	PredicateType      = "https://tinfoil.sh/predicate/code-review/v3"
	SigningKeyID       = "receipts"
	SigningKeyFormat   = "https://tinfoil.sh/key/spki/v1"
	MaxReviewTextBytes = 4096
)

// Bundle is saved in the registry. Only its small signed envelope goes to the log.
type Bundle struct {
	Version  int           `json:"version"`
	Envelope Envelope      `json:"envelope"`
	Evidence Evidence      `json:"evidence"`
	Rekor    *RekorReceipt `json:"rekor,omitempty"`
}

type Evidence struct {
	Attestation  []byte `json:"attestation"`
	Config       []byte `json:"config"`
	SystemPrompt []byte `json:"system_prompt"`
	FileContext  []byte `json:"file_context"`
	Request      []byte `json:"request"`
	Response     []byte `json:"response"`
}

// FileContext is the current producer's context: all fetched diffs together,
// plus the omitted-file list. Diff is bytes so JSON preserves non-UTF-8 patches.
// The signer treats the encoded context as opaque bytes, ready for a future harness.
type FileContext struct {
	Diff         []byte   `json:"diff"`
	OmittedFiles []string `json:"omitted_files"`
}

type Envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []Signature `json:"signatures"`
}

type Signature struct {
	Sig   string `json:"sig"`
	KeyID string `json:"keyid,omitempty"`
}

type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Predicate describes an operation, not a claim that the external model's
// answer was correct. TS is the enclave clock just after collecting the quote;
// StartedAt and CompletedAt bound the review work according to the same clock.
type Predicate struct {
	Repo               string `json:"repo"`
	PrevTag            string `json:"prev_tag"`
	CurrentTag         string `json:"current_tag"`
	SystemPromptSHA256 string `json:"system_prompt_sha256"`
	FileContextSHA256  string `json:"file_context_sha256"`
	FileContextBytes   int    `json:"file_context_bytes"`
	ReviewText         string `json:"review_text"`
	Malicious          string `json:"malicious"`
	Provider           string `json:"provider"`
	Endpoint           string `json:"endpoint"`
	Model              string `json:"model"`
	Truncated          bool   `json:"truncated"`
	StartedAt          string `json:"started_at"`
	CompletedAt        string `json:"completed_at"`
	TS                 string `json:"ts"`
	ConfigSHA256       string `json:"config_sha256"`
	AttestationSHA256  string `json:"attestation_sha256"`
	AttestationNonce   string `json:"attestation_nonce"`
	SigningKeyID       string `json:"signing_key_id"`
	RequestSHA256      string `json:"request_sha256"`
	ResponseSHA256     string `json:"response_sha256"`
}

// RekorReceipt saves the log's response as evidence, not as a trusted yes/no
// answer. An auditor must authenticate it against an independently trusted log
// key before treating a log time as an outside time bound.
type RekorReceipt struct {
	URL   string          `json:"url"`
	Entry json.RawMessage `json:"entry"`
}

const MaxRecordBytes int64 = 192 << 20

type ReviewRequest struct {
	Repo       string `json:"repo"`
	PrevTag    string `json:"prev_tag"`
	CurrentTag string `json:"current_tag"`
}

// A registry record is posted once, after the enclave finishes an attempt.
// Status and error are plain metadata, not signed attestation evidence.
type ReviewRecord struct {
	ID         string        `json:"id"`
	Review     ReviewRequest `json:"review"`
	Status     string        `json:"status"`
	Stage      string        `json:"stage,omitempty"`
	Error      string        `json:"error,omitempty"`
	StartedAt  time.Time     `json:"started_at"`
	FinishedAt time.Time     `json:"finished_at"`
	Bundle     *Bundle       `json:"bundle,omitempty"`
}

// PAE is DSSE's pre-authentication encoding, over the exact payload bytes.
func PAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	return append([]byte(prefix), payload...)
}

func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
