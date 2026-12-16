// Package receipt defines what the reviewer signs and what it saves, without
// verification code. Byte slices are base64 in JSON so saving a bundle
// preserves its exact bytes.
package receipt

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

const MaxReasoningBytes = 4096

// SigningKeyID names the per-boot key that signs statements. Every attestation
// document endorses that key's public half under this ID.
const SigningKeyID = "receipts"

// Bundle is saved in the registry. Signature is an ASN.1 ECDSA P-256
// signature over the SHA-256 of Statement, by the key Attestation endorses.
// Attestation binds Statement, and Statement binds GitHub. Trace is bound by nothing.
type Bundle struct {
	Statement   []byte `json:"statement"`
	Signature   []byte `json:"signature"`
	Attestation []byte `json:"attestation"`
	GitHub      []byte `json:"github"`
	Trace       Trace  `json:"trace"`
}

// Trace records the model call: the exact bodies of the successful OpenAI
// request and its reply.
type Trace struct {
	Request  []byte `json:"request"`
	Response []byte `json:"response"`
}

// Statement is what the enclave signs: Nonce of its exact saved bytes is the
// nonce of the bundle's attestation document. Timestamp is the enclave's
// clock when the statement was written, in whole seconds.
type Statement struct {
	Timestamp    time.Time `json:"timestamp"`
	Repo         string    `json:"repo"`
	PrevTag      string    `json:"prev_tag"`
	CurrentTag   string    `json:"current_tag"`
	GitHubSHA256 string    `json:"github_sha256"`
	Malicious    string    `json:"malicious"`
	Reasoning    string    `json:"reasoning"`
}

// GitHub is what the review read: every fetched diff byte, whether files were
// left out of the model's input, and which. Diff is bytes so JSON preserves
// non-UTF-8 patches.
type GitHub struct {
	Diff         []byte   `json:"diff"`
	Truncated    bool     `json:"truncated"`
	OmittedFiles []string `json:"omitted_files"`
}

const MaxRecordBytes int64 = 192 << 20

type ReviewRequest struct {
	Repo       string `json:"repo"`
	PrevTag    string `json:"prev_tag"`
	CurrentTag string `json:"current_tag"`
}

// A registry record is posted once, after the enclave finishes an attempt.
// Everything outside the bundle is plain metadata that nothing attests.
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

// Nonce is the nonce that the attestation document for statement binds.
func Nonce(statement []byte) []byte {
	sum := sha256.Sum256(statement)
	return sum[:]
}

func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
