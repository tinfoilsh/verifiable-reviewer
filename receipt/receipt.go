// Package receipt defines what the reviewer attests and what it saves, without
// verification code. Byte slices are base64 in JSON so saving a bundle
// preserves its exact bytes.
package receipt

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

const MaxReasoningBytes = 4096

// Bundle is saved in the registry. Attestation binds Statement, and Statement
// binds GitHub. Request and Response record the model call and are bound by
// nothing.
type Bundle struct {
	Statement   []byte `json:"statement"`
	Attestation []byte `json:"attestation"`
	GitHub      []byte `json:"github"`
	Request     []byte `json:"request"`
	Response    []byte `json:"response"`
}

// Statement is what the enclave attests: Nonce of its exact saved bytes is the
// nonce of the bundle's attestation document.
type Statement struct {
	Repo         string `json:"repo"`
	PrevTag      string `json:"prev_tag"`
	CurrentTag   string `json:"current_tag"`
	GitHubSHA256 string `json:"github_sha256"`
	Malicious    string `json:"malicious"`
	Reasoning    string `json:"reasoning"`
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
