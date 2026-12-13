// Package verify reads and checks portable review records.
package verify

import "github.com/tinfoilsh/verifiable-reviewer/receipt"

// Re-export the shared wire format so callers can use this package on its own.
// The server imports receipt directly and never imports this checker.
type (
	Bundle       = receipt.Bundle
	Evidence     = receipt.Evidence
	Envelope     = receipt.Envelope
	Signature    = receipt.Signature
	Statement    = receipt.Statement
	Subject      = receipt.Subject
	Predicate    = receipt.Predicate
	RekorReceipt = receipt.RekorReceipt
)

const (
	BundleVersion    = receipt.BundleVersion
	StatementType    = receipt.StatementType
	PayloadType      = receipt.PayloadType
	PredicateType    = receipt.PredicateType
	SigningKeyID     = receipt.SigningKeyID
	SigningKeyFormat = receipt.SigningKeyFormat
)
