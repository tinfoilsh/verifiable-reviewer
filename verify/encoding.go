package verify

import "github.com/tinfoilsh/verifiable-reviewer/receipt"

func PAE(payloadType string, payload []byte) []byte {
	return receipt.PAE(payloadType, payload)
}

func Hash(data []byte) string {
	return receipt.Hash(data)
}
