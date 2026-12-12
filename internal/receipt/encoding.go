package receipt

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// PAE is DSSE's pre-authentication encoding. The type and exact payload bytes
// are both signed; JSON must not be parsed and reserialized before this step.
func PAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	return append([]byte(prefix), payload...)
}

func Hash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
