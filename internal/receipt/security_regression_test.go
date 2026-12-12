package receipt

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestAuditorArtifactsAreRequired(t *testing.T) {
	b, opts, _ := bindingFixture(t)
	if err := opts.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"config", "runtime", "platform"} {
		t.Run(name, func(t *testing.T) {
			candidate := opts
			switch name {
			case "config":
				candidate.Config = nil
			case "runtime":
				candidate.Runtime = nil
			case "platform":
				candidate.Platform = nil
			}
			if _, err := Verify(b, candidate); err == nil || !strings.Contains(err.Error(), "trusted "+name) {
				t.Fatalf("missing trust input accepted or wrong error: %v", err)
			}
		})
	}
}

func TestSignedPayloadRejectsCaseAliases(t *testing.T) {
	b, opts, _ := bindingFixture(t)
	payload, _ := base64.StdEncoding.DecodeString(b.Envelope.Payload)
	payload = []byte(strings.Replace(string(payload), `"ts":`, `"TS":"2000-01-01T00:00:00Z","ts":`, 1))
	b.Envelope.Payload = base64.StdEncoding.EncodeToString(payload)
	if _, _, _, err := checkReceiptBindings(b, opts); err == nil {
		t.Fatal("accepted case-variant time alias")
	}
}

func TestRekorShardedVirtualIndex(t *testing.T) {
	// The signed virtual entry index can exceed the physical shard's tree
	// size. The physical index in this one-leaf shard is still zero.
	b, key, spki, signedAt, now := logFixtureWithIndex(t, 1000)
	if _, err := verifyRekor(b, key, spki, signedAt, now); err != nil {
		t.Fatalf("valid signed sharded receipt rejected: %v", err)
	}
}
