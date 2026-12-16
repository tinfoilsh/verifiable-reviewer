package diffpack

import (
	"strings"
	"testing"
)

func TestPackingReportsOmissions(t *testing.T) {
	text, truncated, omitted := pack([]File{{Path: "small", Patch: "+a"}, {Path: "large", Patch: strings.Repeat("z", 1000)}}, 100, 90)
	if !truncated || len(omitted) != 1 || omitted[0] != "large" || !strings.Contains(text, "+a") {
		t.Fatal("lost truncation disclosure")
	}
}

// A reader can rerun the packing over a saved diff: the same diff always
// leaves out the same files, in the same order.
func TestPackingIsDeterministic(t *testing.T) {
	patch := strings.Repeat("z", 60)
	diff := []byte("diff --git a/c b/c\n" + patch + "\ndiff --git a/a b/a\n" + patch + "\ndiff --git a/b b/b\n" + patch + "\ndiff --git a/small b/small\n+x\n")
	const want = "c,a,b"
	text, truncated, omitted := pack(Split(diff), 150, 120)
	if !truncated || strings.Join(omitted, ",") != want || !strings.Contains(text, "--- small ---") {
		t.Fatal("equal-sized files must be left out in diff order", omitted)
	}
	for range 20 {
		again, _, omittedAgain := pack(Split(diff), 150, 120)
		if again != text || strings.Join(omittedAgain, ",") != want {
			t.Fatal("packing the same diff gave a different result")
		}
	}
}
