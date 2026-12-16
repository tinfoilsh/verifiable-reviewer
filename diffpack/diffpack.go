// Package diffpack turns a fetched diff into the text the model reads. The
// same diff always gives the same text and leaves out the same files, so a
// reader can rerun it over a saved diff.
package diffpack

import (
	"fmt"
	"sort"
	"strings"
)

const (
	// OpenAI budget — big-context models, so truncation is a last resort
	// (the fetch cap is the outer bound).
	maxDiffChars    = 1_500_000
	targetDiffChars = 1_200_000
)

// File is one entry of a packaged diff: a path plus its unified-diff patch.
type File struct {
	Path  string `json:"path"`
	Patch string `json:"patch"`
}

// Split carves a multi-file unified diff into per-file entries
// for the LLM packer. Each entry's Patch retains the original `diff --git`
// header so the model sees full context.
func Split(diff []byte) []File {
	if len(diff) == 0 {
		return nil
	}

	var files []File
	var current *File
	var buf strings.Builder
	flush := func() {
		if current == nil {
			return
		}
		current.Patch = buf.String()
		files = append(files, *current)
	}

	for _, line := range strings.Split(string(diff), "\n") {
		if strings.HasPrefix(line, "diff --git ") {
			flush()
			current = &File{Path: extractDiffPath(line)}
			buf.Reset()
		}
		if current != nil {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	flush()
	return files
}

// extractDiffPath pulls the b-side path out of `diff --git a/<P> b/<P>`.
// Uses the first " b/" — fails only on the pathological case of a path
// containing " b/", which we accept.
func extractDiffPath(line string) string {
	i := strings.Index(line, " b/")
	if i < 0 {
		return ""
	}
	return line[i+3:]
}

// Pack renders files into the model's input, and reports whether files were
// left out to fit the budget, and which.
func Pack(files []File) (text string, truncated bool, omitted []string) {
	return pack(files, maxDiffChars, targetDiffChars)
}

// pack renders all files into a single text payload, smallest-first, up to the budget.
func pack(files []File, maxDiffChars, targetDiffChars int) (text string, truncated bool, omitted []string) {
	type rendered struct {
		path string
		text string
	}
	rs := make([]rendered, 0, len(files))
	total := 0
	for _, f := range files {
		patch := f.Patch
		if patch == "" {
			patch = "(no patch — binary or rename)"
		}
		body := fmt.Sprintf("--- %s ---\n%s", f.Path, patch)
		rs = append(rs, rendered{path: f.Path, text: body})
		total += len(body)
	}

	if total <= maxDiffChars {
		parts := make([]string, len(rs))
		for i, r := range rs {
			parts[i] = r.text
		}
		return strings.Join(parts, "\n\n"), false, nil
	}

	sort.SliceStable(rs, func(i, j int) bool { return len(rs[i].text) < len(rs[j].text) })
	var included []string
	used := 0
	for _, r := range rs {
		if used+len(r.text) <= targetDiffChars {
			included = append(included, r.text)
			used += len(r.text)
		} else {
			omitted = append(omitted, r.path)
		}
	}

	var noteLines []string
	noteLines = append(noteLines, "", fmt.Sprintf("# Truncated: %d large file(s) omitted:", len(omitted)))
	for _, p := range omitted {
		noteLines = append(noteLines, "# - "+p)
	}
	return strings.Join(included, "\n\n") + "\n" + strings.Join(noteLines, "\n"), true, omitted
}
