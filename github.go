package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

const maxDiffBytes = 10 << 20 // 10 MiB

// GitHubFetcher pulls release diffs itself. The exact fetched bytes are saved
// in the receipt bundle: tag names and GitHub's rendering may change later.
type GitHubFetcher struct {
	httpClient *http.Client
}

func NewGitHubFetcher() *GitHubFetcher {
	return &GitHubFetcher{httpClient: &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil || (req.URL.Host != "github.com" && req.URL.Host != "codeload.github.com") {
			return fmt.Errorf("unexpected GitHub diff redirect")
		}
		return nil
	}}}
}

// FetchDiff returns the unified diff bytes for repo's prev..current compare URL.
// github.com 302s to codeload.github.com for the body — both must be on the
// shim's egress allowlist.
func (g *GitHubFetcher) FetchDiff(ctx context.Context, repo, prev, current string) ([]byte, error) {
	if err := (reviewRequest{Repo: repo, PrevTag: prev, CurrentTag: current}).validate(); err != nil {
		return nil, err
	}
	endpoint := fmt.Sprintf("https://github.com/%s/compare/%s...%s.diff",
		repo, url.PathEscape(prev), url.PathEscape(current))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/plain")

	resp, err := g.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", endpoint, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("github http %d for %s: %s", resp.StatusCode, endpoint, string(body))
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDiffBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read diff: %w", err)
	}
	if len(data) > maxDiffBytes {
		return nil, fmt.Errorf("diff exceeds %d bytes", maxDiffBytes)
	}
	return data, nil
}
