package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

// The enclave only posts a final record to the registry.
type recordStore interface {
	Check(context.Context) error
	Post(context.Context, receipt.ReviewRecord) error
}

type registryClient struct {
	url    string
	client *http.Client
}

func newRegistryClient(target string) (*registryClient, error) {
	if err := validateRegistryURL(target); err != nil {
		return nil, err
	}
	return &registryClient{url: target, client: &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *registryClient) Check(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.url, nil)
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("registry reachability: %w", err)
	}
	defer resp.Body.Close()
	if (resp.StatusCode < 200 || resp.StatusCode >= 300) && resp.StatusCode != http.StatusMethodNotAllowed {
		return fmt.Errorf("registry HTTP %d", resp.StatusCode)
	}
	return nil
}

func (c *registryClient) Post(ctx context.Context, record receipt.ReviewRecord) error {
	body, err := json.Marshal(record)
	if err != nil {
		return err
	}
	if int64(len(body)) > receipt.MaxRecordBytes {
		return fmt.Errorf("registry record is too large")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("registry upload: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("registry HTTP %d", resp.StatusCode)
	}
	return nil
}
