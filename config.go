package main

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"os"
)

const (
	openAIEndpoint = "https://api.openai.com"
	openAIModel    = "gpt-5.6-sol"
)

type Config struct {
	OpenAIAPIKey   string
	ReviewerAPIKey string
	RekorURL       string
	// When set, send the same request to this full URL instead of Rekor.
	MockTransparencyLogURL string
	MockRegistryURL        string
}

func LoadConfig() (*Config, error) {
	openaiKey, reviewerKey := os.Getenv("OPENAI_API_KEY"), os.Getenv("REVIEWER_API_KEY")
	if openaiKey == "" || reviewerKey == "" {
		return nil, fmt.Errorf("OPENAI_API_KEY and REVIEWER_API_KEY are required")
	}
	rekorURL := os.Getenv("REKOR_URL")
	if rekorURL != "" {
		if err := validateOrigin(rekorURL); err != nil {
			return nil, fmt.Errorf("REKOR_URL: %w", err)
		}
	}
	mockURL := os.Getenv("MOCK_TRANSPARENCY_LOG_URL")
	if err := validateUploadURL(mockURL); err != nil {
		return nil, fmt.Errorf("MOCK_TRANSPARENCY_LOG_URL: %w", err)
	}
	if rekorURL == "" && mockURL == "" {
		return nil, fmt.Errorf("REKOR_URL or MOCK_TRANSPARENCY_LOG_URL is required")
	}
	registryURL := os.Getenv("MOCK_REGISTRY_URL")
	if err := validateRegistryURL(registryURL); err != nil {
		return nil, fmt.Errorf("MOCK_REGISTRY_URL: %w", err)
	}
	return &Config{OpenAIAPIKey: openaiKey, ReviewerAPIKey: reviewerKey, RekorURL: rekorURL, MockTransparencyLogURL: mockURL, MockRegistryURL: registryURL}, nil
}

func validateUploadURL(value string) error {
	if value == "" {
		return nil
	}
	u, err := url.Parse(value)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("must be a full HTTP(S) URL without credentials or a fragment")
	}
	return nil
}

func validateRegistryURL(value string) error {
	if value == "" {
		return fmt.Errorf("is required")
	}
	if err := validateUploadURL(value); err != nil {
		return err
	}
	return nil
}

func validateOrigin(value string) error {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("must be an HTTPS origin without credentials, path, query, or fragment")
	}
	return nil
}

func decodeJSON(data []byte, target any) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return fmt.Errorf("expected one JSON object")
	}
	// v2 rejects duplicate names, case-variant aliases and trailing data.
	return json.Unmarshal(data, target, json.RejectUnknownMembers(true))
}
