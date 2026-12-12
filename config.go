package main

import (
	"bytes"
	_ "embed"
	"encoding/json/v2"
	"fmt"
	"net/url"
	"os"
)

// These pins are built into the reviewed binary, not supplied by the caller.
//
//go:embed reviewer-config.json
var reviewerConfigJSON []byte

type ProviderPin struct {
	Endpoint string `json:"endpoint"`
	Model    string `json:"model"`
}

type Config struct {
	OpenAIAPIKey   string
	ReviewerAPIKey string
	Provider       ProviderPin
	RekorURL       string
	// When set, send the same request to this full URL instead of Rekor.
	MockTransparencyLogURL string
}

func LoadConfig() (*Config, error) {
	openaiKey, reviewerKey := os.Getenv("OPENAI_API_KEY"), os.Getenv("REVIEWER_API_KEY")
	if openaiKey == "" || reviewerKey == "" {
		return nil, fmt.Errorf("OPENAI_API_KEY and REVIEWER_API_KEY are required")
	}
	var provider ProviderPin
	if err := decodeJSON(reviewerConfigJSON, &provider); err != nil {
		return nil, fmt.Errorf("reviewer-config.json: %w", err)
	}
	if err := validateOrigin(provider.Endpoint); err != nil || provider.Model == "" {
		return nil, fmt.Errorf("reviewer-config.json requires an HTTPS origin and a model")
	}
	rekorURL := os.Getenv("REKOR_URL")
	if rekorURL != "" {
		if err := validateOrigin(rekorURL); err != nil {
			return nil, fmt.Errorf("REKOR_URL: %w", err)
		}
	}
	mockURL := os.Getenv("MOCK_TRANSPARENCY_LOG_URL")
	if mockURL != "" {
		u, err := url.Parse(mockURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Fragment != "" {
			return nil, fmt.Errorf("MOCK_TRANSPARENCY_LOG_URL must be a full HTTP(S) URL without credentials or a fragment")
		}
	}
	return &Config{OpenAIAPIKey: openaiKey, ReviewerAPIKey: reviewerKey, Provider: provider, RekorURL: rekorURL, MockTransparencyLogURL: mockURL}, nil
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
