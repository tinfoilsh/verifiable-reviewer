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
	OpenAIAPIKey    string
	ReviewerAPIKey  string
	MockRegistryURL string
}

func LoadConfig() (*Config, error) {
	openaiKey, reviewerKey := os.Getenv("OPENAI_API_KEY"), os.Getenv("REVIEWER_API_KEY")
	if openaiKey == "" || reviewerKey == "" {
		return nil, fmt.Errorf("OPENAI_API_KEY and REVIEWER_API_KEY are required")
	}
	registryURL := os.Getenv("MOCK_REGISTRY_URL")
	if err := validateRegistryURL(registryURL); err != nil {
		return nil, fmt.Errorf("MOCK_REGISTRY_URL: %w", err)
	}
	return &Config{OpenAIAPIKey: openaiKey, ReviewerAPIKey: reviewerKey, MockRegistryURL: registryURL}, nil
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

func decodeJSON(data []byte, target any) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || data[0] != '{' {
		return fmt.Errorf("expected one JSON object")
	}
	// v2 rejects duplicate names, case-variant aliases and trailing data.
	return json.Unmarshal(data, target, json.RejectUnknownMembers(true))
}
