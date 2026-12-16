package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/tinfoilsh/verifiable-reviewer/diffpack"
	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

const llmRetries = 2

//go:embed system-prompt.md
var systemPrompt string

// ReviewContext describes what is being reviewed (used in the LLM prompt header).
type ReviewContext struct {
	Repo    string `json:"repo"`
	Prev    string `json:"prev"`
	Current string `json:"current"`
}

// ReviewResult is the parsed LLM judgment plus packaging metadata.
type ReviewResult struct {
	Malicious    string
	Reasoning    string
	Truncated    bool
	OmittedFiles []string
	// Exact successful HTTP bodies, saved outside the attested statement.
	RequestBody  []byte
	ResponseBody []byte
}

type chatMessage struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type chatRequest struct {
	Model    string        `json:"model"`
	Messages []chatMessage `json:"messages"`
}

type chatResponse struct {
	Choices []struct {
		Message chatMessage `json:"message"`
	} `json:"choices"`
}

// LLMClient speaks OpenAI-style chat completions to a pinned endpoint.
type LLMClient struct {
	httpClient *http.Client
	apiKey     string
}

// OpenAI is an explicit trusted party. The enclave proves which request it
// sent and reply it received, not what code OpenAI ran. Do not follow redirects
// with the bearer token or let a caller choose another endpoint.
func NewOpenAILLMClient(apiKey string) *LLMClient {
	return &LLMClient{
		httpClient: &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		apiKey:     apiKey,
	}
}

// SummarizeDiff packs files, calls the LLM with retries, and returns a parsed
// result. Returns an error if all retries fail.
func (c *LLMClient) SummarizeDiff(ctx context.Context, files []diffpack.File, rctx *ReviewContext) (*ReviewResult, error) {
	text, truncated, omitted := diffpack.Pack(files)

	var lastErr error
	for attempt := 1; attempt <= llmRetries; attempt++ {
		reply, err := c.callOnce(ctx, text, rctx)
		if err != nil {
			lastErr = err
			continue
		}
		parsed, err := parseJSONObject(reply.content)
		if err != nil {
			lastErr = err
			continue
		}
		verdict, ok := parsed["malicious"].(string)
		if !ok || (verdict != "yes" && verdict != "no" && verdict != "unclear") {
			lastErr = fmt.Errorf("model returned an invalid malicious verdict")
			continue
		}
		reasoning, ok := parsed["malicious_reasoning"].(string)
		if !ok || reasoning == "" || len(reasoning) > receipt.MaxReasoningBytes {
			lastErr = fmt.Errorf("model reasoning must be between 1 and %d bytes", receipt.MaxReasoningBytes)
			continue
		}
		return &ReviewResult{
			Malicious:    verdict,
			Reasoning:    reasoning,
			Truncated:    truncated,
			OmittedFiles: omitted,
			RequestBody:  reply.request,
			ResponseBody: reply.response,
		}, nil
	}
	return nil, fmt.Errorf("llm call failed after %d attempts: %w", llmRetries, lastErr)
}

type modelReply struct {
	content  string
	request  []byte
	response []byte
}

func (c *LLMClient) callOnce(ctx context.Context, text string, rctx *ReviewContext) (*modelReply, error) {
	header := ""
	if rctx != nil {
		if rctx.Repo != "" {
			header += fmt.Sprintf("Repository: %s\n", rctx.Repo)
		}
		if rctx.Prev != "" && rctx.Current != "" {
			header += fmt.Sprintf("Diff: %s → %s\n", rctx.Prev, rctx.Current)
		}
	}
	userMsg := text
	if header != "" {
		userMsg = header + "\n" + text
	}

	body, err := json.Marshal(chatRequest{
		Model: openAIModel,
		Messages: []chatMessage{
			{Role: "system", Content: systemPrompt},
			{Role: "user", Content: userMsg},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		openAIEndpoint+"/v1/chat/completions", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.apiKey)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := readLimited(resp.Body, 4<<20)
	if err != nil {
		return nil, fmt.Errorf("read response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("model HTTP status %d", resp.StatusCode)
	}

	var parsed chatResponse
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return nil, fmt.Errorf("unmarshal chat response: %w", err)
	}
	if len(parsed.Choices) == 0 {
		return nil, fmt.Errorf("no choices in response")
	}
	return &modelReply{content: parsed.Choices[0].Message.Content, request: body, response: respBody}, nil
}

// parseJSONObject decodes a JSON object, falling back to the first
// { … } slice if the LLM wraps it in stray text.
func parseJSONObject(s string) (map[string]any, error) {
	var out map[string]any
	if err := json.Unmarshal([]byte(s), &out); err == nil {
		return out, nil
	}
	start := strings.Index(s, "{")
	end := strings.LastIndex(s, "}")
	if start == -1 || end <= start {
		return nil, fmt.Errorf("no JSON object in LLM response")
	}
	if err := json.Unmarshal([]byte(s[start:end+1]), &out); err != nil {
		return nil, fmt.Errorf("parse JSON object: %w", err)
	}
	return out, nil
}
