package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

func TestReviewRejectsBadRequests(t *testing.T) {
	for _, body := range []string{
		`{"repo":"owner/project","prev_tag":"v1","current_tag":"v2","ts":"yesterday"}`,
		`{"repo":"owner/project","Repo":"other/project","prev_tag":"v1","current_tag":"v2"}`,
		`{"repo":"owner/project","repo":"other/project","prev_tag":"v1","current_tag":"v2"}`,
		`{"repo":"owner/../project","prev_tag":"v1","current_tag":"v2"}`,
		`{"repo":"owner/project","prev_tag":"v1?bad","current_tag":"v2"}`,
		`{"repo":"owner/project","prev_tag":"v1","current_tag":"v2"} {}`,
		`{}`, `null`, `[]`, strings.Repeat("x", (16<<10)+1),
	} {
		t.Run(body[:min(len(body), 70)], func(t *testing.T) {
			s, gh, _, pub, store := serviceFixture()
			response := httptest.NewRecorder()
			s.ServeHTTP(response, httptest.NewRequest("POST", "/review", strings.NewReader(body)))
			if response.Code != 400 || gh.called || pub.checked != 0 || store.checked != 0 || len(store.posted) != 0 {
				t.Fatal("bad request started work", response.Code)
			}
		})
	}
}

func TestReviewRejectsMethodsBeforeDependencies(t *testing.T) {
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		s, gh, _, pub, store := serviceFixture()
		response := httptest.NewRecorder()
		s.ServeHTTP(response, httptest.NewRequest(method, "/review", nil))
		if response.Code != 405 || response.Header().Get("Allow") != "POST" || gh.called || pub.checked != 0 || store.checked != 0 {
			t.Fatal("invalid method reached dependencies")
		}
	}
}

func TestBearerAuthentication(t *testing.T) {
	for _, header := range []string{"", "secret", "Basic secret", "Bearer wrong", "Bearer secret"} {
		called := false
		h := requireAPIKey("secret", http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
		r := httptest.NewRequest("POST", "/review", nil)
		r.Header.Set("Authorization", header)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if called != (header == "Bearer secret") {
			t.Fatalf("bad authentication decision for %q", header)
		}
	}
}

func TestProviderArchivesExactBodies(t *testing.T) {
	client := NewOpenAILLMClient("test-secret")
	raw := `{"choices":[{"message":{"role":"assistant","content":"{\"malicious\":\"no\",\"malicious_reasoning\":\"fine\",\"summary\":\"changed\"}"}}]}`
	var sent []byte
	client.httpClient.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://api.openai.com/v1/chat/completions" || r.Header.Get("Authorization") != "Bearer test-secret" {
			t.Fatal("wrong endpoint or auth")
		}
		sent, _ = io.ReadAll(r.Body)
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(raw))}, nil
	})
	result, err := client.SummarizeDiff(context.Background(), []File{{Path: "a", Patch: "+x"}}, &ReviewContext{Repo: "owner/project", Prev: "v1", Current: "v2"})
	if err != nil {
		t.Fatal(err)
	}
	var request chatRequest
	if err := json.Unmarshal(sent, &request); err != nil || request.Model != openAIModel || len(request.Messages) != 2 || request.Messages[0].Role != "system" || request.Messages[0].Content != systemPrompt {
		t.Fatal("request did not use the fixed model and embedded system prompt")
	}
	if string(result.RequestBody) != string(sent) || string(result.ResponseBody) != raw || result.Model != openAIModel || result.Summary != "changed" {
		t.Fatal("did not preserve exact successful call")
	}
	if strings.Contains(string(result.RequestBody), "test-secret") {
		t.Fatal("saved credentials")
	}
}

func TestModelFailureNeverProducesResult(t *testing.T) {
	for _, response := range []string{`{}`, `{"choices":[{"message":{"content":"not json"}}]}`, `{"choices":[{"message":{"content":"{\"malicious\":\"maybe\",\"summary\":\"x\"}"}}]}`} {
		client := NewOpenAILLMClient("")
		client.httpClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(response))}, nil
		})
		if result, err := client.SummarizeDiff(context.Background(), nil, nil); err == nil || result != nil {
			t.Fatal("model failure produced a result")
		}
	}
}

func TestModelRejectsLongFinalWithoutTrimming(t *testing.T) {
	answer, err := json.Marshal(map[string]string{"malicious": "no", "summary": strings.Repeat("x", receipt.MaxReviewTextBytes+1)})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"choices": []any{map[string]any{"message": chatMessage{Content: string(answer)}}}})
	if err != nil {
		t.Fatal(err)
	}
	client := NewOpenAILLMClient("test")
	client.httpClient.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	})
	if result, err := client.SummarizeDiff(context.Background(), []File{{Path: "a", Patch: "+x"}}, nil); err == nil || result != nil {
		t.Fatal("silently trimmed or accepted a long final answer")
	}
}

func TestConfigRequiresOnlyOpenAIAndConfiguredServices(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "test")
	t.Setenv("REVIEWER_API_KEY", "test")
	t.Setenv("REKOR_URL", "https://rekor.example")
	t.Setenv("MOCK_TRANSPARENCY_LOG_URL", "")
	t.Setenv("MOCK_REGISTRY_URL", "http://registry.example/reviews")
	t.Setenv("TINFOIL_API_KEY", "")
	cfg, err := LoadConfig()
	if err != nil || cfg.RekorURL != "https://rekor.example" || cfg.OpenAIAPIKey != "test" || cfg.ReviewerAPIKey != "test" {
		t.Fatal(cfg, err)
	}
	for _, origin := range []string{"http://rekor.example", "https://user@rekor.example", "https://rekor.example/path", "https://rekor.example?x=1"} {
		t.Setenv("REKOR_URL", origin)
		if _, err := LoadConfig(); err == nil {
			t.Fatalf("accepted %s", origin)
		}
	}
}

func TestPackingReportsOmissions(t *testing.T) {
	text, truncated, omitted := packFiles([]File{{Path: "small", Patch: "+a"}, {Path: "large", Patch: strings.Repeat("z", 1000)}}, 100, 90)
	if !truncated || len(omitted) != 1 || omitted[0] != "large" || !strings.Contains(text, "+a") {
		t.Fatal("lost truncation disclosure")
	}
}
