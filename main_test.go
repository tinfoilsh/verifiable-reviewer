package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

type fakeDiff struct {
	err    error
	called bool
}

func (f *fakeDiff) FetchDiff(context.Context, string, string, string) ([]byte, error) {
	f.called = true
	return []byte("diff --git a/a b/a\n-old\n+new\n"), f.err
}

type fakeModel struct {
	err    error
	called bool
}

func (f *fakeModel) SummarizeDiff(context.Context, []File, *ReviewContext) (*ReviewResult, error) {
	f.called = true
	return &ReviewResult{}, f.err
}

type fakePublisher struct {
	called     bool
	err        error
	keepBundle bool
}

func (f *fakePublisher) PublishReview(_ context.Context, in *ReviewInput) (*receipt.Bundle, error) {
	f.called = true
	if in.CompletedAt.Before(in.StartedAt) {
		panic("bad clock order")
	}
	if f.err != nil && !f.keepBundle {
		return nil, f.err
	}
	return &receipt.Bundle{Version: receipt.BundleVersion}, f.err
}

func TestReviewOnlySignsAfterSuccessfulWork(t *testing.T) {
	for _, stage := range []string{"success", "fetch fails", "model fails", "quote fails", "log fails"} {
		t.Run(stage, func(t *testing.T) {
			gh, model, pub := &fakeDiff{}, &fakeModel{}, &fakePublisher{}
			want := http.StatusOK
			switch stage {
			case "fetch fails":
				gh.err = errors.New("failed")
				want = 502
			case "model fails":
				model.err = errors.New("failed")
				want = 502
			case "quote fails":
				pub.err = errors.New("failed")
				want = 502
			case "log fails":
				pub.err = errors.New("failed")
				pub.keepBundle = true
				want = 502
			}
			w := httptest.NewRecorder()
			handleReview(gh, model, pub).ServeHTTP(w, httptest.NewRequest("POST", "/review", strings.NewReader(`{"repo":"owner/project","prev_tag":"v1","current_tag":"v2"}`)))
			if w.Code != want {
				t.Fatalf("status %d: %s", w.Code, w.Body)
			}
			if stage == "fetch fails" && (model.called || pub.called) {
				t.Fatal("kept going after failed fetch")
			}
			if stage == "model fails" && pub.called {
				t.Fatal("signed after failed model call")
			}
			if stage == "log fails" {
				var bundle receipt.Bundle
				if err := json.Unmarshal(w.Body.Bytes(), &bundle); err != nil || bundle.Version != 1 {
					t.Fatal("lost signed bundle on publication failure")
				}
				if w.Header().Get("X-Receipt-Publication") != "failed" {
					t.Fatal("missing publication failure flag")
				}
			}
		})
	}
}

func TestReviewRejectsCallerChosenEvidence(t *testing.T) {
	for _, body := range []string{
		`{"repo":"owner/project","prev_tag":"v1","current_tag":"v2","ts":"yesterday"}`,
		`{"repo":"owner/project","Repo":"other/project","prev_tag":"v1","current_tag":"v2"}`,
		`{"repo":"owner/project","repo":"other/project","prev_tag":"v1","current_tag":"v2"}`,
		`{"repo":"owner/project","prev_tag":"v1","current_tag":"v2","provider":"tinfoil"}`,
		`{"repo":"owner/project","prev_tag":"v1","current_tag":"v2","provider":"openai"}`,
		`{"repo":"owner/project","prev_tag":"v1","current_tag":"v2","provider":""}`,
		`{"repo":"owner/../project","prev_tag":"v1","current_tag":"v2"}`,
		`{"repo":"owner/project","prev_tag":"v1?bad","current_tag":"v2"}`,
		`{"repo":"owner/project","prev_tag":"v1","current_tag":"v2"} {}`,
		strings.Repeat("x", (16<<10)+1),
	} {
		t.Run(body[:min(len(body), 70)], func(t *testing.T) {
			gh, model, pub := &fakeDiff{}, &fakeModel{}, &fakePublisher{}
			w := httptest.NewRecorder()
			handleReview(gh, model, pub).ServeHTTP(w, httptest.NewRequest("POST", "/review", strings.NewReader(body)))
			if w.Code != 400 || gh.called || model.called || pub.called {
				t.Fatalf("invalid request executed: %d", w.Code)
			}
		})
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

func TestConfigRequiresOnlyOpenAIAndDefaultsPrivate(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "test")
	t.Setenv("REVIEWER_API_KEY", "test")
	t.Setenv("REKOR_URL", "")
	t.Setenv("MOCK_TRANSPARENCY_LOG_URL", "")
	t.Setenv("MOCK_REGISTRY_URL", "")
	t.Setenv("TINFOIL_API_KEY", "")
	cfg, err := LoadConfig()
	if err != nil || cfg.RekorURL != "" || cfg.OpenAIAPIKey != "test" || cfg.ReviewerAPIKey != "test" {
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
