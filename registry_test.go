package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

func TestRegistryClientOnlyChecksThenPostsFinalRecord(t *testing.T) {
	var checks, posts atomic.Int32
	captured := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RequestURI() != "/reviews?test=1" {
			t.Error("changed configured URL", r.URL)
		}
		switch r.Method {
		case http.MethodHead:
			checks.Add(1)
			w.WriteHeader(200)
		case http.MethodPost:
			posts.Add(1)
			if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" {
				t.Error("bad headers")
			}
			body, _ := io.ReadAll(r.Body)
			captured <- body
			w.WriteHeader(201)
		default:
			t.Error("unexpected registry read/update", r.Method)
			w.WriteHeader(405)
		}
	}))
	defer server.Close()
	client, err := newRegistryClient(server.URL + "/reviews?test=1")
	if err != nil {
		t.Fatal(err)
	}
	if err := client.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	bundle := &receipt.Bundle{Version: receipt.BundleVersion, Evidence: receipt.Evidence{Attestation: []byte("raw attestation"), Config: []byte(`{}`), FileContext: []byte("raw context"), SystemPrompt: []byte("raw prompt"), Request: []byte("request"), Response: []byte("response")}}
	record := receipt.ReviewRecord{ID: strings.Repeat("a", 64), Review: receipt.ReviewRequest{Repo: "owner/repo", PrevTag: "v1", CurrentTag: "v2"}, Status: "done", StartedAt: time.Now(), FinishedAt: time.Now(), Bundle: bundle}
	if err := client.Post(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	var saved receipt.ReviewRecord
	if err := json.Unmarshal(<-captured, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.ID != record.ID || saved.Bundle == nil || string(saved.Bundle.Evidence.Attestation) != "raw attestation" || string(saved.Bundle.Evidence.FileContext) != "raw context" {
		t.Fatal("changed final evidence")
	}
	if checks.Load() != 1 || posts.Load() != 1 {
		t.Fatal("extra state-management requests")
	}
}

func TestRegistryClientFailsWithoutFollowingRedirectsOrRetrying(t *testing.T) {
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { redirected.Add(1); w.WriteHeader(200) }))
	defer target.Close()
	for _, status := range []int{302, 503} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				w.Header().Set("Location", target.URL)
				w.WriteHeader(status)
			}))
			defer server.Close()
			client, _ := newRegistryClient(server.URL)
			if err := client.Post(context.Background(), receipt.ReviewRecord{Status: "failed", Error: "offline"}); err == nil {
				t.Fatal("accepted failed upload")
			}
			if calls.Load() != 1 || redirected.Load() != 0 {
				t.Fatal("retried or followed redirect")
			}
			if err := client.Check(context.Background()); err == nil {
				t.Fatal("accepted failed preflight")
			}
		})
	}
}

func TestRegistryClientHonorsCancellation(t *testing.T) {
	client, _ := newRegistryClient("http://127.0.0.1:1/reviews")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := client.Check(ctx); err == nil {
		t.Fatal("ignored canceled check")
	}
	if err := client.Post(ctx, receipt.ReviewRecord{}); err == nil {
		t.Fatal("ignored canceled upload")
	}
}

func TestRegistryAndLogURLsRequired(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "test")
	t.Setenv("REVIEWER_API_KEY", "test")
	t.Setenv("REKOR_URL", "")
	t.Setenv("MOCK_TRANSPARENCY_LOG_URL", "")
	t.Setenv("MOCK_REGISTRY_URL", "")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("accepted missing destinations")
	}
	t.Setenv("MOCK_TRANSPARENCY_LOG_URL", "http://127.0.0.1:9010/log")
	if _, err := LoadConfig(); err == nil {
		t.Fatal("accepted missing registry")
	}
	for _, value := range []string{"http://127.0.0.1:9010/reviews", "https://capture.example/records?type=review"} {
		t.Setenv("MOCK_REGISTRY_URL", value)
		cfg, err := LoadConfig()
		if err != nil || cfg.MockRegistryURL != value {
			t.Fatal("valid registry URL rejected", err)
		}
	}
	for _, value := range []string{"", "/relative", "file:///tmp/registry", "https:///missing-host", "https://user:pass@capture.example", "https://capture.example/#fragment"} {
		t.Setenv("MOCK_REGISTRY_URL", value)
		if _, err := LoadConfig(); err == nil {
			t.Fatalf("accepted bad registry URL %q", value)
		}
	}
}
