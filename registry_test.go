package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tinfoilsh/verifiable-reviewer/receipt"
	reviewverify "github.com/tinfoilsh/verifiable-reviewer/verify"
)

func takeUpload[T any](t *testing.T, captured <-chan T) T {
	t.Helper()
	select {
	case value := <-captured:
		return value
	default:
		t.Fatal("expected upload was not received")
		var zero T
		return zero
	}
}

func TestRegistryReceivesCompleteBundle(t *testing.T) {
	publisher, input := testPublisher(t)
	captured := make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.RequestURI() != "/records?type=review" {
			t.Error("wrong registry request")
		}
		if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Authorization") != "" {
			t.Error("wrong registry headers")
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		captured <- body
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()
	publisher.registryURL = server.URL + "/records?type=review"
	bundle, err := publisher.PublishReview(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	body := takeUpload(t, captured)
	expected, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(body, expected) {
		t.Fatal("registry did not receive the exact returned bundle")
	}
	decoded, err := reviewverify.DecodeBundle(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded.Evidence.Attestation) == 0 || !bytes.Equal(decoded.Evidence.Config, publisher.config) || !bytes.Equal(decoded.Evidence.Diff, input.DiffBytes) || !bytes.Equal(decoded.Evidence.Request, input.Result.RequestBody) || !bytes.Equal(decoded.Evidence.Response, input.Result.ResponseBody) {
		t.Fatal("registry copy lost supporting evidence")
	}
	if len(decoded.Envelope.Signatures) != 1 {
		t.Fatal("registry copy lost the signature")
	}
}

func TestRegistryCopyIncludesLogProof(t *testing.T) {
	publisher, input := testPublisher(t)
	uuid := strings.Repeat("a", 80)
	log := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{uuid: map[string]any{"logIndex": 1}})
	}))
	defer log.Close()
	captured := make(chan receipt.Bundle, 1)
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bundle receipt.Bundle
		if err := json.NewDecoder(r.Body).Decode(&bundle); err != nil {
			t.Error(err)
		}
		captured <- bundle
		w.WriteHeader(http.StatusNoContent)
	}))
	defer registry.Close()
	publisher.rekorURL, publisher.registryURL = log.URL, registry.URL
	bundle, err := publisher.PublishReview(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	stored := takeUpload(t, captured)
	if bundle.Rekor == nil || stored.Rekor == nil {
		t.Fatal("registry upload happened before attaching the log response")
	}
	// RawMessage outer whitespace is not signed and is compacted by JSON
	// marshaling. Compare the saved proof objects in their serialized form.
	wantProof, err := json.Marshal(bundle.Rekor)
	if err != nil {
		t.Fatal(err)
	}
	storedProof, err := json.Marshal(stored.Rekor)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(wantProof, storedProof) {
		t.Fatal("registry copy changed the log proof")
	}
}

func TestLogAndRegistryReceiveDifferentPayloads(t *testing.T) {
	publisher, input := testPublisher(t)
	logBody, registryBody := make(chan []byte, 1), make(chan []byte, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.URL.Path {
		case "/log":
			logBody <- body
		case "/registry":
			registryBody <- body
		default:
			t.Error("unexpected upload path")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	publisher.mockLogURL, publisher.registryURL = server.URL+"/log", server.URL+"/registry"
	bundle, err := publisher.PublishReview(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	var logEntry struct {
		Spec struct {
			Content struct {
				Envelope string `json:"envelope"`
			} `json:"content"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(takeUpload(t, logBody), &logEntry); err != nil {
		t.Fatal(err)
	}
	envelope, _ := json.Marshal(bundle.Envelope)
	if logEntry.Spec.Content.Envelope != string(envelope) {
		t.Fatal("log entry does not contain the signed review")
	}
	stored, err := reviewverify.DecodeBundle(takeUpload(t, registryBody))
	if err != nil {
		t.Fatal(err)
	}
	if stored.Envelope.Payload != bundle.Envelope.Payload || !bytes.Equal(stored.Evidence.Attestation, bundle.Evidence.Attestation) {
		t.Fatal("log and registry uploads do not describe the same review")
	}
}

func TestUploadFailuresStillAttemptBothDestinations(t *testing.T) {
	for _, statuses := range [][2]int{{503, 204}, {204, 503}, {503, 503}} {
		t.Run(http.StatusText(statuses[0])+"-"+http.StatusText(statuses[1]), func(t *testing.T) {
			publisher, input := testPublisher(t)
			var logCalls, registryCalls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/log" {
					logCalls.Add(1)
					w.WriteHeader(statuses[0])
				} else {
					registryCalls.Add(1)
					w.WriteHeader(statuses[1])
				}
			}))
			defer server.Close()
			publisher.mockLogURL, publisher.registryURL = server.URL+"/log", server.URL+"/registry"
			bundle, err := publisher.PublishReview(context.Background(), input)
			if err == nil || bundle == nil || len(bundle.Envelope.Signatures) != 1 {
				t.Fatal("upload failure lost bundle or returned success")
			}
			if logCalls.Load() != 1 || registryCalls.Load() != 1 {
				t.Fatal("one upload failure prevented the other upload")
			}
			if statuses[0] == 503 && !strings.Contains(err.Error(), "log submission") {
				t.Fatal("missing log error")
			}
			if statuses[1] == 503 && !strings.Contains(err.Error(), "registry upload") {
				t.Fatal("missing registry error")
			}
		})
	}
}

func TestRegistryRedirectIsNotFollowed(t *testing.T) {
	publisher, input := testPublisher(t)
	var redirected atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { redirected.Add(1); w.WriteHeader(200) }))
	defer target.Close()
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target.URL, http.StatusFound) }))
	defer registry.Close()
	publisher.registryURL = registry.URL
	bundle, err := publisher.PublishReview(context.Background(), input)
	if err == nil || bundle == nil || redirected.Load() != 0 {
		t.Fatal("registry redirect accepted or followed")
	}
}

func TestRegistryURLConfiguration(t *testing.T) {
	t.Setenv("OPENAI_API_KEY", "test")
	t.Setenv("REVIEWER_API_KEY", "test")
	t.Setenv("REKOR_URL", "")
	t.Setenv("MOCK_TRANSPARENCY_LOG_URL", "")
	for _, value := range []string{"", "http://127.0.0.1:9000/registry", "https://capture.example/records?type=review"} {
		t.Setenv("MOCK_REGISTRY_URL", value)
		config, err := LoadConfig()
		if err != nil || config.MockRegistryURL != value {
			t.Fatalf("registry URL: %v", err)
		}
	}
	for _, value := range []string{"/relative", "file:///tmp/registry", "https:///missing-host", "https://user:pass@capture.example", "https://capture.example/#fragment"} {
		t.Setenv("MOCK_REGISTRY_URL", value)
		if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "MOCK_REGISTRY_URL") {
			t.Fatalf("accepted registry URL %q: %v", value, err)
		}
	}
}
