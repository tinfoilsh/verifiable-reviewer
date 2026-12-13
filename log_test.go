package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMockReceivesExactlyTheRekorRequest(t *testing.T) {
	publisher, input := testPublisher(t)
	bundle, err := publisher.PublishReview(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	var rekorBody, captureBody []byte
	rekorCalls := 0
	rekor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rekorCalls++
		if r.Method != "POST" || r.URL.Path != "/api/v1/log/entries" {
			t.Error("wrong Rekor request")
		}
		rekorBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{strings.Repeat("a", 80): map[string]any{"logIndex": 1}})
	}))
	defer rekor.Close()
	capture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.RequestURI() != "/capture?tag=review" {
			t.Error("did not use the full capture URL")
		}
		if r.Header.Get("Content-Type") != "application/json" {
			t.Error("wrong content type")
		}
		captureBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer capture.Close()

	publisher.rekorURL = rekor.URL
	if entry, err := publisher.pushToLog(context.Background(), bundle.Envelope); err != nil || entry == nil {
		t.Fatalf("Rekor-shaped local response: %v", err)
	}
	publisher.mockLogURL = capture.URL + "/capture?tag=review"
	if entry, err := publisher.pushToLog(context.Background(), bundle.Envelope); err != nil || entry != nil {
		t.Fatalf("capture response must need no special body: %v", err)
	}
	if len(captureBody) == 0 || !bytes.Equal(rekorBody, captureBody) {
		t.Fatal("capture did not receive the exact same JSON as Rekor")
	}
	if rekorCalls != 1 {
		t.Fatal("capture URL did not override Rekor")
	}
}

func TestReviewPostsToCaptureURL(t *testing.T) {
	publisher, input := testPublisher(t)
	var captured struct {
		Kind string `json:"kind"`
		Spec struct {
			Content struct {
				Envelope string `json:"envelope"`
			} `json:"content"`
		} `json:"spec"`
	}
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if err := json.NewDecoder(r.Body).Decode(&captured); err != nil {
			t.Error(err)
		}
		_, _ = w.Write([]byte("stored"))
	}))
	defer server.Close()
	publisher.mockLogURL = server.URL + "/records"
	bundle, err := publisher.PublishReview(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	if calls != 1 || bundle == nil || bundle.Rekor != nil || captured.Kind != "intoto" {
		t.Fatal("review did not produce a signed receipt and send the log request")
	}
	envelope, _ := json.Marshal(bundle.Envelope)
	if captured.Spec.Content.Envelope != string(envelope) {
		t.Fatal("captured request does not contain the returned signed receipt")
	}
}

func TestCaptureFailureKeepsBundleAndDoesNotFallBack(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			publisher, input := testPublisher(t)
			rekorCalls := 0
			rekor := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { rekorCalls++ }))
			defer rekor.Close()
			capture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", rekor.URL)
				w.WriteHeader(status)
			}))
			defer capture.Close()
			publisher.rekorURL, publisher.mockLogURL = rekor.URL, capture.URL
			bundle, err := publisher.PublishReview(context.Background(), input)
			if err == nil || bundle == nil || bundle.Rekor != nil {
				t.Fatal("capture failure lost signed bundle or reported success")
			}
			if rekorCalls != 0 {
				t.Fatal("followed a redirect or fell back to Rekor")
			}
		})
	}
}

func TestCaptureURLConfiguration(t *testing.T) {
	t.Setenv("MOCK_REGISTRY_URL", "")
	t.Setenv("OPENAI_API_KEY", "test")
	t.Setenv("REVIEWER_API_KEY", "test")
	t.Setenv("REKOR_URL", "https://rekor.example")
	for _, value := range []string{"http://127.0.0.1:9000/capture", "https://capture.example/records?tag=review"} {
		t.Setenv("MOCK_TRANSPARENCY_LOG_URL", value)
		config, err := LoadConfig()
		if err != nil || config.MockTransparencyLogURL != value {
			t.Fatalf("capture URL: %v", err)
		}
	}
	for _, value := range []string{"/relative", "file:///tmp/log", "https:///missing-host", "https://user:pass@capture.example", "https://capture.example/#fragment"} {
		t.Setenv("MOCK_TRANSPARENCY_LOG_URL", value)
		if _, err := LoadConfig(); err == nil {
			t.Fatalf("accepted invalid capture URL %q", value)
		}
	}
}
