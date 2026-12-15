package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

func TestMockReceivesExactlyTheRekorRequest(t *testing.T) {
	publisher, input := testPublisher(t)
	bundle, err := publisher.SignReview(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := publisher.LogRequest(bundle.Envelope)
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
		if r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Accept") != "application/json" {
			t.Error("wrong request headers")
		}
		captureBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer capture.Close()

	publisher.rekorURL = rekor.URL
	if entry, err := publisher.UploadLog(context.Background(), packet); err != nil || entry == nil {
		t.Fatalf("Rekor-shaped local response: %v", err)
	}
	publisher.mockLogURL = capture.URL + "/capture?tag=review"
	if entry, err := publisher.UploadLog(context.Background(), packet); err != nil || entry != nil {
		t.Fatalf("capture response must need no special body: %v", err)
	}
	if len(captureBody) == 0 || !bytes.Equal(rekorBody, captureBody) || !bytes.Equal(packet, captureBody) {
		t.Fatal("capture did not receive the exact same JSON as Rekor")
	}
	if rekorCalls != 1 {
		t.Fatal("capture URL did not override Rekor")
	}
	var entry struct {
		Kind       string `json:"kind"`
		APIVersion string `json:"apiVersion"`
		Spec       struct {
			PublicKey string `json:"publicKey"`
			Content   struct {
				Envelope string `json:"envelope"`
			} `json:"content"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(packet, &entry); err != nil {
		t.Fatal(err)
	}
	envelope, _ := json.Marshal(bundle.Envelope)
	if entry.Kind != "intoto" || entry.APIVersion != "0.0.1" || entry.Spec.Content.Envelope != string(envelope) || entry.Spec.PublicKey != base64.StdEncoding.EncodeToString(publisher.signer.PublicKeyPEM()) {
		t.Fatal("request does not bind the exact envelope and signing key in intoto 0.0.1 format")
	}
}

func TestLogRequestEnvelopeSizeLimit(t *testing.T) {
	publisher, _ := testPublisher(t)
	envelope := receipt.Envelope{PayloadType: receipt.PayloadType}
	empty, _ := json.Marshal(envelope)
	envelope.Payload = strings.Repeat("a", (95<<10)-len(empty))
	encoded, _ := json.Marshal(envelope)
	if len(encoded) != 95<<10 {
		t.Fatal("test does not exercise exact size boundary")
	}
	if _, err := publisher.LogRequest(envelope); err != nil {
		t.Fatalf("rejected envelope at cap: %v", err)
	}
	envelope.Payload += "a"
	if _, err := publisher.LogRequest(envelope); err == nil {
		t.Fatal("accepted envelope over cap")
	}
}

func TestCaptureFailureDoesNotFallBackOrFollowRedirects(t *testing.T) {
	for _, status := range []int{http.StatusServiceUnavailable, http.StatusFound, http.StatusTemporaryRedirect, http.StatusConflict} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			publisher, _ := testPublisher(t)
			rekorCalls := 0
			rekor := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { rekorCalls++ }))
			defer rekor.Close()
			capture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Location", rekor.URL)
				w.WriteHeader(status)
			}))
			defer capture.Close()
			publisher.rekorURL, publisher.mockLogURL = rekor.URL, capture.URL
			if entry, err := publisher.UploadLog(context.Background(), json.RawMessage(`{}`)); err == nil || entry != nil {
				t.Fatal("capture failure reported success")
			}
			if rekorCalls != 0 {
				t.Fatal("followed a redirect or fell back to Rekor")
			}
		})
	}
}

func TestUploadLogErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"unavailable", 503, "unavailable"},
		{"redirect", 302, `{}`},
		{"malformed", 201, `{`},
		{"empty map", 201, `{}`},
		{"two entries", 201, `{"a":{},"b":{}}`},
		{"invalid uuid", 200, `{"not-a-uuid":{}}`},
		{"oversized", 201, strings.Repeat("a", (2<<20)+1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publisher, _ := testPublisher(t)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer server.Close()
			publisher.rekorURL = server.URL
			if entry, err := publisher.UploadLog(context.Background(), json.RawMessage(`{}`)); err == nil || entry != nil {
				t.Fatal("accepted invalid log response")
			}
		})
	}
	publisher, _ := testPublisher(t)
	if _, err := publisher.UploadLog(context.Background(), json.RawMessage(`{}`)); err == nil {
		t.Fatal("missing log configuration silently skipped upload")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	publisher.mockLogURL = server.URL
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := publisher.UploadLog(ctx, json.RawMessage(`{}`)); err == nil {
		t.Fatal("ignored canceled upload")
	}
	server.Close()
	if _, err := publisher.UploadLog(context.Background(), json.RawMessage(`{}`)); err == nil {
		t.Fatal("ignored connection failure")
	}
}

func TestRekorConflictDoesNotReadOrResume(t *testing.T) {
	publisher, _ := testPublisher(t)
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost {
			t.Error("read external state")
		}
		w.Header().Set("Location", "/api/v1/log/entries/"+strings.Repeat("a", 80))
		w.WriteHeader(http.StatusConflict)
	}))
	defer server.Close()
	publisher.rekorURL = server.URL
	if _, err := publisher.UploadLog(context.Background(), json.RawMessage(`{}`)); err == nil {
		t.Fatal("accepted failed upload")
	}
	if calls != 1 {
		t.Fatal("retried or resumed an upload")
	}
}

func TestCheckLogPreflight(t *testing.T) {
	for _, mock := range []bool{false, true} {
		for _, status := range []int{200, 204, 299, 405, 301, 307, 400, 503} {
			t.Run(http.StatusText(status)+map[bool]string{false: "/real", true: "/mock"}[mock], func(t *testing.T) {
				publisher, _ := testPublisher(t)
				calls := 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls++
					method, path := "GET", "/api/v1/log"
					if mock {
						method, path = "HEAD", "/capture?tag=review"
					}
					if r.Method != method || r.URL.RequestURI() != path {
						t.Errorf("wrong preflight: %s %s", r.Method, r.URL)
					}
					w.Header().Set("Location", "/do-not-follow")
					w.WriteHeader(status)
					_, _ = io.WriteString(w, "not a JSON entry")
				}))
				defer server.Close()
				publisher.rekorURL = server.URL
				if mock {
					publisher.mockLogURL = server.URL + "/capture?tag=review"
					publisher.rekorURL = "http://127.0.0.1:1" // mock overrides real
				}
				err := publisher.CheckLog(context.Background())
				wantSuccess := (status >= 200 && status < 300) || status == 405
				if (err == nil) != wantSuccess || calls != 1 {
					t.Fatalf("preflight result: %v; calls=%d", err, calls)
				}
			})
		}
	}
}

func TestCheckLogDiscardsOnlyBoundedResponse(t *testing.T) {
	publisher, _ := testPublisher(t)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, strings.Repeat("a", 64<<10))
		w.(http.Flusher).Flush()
		// Keep the body open. Preflight must not wait to drain all of it.
		<-release
	}))
	defer server.Close()
	defer close(release)
	publisher.rekorURL = server.URL
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := publisher.CheckLog(ctx); err != nil {
		t.Fatalf("preflight waited beyond its bounded body read: %v", err)
	}
}

func TestCheckLogMissingUnavailableAndCanceled(t *testing.T) {
	publisher, _ := testPublisher(t)
	if err := publisher.CheckLog(context.Background()); err == nil {
		t.Fatal("missing log configuration passed preflight")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	publisher.rekorURL = server.URL
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := publisher.CheckLog(ctx); err == nil {
		t.Fatal("canceled preflight succeeded")
	}
	server.Close()
	if err := publisher.CheckLog(context.Background()); err == nil {
		t.Fatal("unreachable log passed preflight")
	}
}

func TestCaptureURLConfiguration(t *testing.T) {
	t.Setenv("MOCK_REGISTRY_URL", "http://127.0.0.1:9010")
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
