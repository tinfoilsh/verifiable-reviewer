package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

func main() {
	log.SetFlags(0)
	cfg, err := LoadConfig()
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	signer, err := NewSigner()
	if err != nil {
		log.Fatalf("signer: %v", err)
	}
	config, err := os.ReadFile(workloadConfigPath)
	if err != nil {
		log.Fatalf("reading workload config: %v", err)
	}
	publisher, err := NewPublisher(signer, newSocketAttestation(), config, cfg.RekorURL, cfg.MockTransparencyLogURL)
	if err != nil {
		log.Fatalf("publisher: %v", err)
	}
	registry, err := newRegistryClient(cfg.MockRegistryURL)
	if err != nil {
		log.Fatalf("registry: %v", err)
	}
	reviewer := newReviewService(NewGitHubFetcher(), NewOpenAILLMClient(cfg.OpenAIAPIKey), publisher, registry)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.Handle("/review", requireAPIKey(cfg.ReviewerAPIKey, reviewer))
	srv := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	log.Println("listening on :8080")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server: %v", err)
	}
}

func requireAPIKey(want string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if want == "" || !ok || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

type reviewRequest struct {
	Repo       string `json:"repo"`
	PrevTag    string `json:"prev_tag"`
	CurrentTag string `json:"current_tag"`
}

var (
	repositoryName = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	releaseRef     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)
)

func (r reviewRequest) validate() error {
	if !repositoryName.MatchString(r.Repo) || strings.Contains(r.Repo, "..") {
		return fmt.Errorf("repo must be owner/repository")
	}
	for _, ref := range []string{r.PrevTag, r.CurrentTag} {
		if !releaseRef.MatchString(ref) || strings.Contains(ref, "..") || strings.Contains(ref, "//") || strings.HasSuffix(ref, "/") {
			return fmt.Errorf("prev_tag and current_tag must be release names or commit hashes")
		}
	}
	return nil
}

type diffFetcher interface {
	FetchDiff(context.Context, string, string, string) ([]byte, error)
}
type reviewModel interface {
	SummarizeDiff(context.Context, []File, *ReviewContext) (*ReviewResult, error)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
