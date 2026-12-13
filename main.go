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

	"github.com/tinfoilsh/verifiable-reviewer/receipt"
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
	publisher, err := NewPublisher(signer, newSocketAttestation(), config, cfg.RekorURL, cfg.MockTransparencyLogURL, cfg.MockRegistryURL)
	if err != nil {
		log.Fatalf("publisher: %v", err)
	}
	if cfg.RekorURL == "" && cfg.MockTransparencyLogURL == "" && cfg.MockRegistryURL == "" {
		log.Println("no upload URL configured: receipt bundles are returned only")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.Handle("/review", requireAPIKey(cfg.ReviewerAPIKey, handleReview(NewGitHubFetcher(), NewOpenAILLMClient(cfg.OpenAIAPIKey), publisher)))
	srv := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 16 * time.Minute, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10}
	log.Println("listening on :8080")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server: %v", err)
	}
}

func requireAPIKey(want string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Authorization")
		got, ok := strings.CutPrefix(header, "Bearer ")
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
	Provider   string `json:"provider,omitempty"`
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
	if r.Provider != "" && r.Provider != "openai" {
		return fmt.Errorf("this reviewer supports only provider openai")
	}
	return nil
}

type diffFetcher interface {
	FetchDiff(context.Context, string, string, string) ([]byte, error)
}
type reviewModel interface {
	SummarizeDiff(context.Context, []File, *ReviewContext) (*ReviewResult, error)
}
type reviewPublisher interface {
	PublishReview(context.Context, *ReviewInput) (*receipt.Bundle, error)
}

func handleReview(gh diffFetcher, model reviewModel, publisher reviewPublisher) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeError(w, http.StatusMethodNotAllowed, "POST only")
			return
		}
		body, err := readLimited(r.Body, 16<<10)
		if err != nil {
			writeError(w, http.StatusBadRequest, "request body is too large or unreadable")
			return
		}
		var req reviewRequest
		if err := decodeJSON(body, &req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid review request")
			return
		}
		if err := req.validate(); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 15*time.Minute)
		defer cancel()
		startedAt := time.Now()
		diff, err := gh.FetchDiff(ctx, req.Repo, req.PrevTag, req.CurrentTag)
		if err != nil {
			log.Printf("review fetch failed: %v", err)
			writeError(w, http.StatusBadGateway, "diff fetch failed")
			return
		}
		files := splitUnifiedDiff(diff)
		if len(files) == 0 {
			writeError(w, http.StatusUnprocessableEntity, "diff contained no file changes")
			return
		}
		result, err := model.SummarizeDiff(ctx, files, &ReviewContext{Repo: req.Repo, Prev: req.PrevTag, Current: req.CurrentTag})
		if err != nil {
			log.Printf("model call failed: %v", err)
			writeError(w, http.StatusBadGateway, "model call failed")
			return
		}
		bundle, err := publisher.PublishReview(ctx, &ReviewInput{Repo: req.Repo, PrevTag: req.PrevTag, CurrentTag: req.CurrentTag, DiffBytes: diff, Result: result, StartedAt: startedAt, CompletedAt: time.Now()})
		if err != nil && bundle == nil {
			log.Printf("receipt failed: %v", err)
			writeError(w, http.StatusBadGateway, "receipt creation failed")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err != nil {
			log.Printf("receipt publication failed: %v", err)
			w.Header().Set("X-Receipt-Publication", "failed")
			w.WriteHeader(http.StatusBadGateway)
		}
		if err := json.NewEncoder(w).Encode(bundle); err != nil {
			log.Printf("writing receipt bundle: %v", err)
		}
	})
}

func writeError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
