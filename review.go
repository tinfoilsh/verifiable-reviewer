package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

type reviewPublisher interface {
	CheckLog(context.Context) error
	SignReview(context.Context, *ReviewInput) (*receipt.Bundle, error)
	LogRequest(receipt.Envelope) (json.RawMessage, error)
	UploadLog(context.Context, json.RawMessage) (*receipt.RekorReceipt, error)
}

// Active work stays in enclave memory.
type reviewService struct {
	gh        diffFetcher
	model     reviewModel
	publisher reviewPublisher
	registry  recordStore
	active    chan struct{}
	wait      sync.WaitGroup
}

func newReviewService(gh diffFetcher, model reviewModel, publisher reviewPublisher, registry recordStore) *reviewService {
	return &reviewService{gh: gh, model: model, publisher: publisher, registry: registry, active: make(chan struct{}, 1)}
}

func (s *reviewService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
	var request reviewRequest
	if err := decodeJSON(body, &request); err != nil {
		writeError(w, http.StatusBadRequest, "invalid review request")
		return
	}
	if err := request.validate(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	select {
	case s.active <- struct{}{}:
	default:
		writeError(w, http.StatusServiceUnavailable, "reviewer is busy; try again later")
		return
	}
	accepted := false
	defer func() {
		if !accepted {
			<-s.active
		}
	}()
	probe, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if err := s.publisher.CheckLog(probe); err != nil {
		writeError(w, http.StatusServiceUnavailable, "log is unavailable; review not accepted")
		return
	}
	if err := s.registry.Check(probe); err != nil {
		writeError(w, http.StatusServiceUnavailable, "registry is unavailable; review not accepted")
		return
	}
	var id [32]byte
	if _, err := rand.Read(id[:]); err != nil {
		writeError(w, http.StatusInternalServerError, "could not start review")
		return
	}
	reviewID := hex.EncodeToString(id[:])
	s.wait.Add(1)
	go s.run(reviewID, request)
	accepted = true
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusAccepted)
	if err := json.NewEncoder(w).Encode(struct {
		ID string `json:"id"`
	}{reviewID}); err != nil {
		log.Printf("writing accepted review ID: %v", err)
	}
}

func (s *reviewService) run(id string, request reviewRequest) {
	defer s.wait.Done()
	defer func() { <-s.active }()
	// The caller can close its connection without canceling the review.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	record := receipt.ReviewRecord{ID: id, Review: receipt.ReviewRequest(request), StartedAt: time.Now().UTC()}
	bundle, stage, err := s.perform(ctx, request, record.StartedAt)
	record.Bundle = bundle
	record.FinishedAt = time.Now().UTC()
	if err != nil {
		record.Status = "failed"
		record.Stage = stage
		record.Error = err.Error()
	} else {
		record.Status = "done"
	}
	// One final POST, on success or failure.
	upload, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	if err := s.registry.Post(upload, record); err != nil {
		log.Printf("review %s final registry upload failed: %v", id, err)
	}
}

func (s *reviewService) perform(ctx context.Context, request reviewRequest, started time.Time) (*receipt.Bundle, string, error) {
	diff, err := s.gh.FetchDiff(ctx, request.Repo, request.PrevTag, request.CurrentTag)
	if err != nil {
		return nil, "fetch", err
	}
	files := splitUnifiedDiff(diff)
	if len(files) == 0 {
		return nil, "fetch", fmt.Errorf("diff contained no file changes")
	}
	review, err := s.model.SummarizeDiff(ctx, files, &ReviewContext{Repo: request.Repo, Prev: request.PrevTag, Current: request.CurrentTag})
	if err != nil {
		return nil, "review", err
	}
	completed := time.Now()
	bundle, err := s.publisher.SignReview(ctx, &ReviewInput{Repo: request.Repo, PrevTag: request.PrevTag, CurrentTag: request.CurrentTag, DiffBytes: diff, Result: review, StartedAt: started, CompletedAt: completed})
	if err != nil {
		return nil, "sign", err
	}
	body, err := s.publisher.LogRequest(bundle.Envelope)
	if err != nil {
		return bundle, "log", err
	}
	bundle.Rekor, err = s.publisher.UploadLog(ctx, body)
	if err != nil {
		return bundle, "log", err
	}
	return bundle, "", nil
}
