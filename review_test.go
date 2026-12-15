package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

const validReviewBody = `{"repo":"owner/project","prev_tag":"v1","current_tag":"v2"}`

type fakeDiff struct {
	data   []byte
	err    error
	called bool
	hook   func(context.Context)
}

func (f *fakeDiff) FetchDiff(ctx context.Context, _, _, _ string) ([]byte, error) {
	f.called = true
	if f.hook != nil {
		f.hook(ctx)
	}
	if f.data != nil {
		return f.data, f.err
	}
	return []byte("diff --git a/a b/a\n-old\n+new\n"), f.err
}

type fakeModel struct {
	result *ReviewResult
	err    error
	called bool
}

func (f *fakeModel) SummarizeDiff(context.Context, []File, *ReviewContext) (*ReviewResult, error) {
	f.called = true
	if f.result != nil {
		return f.result, f.err
	}
	return &ReviewResult{}, f.err
}

type fakePublisher struct {
	checkErr, errorSign, errorPrepare, errorLog error
	checked, signed, prepared, uploaded         int
	input                                       *ReviewInput
}

func (f *fakePublisher) CheckLog(context.Context) error { f.checked++; return f.checkErr }
func (f *fakePublisher) SignReview(_ context.Context, in *ReviewInput) (*receipt.Bundle, error) {
	f.signed++
	f.input = in
	if in.CompletedAt.Before(in.StartedAt) {
		panic("clock order")
	}
	if f.errorSign != nil {
		return nil, f.errorSign
	}
	return &receipt.Bundle{Version: receipt.BundleVersion}, nil
}
func (f *fakePublisher) LogRequest(receipt.Envelope) (json.RawMessage, error) {
	f.prepared++
	return json.RawMessage(`{"kind":"intoto"}`), f.errorPrepare
}
func (f *fakePublisher) UploadLog(context.Context, json.RawMessage) (*receipt.RekorReceipt, error) {
	f.uploaded++
	return nil, f.errorLog
}

type fakeRecords struct {
	checkErr, postErr error
	checked           int
	posted            chan receipt.ReviewRecord
}

func newFakeRecords() *fakeRecords                 { return &fakeRecords{posted: make(chan receipt.ReviewRecord, 4)} }
func (f *fakeRecords) Check(context.Context) error { f.checked++; return f.checkErr }
func (f *fakeRecords) Post(_ context.Context, record receipt.ReviewRecord) error {
	f.posted <- record
	return f.postErr
}

func serviceFixture() (*reviewService, *fakeDiff, *fakeModel, *fakePublisher, *fakeRecords) {
	gh, model, pub, store := &fakeDiff{}, &fakeModel{}, &fakePublisher{}, newFakeRecords()
	return newReviewService(gh, model, pub, store), gh, model, pub, store
}

func TestReviewProvidesExactPromptAndFileContext(t *testing.T) {
	s, gh, model, pub, _ := serviceFixture()
	gh.data = append([]byte("diff --git a/a b/a\n+"), 0xff, '\n')
	model.result = &ReviewResult{OmittedFiles: []string{"large.go", "other.go"}}
	response := httptest.NewRecorder()
	s.ServeHTTP(response, httptest.NewRequest("POST", "/review", strings.NewReader(validReviewBody)))
	if response.Code != 202 {
		t.Fatal(response.Code)
	}
	s.wait.Wait()
	if pub.input == nil || !bytes.Equal(pub.input.SystemPrompt, []byte(systemPrompt)) {
		t.Fatal("lost the exact system prompt")
	}
	var context receipt.FileContext
	if err := json.Unmarshal(pub.input.FileContext, &context); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(context.Diff, gh.data) || strings.Join(context.OmittedFiles, ",") != "large.go,other.go" {
		t.Fatal("file context lost source bytes or omitted names")
	}
}

func TestReviewReturns202BeforeItFinishes(t *testing.T) {
	s, gh, _, _, store := serviceFixture()
	entered, release := make(chan struct{}), make(chan struct{})
	gh.hook = func(context.Context) { close(entered); <-release }
	defer s.wait.Wait()
	defer close(release)
	response := httptest.NewRecorder()
	s.ServeHTTP(response, httptest.NewRequest("POST", "/review", strings.NewReader(validReviewBody)))
	if response.Code != 202 {
		t.Fatal(response.Code, response.Body)
	}
	var reply map[string]string
	if err := json.Unmarshal(response.Body.Bytes(), &reply); err != nil || len(reply) != 1 || len(reply["id"]) != 64 {
		t.Fatal("not an ID-only reply", response.Body)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("review did not start")
	}
	select {
	case <-store.posted:
		t.Fatal("sent live work to registry")
	default:
	}
	busy := httptest.NewRecorder()
	s.ServeHTTP(busy, httptest.NewRequest("POST", "/review", strings.NewReader(validReviewBody)))
	if busy.Code != http.StatusServiceUnavailable {
		t.Fatal("accepted unbounded concurrent work")
	}
}

func TestRequestDisconnectDoesNotCancelReview(t *testing.T) {
	s, gh, _, _, store := serviceFixture()
	entered, release := make(chan struct{}), make(chan struct{})
	gh.hook = func(ctx context.Context) {
		close(entered)
		<-release
		if ctx.Err() != nil {
			t.Error("inherited request cancellation")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	response := httptest.NewRecorder()
	s.ServeHTTP(response, httptest.NewRequest("POST", "/review", strings.NewReader(validReviewBody)).WithContext(ctx))
	if response.Code != 202 {
		t.Fatal(response.Code)
	}
	<-entered
	cancel()
	close(release)
	s.wait.Wait()
	record := <-store.posted
	if record.Status != "done" || record.Bundle == nil || record.Review.Repo != "owner/project" {
		t.Fatal("lost result", record)
	}
	if len(store.posted) != 0 {
		t.Fatal("posted more than one record")
	}
}

func TestReviewPostsOneFinalRecord(t *testing.T) {
	for _, failure := range []string{"none", "fetch", "review", "sign", "prepare", "log", "registry"} {
		t.Run(failure, func(t *testing.T) {
			s, gh, model, pub, store := serviceFixture()
			err := errors.New("offline")
			switch failure {
			case "fetch":
				gh.err = err
			case "review":
				model.err = err
			case "sign":
				pub.errorSign = err
			case "prepare":
				pub.errorPrepare = err
			case "log":
				pub.errorLog = err
			case "registry":
				store.postErr = err
			}
			response := httptest.NewRecorder()
			s.ServeHTTP(response, httptest.NewRequest("POST", "/review", strings.NewReader(validReviewBody)))
			if response.Code != 202 {
				t.Fatal(response.Code)
			}
			s.wait.Wait()
			if len(store.posted) != 1 {
				t.Fatal("must post exactly once, not create/update jobs")
			}
			record := <-store.posted
			if record.FinishedAt.Before(record.StartedAt) {
				t.Fatal("bad record time order")
			}
			if failure == "none" || failure == "registry" {
				if record.Status != "done" || record.Bundle == nil || pub.uploaded != 1 {
					t.Fatal("wrong completed record")
				}
			} else {
				if record.Status != "failed" || record.Error == "" {
					t.Fatal("failure not recorded")
				}
				stage := failure
				if stage == "prepare" {
					stage = "log"
				}
				if record.Stage != stage {
					t.Fatal("wrong failure stage", record.Stage)
				}
			}
			if failure == "fetch" && (model.called || pub.signed != 0) {
				t.Fatal("continued after fetch failure")
			}
			if failure == "review" && pub.signed != 0 {
				t.Fatal("signed after model failure")
			}
			if failure == "prepare" || failure == "log" {
				if record.Bundle == nil {
					t.Fatal("lost signed receipt after log failure")
				}
			}
		})
	}
}

func TestUnreachableServicesRejectBeforeReview(t *testing.T) {
	for _, failure := range []string{"log", "registry"} {
		t.Run(failure, func(t *testing.T) {
			s, gh, model, pub, store := serviceFixture()
			if failure == "log" {
				pub.checkErr = errors.New("offline")
			} else {
				store.checkErr = errors.New("offline")
			}
			response := httptest.NewRecorder()
			s.ServeHTTP(response, httptest.NewRequest("POST", "/review", strings.NewReader(validReviewBody)))
			if response.Code != 503 || gh.called || model.called || pub.signed != 0 || len(store.posted) != 0 {
				t.Fatal("unreachable service accepted work")
			}
		})
	}
}
