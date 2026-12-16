package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/tinfoil-go/verify/document"
	"github.com/tinfoilsh/verifiable-reviewer/diffpack"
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

func (f *fakeModel) SummarizeDiff(context.Context, []diffpack.File, *ReviewContext) (*ReviewResult, error) {
	f.called = true
	if f.result != nil {
		return f.result, f.err
	}
	return &ReviewResult{}, f.err
}

type fakeAttestation struct {
	t     *testing.T
	err   error
	asked [][]byte
}

func (f *fakeAttestation) Collect(_ context.Context, nonce []byte) ([]byte, error) {
	f.asked = append(f.asked, nonce)
	if f.err != nil {
		return nil, f.err
	}
	return nonceDocument(f.t, nonce), nil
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

func serviceFixture(t *testing.T) (*reviewService, *fakeDiff, *fakeModel, *fakeAttestation, *fakeRecords) {
	gh, model, att, store := &fakeDiff{}, &fakeModel{}, &fakeAttestation{t: t}, newFakeRecords()
	return newReviewService(gh, model, testSigner(t), att, store), gh, model, att, store
}

func TestReviewAttestsWhatItReadAndWhatTheModelAnswered(t *testing.T) {
	s, gh, model, att, store := serviceFixture(t)
	gh.data = append([]byte("diff --git a/a b/a\n+"), 0xff, '\n')
	model.result = &ReviewResult{Malicious: "no", Reasoning: "only a rename", Truncated: true, OmittedFiles: []string{"large.go", "other.go"}, RequestBody: []byte("request"), ResponseBody: []byte("response")}
	response := httptest.NewRecorder()
	s.ServeHTTP(response, httptest.NewRequest("POST", "/review", strings.NewReader(validReviewBody)))
	if response.Code != 202 {
		t.Fatal(response.Code)
	}
	s.wait.Wait()
	bundle := (<-store.posted).Bundle
	if bundle == nil {
		t.Fatal("no bundle")
	}
	if len(att.asked) != 1 || !bytes.Equal(att.asked[0], receipt.Nonce(bundle.Statement)) {
		t.Fatal("the attestation document does not bind the saved statement bytes")
	}
	if _, err := document.Parse(bundle.Attestation, receipt.Nonce(bundle.Statement)); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(bundle.Statement)
	if !ecdsa.VerifyASN1(&s.signer.key.PublicKey, digest[:], bundle.Signature) {
		t.Fatal("the signature is not over the saved statement bytes")
	}
	var statement receipt.Statement
	if err := json.Unmarshal(bundle.Statement, &statement); err != nil {
		t.Fatal(err)
	}
	if age := time.Since(statement.Timestamp); age < 0 || age > time.Minute || !statement.Timestamp.Equal(statement.Timestamp.Truncate(time.Second)) {
		t.Fatalf("timestamp %s is not the current time in whole seconds", statement.Timestamp)
	}
	want := receipt.Statement{Timestamp: statement.Timestamp, Repo: "owner/project", PrevTag: "v1", CurrentTag: "v2", GitHubSHA256: receipt.Hash(bundle.GitHub), Malicious: "no", Reasoning: "only a rename"}
	if statement != want {
		t.Fatalf("statement %+v", statement)
	}
	var github receipt.GitHub
	if err := json.Unmarshal(bundle.GitHub, &github); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(github.Diff, gh.data) || !github.Truncated || strings.Join(github.OmittedFiles, ",") != "large.go,other.go" {
		t.Fatal("GitHub bytes lost source bytes, the truncation flag or the omitted names")
	}
	if string(bundle.Trace.Request) != "request" || string(bundle.Trace.Response) != "response" {
		t.Fatal("lost the model call")
	}
}

func TestReviewReturns202BeforeItFinishes(t *testing.T) {
	s, gh, _, _, store := serviceFixture(t)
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
	s, gh, _, _, store := serviceFixture(t)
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
	for _, failure := range []string{"none", "fetch", "review", "attest", "registry"} {
		t.Run(failure, func(t *testing.T) {
			s, gh, model, att, store := serviceFixture(t)
			err := errors.New("offline")
			switch failure {
			case "fetch":
				gh.err = err
			case "review":
				model.err = err
			case "attest":
				att.err = err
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
				if record.Status != "done" || record.Bundle == nil || len(att.asked) != 1 {
					t.Fatal("wrong completed record")
				}
				return
			}
			if record.Status != "failed" || record.Error == "" || record.Stage != failure || record.Bundle != nil {
				t.Fatal("failure not recorded", record.Stage)
			}
			if failure == "fetch" && model.called {
				t.Fatal("continued after fetch failure")
			}
			if failure != "attest" && len(att.asked) != 0 {
				t.Fatal("attested a review that did not finish")
			}
		})
	}
}

func TestUnreachableRegistryRejectsBeforeReview(t *testing.T) {
	s, gh, model, att, store := serviceFixture(t)
	store.checkErr = errors.New("offline")
	response := httptest.NewRecorder()
	s.ServeHTTP(response, httptest.NewRequest("POST", "/review", strings.NewReader(validReviewBody)))
	if response.Code != 503 || gh.called || model.called || len(att.asked) != 0 || len(store.posted) != 0 {
		t.Fatal("unreachable registry accepted work")
	}
}
