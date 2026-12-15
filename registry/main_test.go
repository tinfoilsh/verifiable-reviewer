package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

func fixtureRecord(status string) receipt.ReviewRecord {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	r := receipt.ReviewRecord{ID: strings.Repeat("a", 64), Review: receipt.ReviewRequest{Repo: "owner/repo", PrevTag: "v1", CurrentTag: "v2"}, Status: status, StartedAt: now, FinishedAt: now.Add(time.Second)}
	if status == "done" {
		r.Bundle = &receipt.Bundle{Version: receipt.BundleVersion, Evidence: receipt.Evidence{Attestation: []byte("exact proof"), FileContext: []byte("exact context")}}
	} else {
		r.Stage = "review"
		r.Error = "model unavailable"
	}
	return r
}

func call(s http.Handler, method, path string, body []byte) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest(method, path, bytes.NewReader(body)))
	return w
}

func TestRegistryStoresOnlyFinalImmutableRecords(t *testing.T) {
	dir := t.TempDir()
	store, err := openRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	record := fixtureRecord("done")
	raw, _ := json.Marshal(record)
	if w := call(store, "POST", "/reviews", raw); w.Code != 201 {
		t.Fatal(w.Code, w.Body)
	}
	if w := call(store, "POST", "/reviews", raw); w.Code != 201 {
		t.Fatal("same record retry failed", w.Code)
	}
	changed := record
	changed.Review.CurrentTag = "v3"
	other, _ := json.Marshal(changed)
	if w := call(store, "POST", "/reviews", other); w.Code != 409 {
		t.Fatal("overwrote immutable record", w.Code)
	}
	reopened, err := openRegistry(dir)
	if err != nil {
		t.Fatal(err)
	}
	w := call(reopened, "GET", "/reviews/"+record.ID, nil)
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), raw) {
		t.Fatal("lost exact stored record", w.Code)
	}
	w = call(reopened, "GET", "/reviews/"+record.ID+"/bundle", nil)
	var b receipt.Bundle
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil || w.Code != 200 || string(b.Evidence.Attestation) != "exact proof" {
		t.Fatal("lost bundle bytes", w.Code, err)
	}
	info, err := os.Stat(filepath.Join(dir, "reviews", record.ID+".json"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("bad file permissions", err)
	}
	for _, path := range []string{"/jobs", "/jobs/claim", "/jobs/" + record.ID, "/reviews/" + record.ID + "/retry"} {
		if w := call(store, "POST", path, []byte(`{}`)); w.Code < 400 {
			t.Fatal("state-management endpoint exists", path)
		}
	}
	for _, status := range []string{"queued", "running", "done"} {
		bad := fixtureRecord(status)
		bad.Bundle = nil
		data, _ := json.Marshal(bad)
		if w := call(store, "POST", "/reviews", data); w.Code != 400 {
			t.Fatal("accepted unfinished record", status, w.Code)
		}
	}
}

func TestRegistryKeepsFailuresAndSearchesFinalRecords(t *testing.T) {
	store, _ := openRegistry(t.TempDir())
	for _, status := range []string{"done", "failed"} {
		record := fixtureRecord(status)
		if status == "failed" {
			record.ID = strings.Repeat("b", 64)
		}
		raw, _ := json.Marshal(record)
		if w := call(store, "POST", "/reviews", raw); w.Code != 201 {
			t.Fatal(w.Code)
		}
	}
	for path, want := range map[string]int{"/reviews": 2, "/reviews?status=failed": 1, "/reviews?repo=owner/repo&prev_tag=v1&current_tag=v2": 2, "/reviews?repo=other/repo": 0, "/reviews?current_tag=v3": 0} {
		w := call(store, "GET", path, nil)
		var records []receipt.ReviewRecord
		if err := json.Unmarshal(w.Body.Bytes(), &records); err != nil || w.Code != 200 || len(records) != want {
			t.Fatal(path, w.Code, w.Body)
		}
		for _, r := range records {
			if r.Bundle != nil {
				t.Fatal("search copied full proof blobs")
			}
		}
	}
	if w := call(store, "GET", "/reviews/"+strings.Repeat("b", 64)+"/bundle", nil); w.Code != 404 {
		t.Fatal("failed attempt has fake bundle")
	}
}

func TestRegistryRejectsBadInputAndPaths(t *testing.T) {
	store, _ := openRegistry(t.TempDir())
	for _, raw := range []string{`{}`, `null`, `[]`, `{} {}`, `{"id":"../secret"}`, `{"unknown":true}`, `{"id":"a","id":"b"}`} {
		if w := call(store, "POST", "/reviews", []byte(raw)); w.Code != 400 {
			t.Fatal("accepted bad record", raw, w.Code)
		}
	}
	for _, path := range []string{"/reviews/../secret", "/reviews/not-an-id", "/reviews/" + strings.Repeat("a", 64) + "/../log"} {
		if w := call(store, "GET", path, nil); w.Code < 400 {
			t.Fatal("accepted bad path", path)
		}
	}
	if w := call(store, "HEAD", "/reviews", nil); w.Code != 200 {
		t.Fatal("preflight failed")
	}
	if w := call(store, "PATCH", "/reviews", []byte(`{}`)); w.Code != 405 {
		t.Fatal("allowed updates")
	}
}

func TestMockLogCapturesExactBytesWithoutProof(t *testing.T) {
	dir := t.TempDir()
	store, _ := openRegistry(dir)
	raw := []byte("{\n  \"kind\": \"intoto\", \"anything\": \"<raw>\"\n}\n")
	if w := call(store, "HEAD", "/log", nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := call(store, "POST", "/log", raw); w.Code != 204 || w.Body.Len() != 0 {
		t.Fatal("mock fabricated a proof", w.Code, w.Body)
	}
	reopened, _ := openRegistry(dir)
	w := call(reopened, "GET", "/log/"+receipt.Hash(raw), nil)
	if w.Code != 200 || !bytes.Equal(w.Body.Bytes(), raw) {
		t.Fatal("changed captured bytes")
	}
	w = call(reopened, "GET", "/log", nil)
	var ids []string
	if err := json.Unmarshal(w.Body.Bytes(), &ids); err != nil || len(ids) != 1 {
		t.Fatal(w.Body)
	}
	if w := call(store, "POST", "/log", []byte(strings.Repeat("x", (1<<20)+1))); w.Code != 400 {
		t.Fatal("accepted oversize capture")
	}
}

func TestRegistryHTTP(t *testing.T) {
	store, _ := openRegistry(t.TempDir())
	server := httptest.NewServer(store)
	defer server.Close()
	raw, _ := json.Marshal(fixtureRecord("done"))
	resp, err := server.Client().Post(server.URL+"/reviews", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 201 {
		t.Fatal(resp.StatusCode)
	}
	resp, err = server.Client().Get(server.URL + "/reviews?status=done")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if !bytes.Contains(body, []byte(`"status":"done"`)) {
		t.Fatal(string(body))
	}
}
