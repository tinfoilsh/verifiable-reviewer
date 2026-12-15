// registry is a local, append-only store for finished reviews and mock log
// captures.
package main

import (
	"bytes"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

var recordID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var errConflict = errors.New("record already exists with different content")

type registry struct {
	dir string
	mu  sync.Mutex
}

func openRegistry(dir string) (*registry, error) {
	for _, path := range []string{dir, filepath.Join(dir, "reviews"), filepath.Join(dir, "log")} {
		if err := os.MkdirAll(path, 0700); err != nil {
			return nil, err
		}
		info, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("not a plain directory: %s", path)
		}
		if err := os.Chmod(path, 0700); err != nil {
			return nil, err
		}
	}
	return &registry{dir: dir}, nil
}

// Install a complete file without replacing an existing record.
func saveOnce(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".record-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Link(file.Name(), path); err != nil {
		if !os.IsExist(err) {
			return err
		}
		existing, readErr := os.ReadFile(path)
		if readErr != nil {
			return readErr
		}
		if !bytes.Equal(existing, data) {
			return errConflict
		}
		return nil
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func readJSON(w http.ResponseWriter, r *http.Request, max int64, target any) ([]byte, bool) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, max))
	if err != nil {
		http.Error(w, "body is too large or unreadable", http.StatusBadRequest)
		return nil, false
	}
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 || trim[0] != '{' || jsonv2.Unmarshal(raw, target, jsonv2.RejectUnknownMembers(true)) != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return nil, false
	}
	return raw, true
}

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if v != nil {
		_ = json.NewEncoder(w).Encode(v)
	}
}

func (s *registry) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/healthz" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		w.WriteHeader(http.StatusOK)
		return
	}
	if r.URL.Path == "/reviews" {
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(http.StatusOK)
		case http.MethodPost:
			s.submit(w, r)
		case http.MethodGet:
			s.search(w, r)
		default:
			w.Header().Set("Allow", "GET, HEAD, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
		return
	}
	if strings.HasPrefix(r.URL.Path, "/reviews/") {
		if r.Method != http.MethodGet {
			http.Error(w, "read only", http.StatusMethodNotAllowed)
			return
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/reviews/"), "/")
		if !recordID.MatchString(parts[0]) || len(parts) > 2 || (len(parts) == 2 && parts[1] != "bundle") {
			http.NotFound(w, r)
			return
		}
		raw, err := os.ReadFile(filepath.Join(s.dir, "reviews", parts[0]+".json"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		if len(parts) == 2 {
			var record receipt.ReviewRecord
			if err := json.Unmarshal(raw, &record); err != nil {
				http.Error(w, "bad stored record", 500)
				return
			}
			if record.Bundle == nil {
				http.NotFound(w, r)
				return
			}
			respond(w, 200, record.Bundle)
		} else {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(raw)
		}
		return
	}
	if r.URL.Path == "/log" || strings.HasPrefix(r.URL.Path, "/log/") {
		s.captureLog(w, r)
		return
	}
	http.NotFound(w, r)
}

func (s *registry) submit(w http.ResponseWriter, r *http.Request) {
	var record receipt.ReviewRecord
	raw, ok := readJSON(w, r, receipt.MaxRecordBytes, &record)
	if !ok {
		return
	}
	if !recordID.MatchString(record.ID) || record.Review.Repo == "" || record.Review.PrevTag == "" || record.Review.CurrentTag == "" || record.StartedAt.IsZero() || record.FinishedAt.Before(record.StartedAt) {
		http.Error(w, "invalid finished record", 400)
		return
	}
	if (record.Status != "done" && record.Status != "failed") || (record.Status == "done" && (record.Bundle == nil || record.Error != "")) || (record.Status == "failed" && record.Error == "") {
		http.Error(w, "only final done or failed records are accepted", 400)
		return
	}
	s.mu.Lock()
	err := saveOnce(filepath.Join(s.dir, "reviews", record.ID+".json"), raw)
	s.mu.Unlock()
	if errors.Is(err, errConflict) {
		http.Error(w, err.Error(), 409)
		return
	}
	if err != nil {
		log.Printf("save record: %v", err)
		http.Error(w, "save failed", 500)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (s *registry) search(w http.ResponseWriter, r *http.Request) {
	entries, err := os.ReadDir(filepath.Join(s.dir, "reviews"))
	if err != nil {
		http.Error(w, "read failed", 500)
		return
	}
	records := []receipt.ReviewRecord{}
	query := r.URL.Query()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || !recordID.MatchString(strings.TrimSuffix(entry.Name(), ".json")) {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(s.dir, "reviews", entry.Name()))
		if err != nil {
			http.Error(w, "read failed", 500)
			return
		}
		var record receipt.ReviewRecord
		if err := json.Unmarshal(raw, &record); err != nil {
			http.Error(w, "bad stored record", 500)
			return
		}
		if q := query.Get("repo"); q != "" && q != record.Review.Repo {
			continue
		}
		if q := query.Get("prev_tag"); q != "" && q != record.Review.PrevTag {
			continue
		}
		if q := query.Get("current_tag"); q != "" && q != record.Review.CurrentTag {
			continue
		}
		if q := query.Get("status"); q != "" && q != record.Status {
			continue
		}
		record.Bundle = nil // Search returns only the index, not every proof blob.
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool { return records[i].FinishedAt.After(records[j].FinishedAt) })
	respond(w, 200, records)
}

func (s *registry) captureLog(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/log" {
		switch r.Method {
		case http.MethodHead:
			w.WriteHeader(200)
		case http.MethodGet:
			entries, err := os.ReadDir(filepath.Join(s.dir, "log"))
			if err != nil {
				http.Error(w, "read failed", 500)
				return
			}
			ids := []string{}
			for _, entry := range entries {
				if strings.HasSuffix(entry.Name(), ".json") {
					ids = append(ids, strings.TrimSuffix(entry.Name(), ".json"))
				}
			}
			respond(w, 200, ids)
		case http.MethodPost:
			var value json.RawMessage
			raw, ok := readJSON(w, r, 1<<20, &value)
			if !ok {
				return
			}
			s.mu.Lock()
			err := saveOnce(filepath.Join(s.dir, "log", receipt.Hash(raw)+".json"), raw)
			s.mu.Unlock()
			if err != nil {
				http.Error(w, "save failed", 500)
				return
			}
			w.WriteHeader(204)
		default:
			http.Error(w, "method not allowed", 405)
		}
		return
	}
	id := strings.TrimPrefix(r.URL.Path, "/log/")
	if r.Method != http.MethodGet || !recordID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, "log", id+".json"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func main() {
	listen := flag.String("listen", "127.0.0.1:9010", "local listen address")
	data := flag.String("data-dir", "registry/data", "local record directory")
	flag.Parse()
	store, err := openRegistry(*data)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("local registry on %s; files in %s", *listen, *data)
	server := &http.Server{Addr: *listen, Handler: store, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Fatal(server.ListenAndServe())
}
