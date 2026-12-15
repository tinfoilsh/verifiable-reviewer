package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/tinfoilsh/verifiable-reviewer/receipt"
)

// Publisher collects a new v3 quote after each successful review, then signs a
// statement binding that exact quote and the archived input/output bytes. It
// has no API for signing an arbitrary caller-supplied statement or date.
type Publisher struct {
	signer      *Signer
	attestation attestationSource
	config      []byte
	rekorURL    string
	mockLogURL  string
	httpClient  *http.Client
	now         func() time.Time
	random      io.Reader
}

func NewPublisher(signer *Signer, source attestationSource, config []byte, rekorURL, mockLogURL string) (*Publisher, error) {
	if len(config) == 0 || len(config) > 1<<20 || !json.Valid(config) {
		return nil, fmt.Errorf("workload config must be JSON, at most 1 MiB")
	}
	return &Publisher{
		signer: signer, attestation: source, config: bytes.Clone(config),
		rekorURL: strings.TrimRight(rekorURL, "/"), mockLogURL: mockLogURL, now: time.Now, random: rand.Reader,
		httpClient: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

type ReviewInput struct {
	Repo        string
	PrevTag     string
	CurrentTag  string
	DiffBytes   []byte
	Result      *ReviewResult
	StartedAt   time.Time
	CompletedAt time.Time
}

// SignReview creates a signed bundle without uploading anything. The caller
// must durably save it and its LogRequest before submitting to the public log.
func (p *Publisher) SignReview(ctx context.Context, in *ReviewInput) (*receipt.Bundle, error) {
	if in == nil || in.Result == nil || len(in.DiffBytes) == 0 || len(in.Result.RequestBody) == 0 || len(in.Result.ResponseBody) == 0 {
		return nil, fmt.Errorf("review evidence is incomplete")
	}
	nonce := make([]byte, 32)
	if _, err := io.ReadFull(p.random, nonce); err != nil {
		return nil, fmt.Errorf("generating attestation nonce: %w", err)
	}
	quoteCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	attestation, err := p.attestation.Collect(quoteCtx, nonce)
	if err != nil {
		return nil, err
	}
	if err := checkOwnKey(attestation, nonce, p.signer.pubKeyDER); err != nil {
		return nil, err
	}
	issuedAt := p.now().UTC()
	if in.StartedAt.IsZero() || in.CompletedAt.Before(in.StartedAt) || issuedAt.Before(in.CompletedAt) {
		return nil, fmt.Errorf("review clock readings are out of order")
	}
	statement := receipt.Statement{
		Type: receipt.StatementType, PredicateType: receipt.PredicateType,
		Subject: []receipt.Subject{{Name: fmt.Sprintf("%s@%s", in.Repo, in.CurrentTag), Digest: map[string]string{"sha256": receipt.Hash(in.DiffBytes)}}},
		Predicate: receipt.Predicate{
			Repo: in.Repo, PrevTag: in.PrevTag, CurrentTag: in.CurrentTag,
			DiffSHA256: receipt.Hash(in.DiffBytes), DiffBytes: len(in.DiffBytes),
			ReviewText: in.Result.Summary, Malicious: in.Result.Malicious, MaliciousReasoning: in.Result.MaliciousReasoning,
			Provider: in.Result.Provider, Endpoint: in.Result.Endpoint, Model: in.Result.Model,
			Truncated: in.Result.Truncated, OmittedFiles: in.Result.OmittedFiles,
			StartedAt: in.StartedAt.UTC().Format(time.RFC3339Nano), CompletedAt: in.CompletedAt.UTC().Format(time.RFC3339Nano), TS: issuedAt.Format(time.RFC3339Nano),
			ConfigSHA256: receipt.Hash(p.config), AttestationSHA256: receipt.Hash(attestation),
			AttestationNonce: hex.EncodeToString(nonce), SigningKeyID: receipt.SigningKeyID,
			RequestSHA256: receipt.Hash(in.Result.RequestBody), ResponseSHA256: receipt.Hash(in.Result.ResponseBody),
		},
	}
	payload, err := json.Marshal(statement)
	if err != nil {
		return nil, err
	}
	envelope, err := p.signEnvelope(payload)
	if err != nil {
		return nil, err
	}
	bundle := &receipt.Bundle{
		Version: receipt.BundleVersion, Envelope: envelope,
		Evidence: receipt.Evidence{Attestation: attestation, Config: bytes.Clone(p.config), Diff: bytes.Clone(in.DiffBytes), Request: bytes.Clone(in.Result.RequestBody), Response: bytes.Clone(in.Result.ResponseBody)},
	}
	return bundle, nil
}

func (p *Publisher) signEnvelope(payload []byte) (receipt.Envelope, error) {
	digest := sha256.Sum256(receipt.PAE(receipt.PayloadType, payload))
	sig, err := p.signer.SignDigest(digest[:])
	if err != nil {
		return receipt.Envelope{}, err
	}
	return receipt.Envelope{PayloadType: receipt.PayloadType, Payload: base64.StdEncoding.EncodeToString(payload), Signatures: []receipt.Signature{{Sig: base64.StdEncoding.EncodeToString(sig)}}}, nil
}

var rekorUUID = regexp.MustCompile(`^[a-f0-9]{64,128}$`)

// The legacy Rekor intoto v0.0.1 API stores the small statement, not the full
// private evidence. Its signed log response is archived for the offline checker.
// No keyid is set: this entry format uses a single bare SPKI verification key.
func (p *Publisher) LogRequest(envelope receipt.Envelope) (json.RawMessage, error) {
	envBytes, err := json.Marshal(envelope)
	if err != nil {
		return nil, err
	}
	if len(envBytes) > 95<<10 {
		return nil, fmt.Errorf("signed statement is too large for public intoto publication")
	}
	entry := map[string]any{
		"kind": "intoto", "apiVersion": "0.0.1",
		"spec": map[string]any{
			"content":   map[string]any{"envelope": string(envBytes)},
			"publicKey": base64.StdEncoding.EncodeToString(p.signer.PublicKeyPEM()),
		},
	}
	return json.Marshal(entry)
}

// UploadLog posts the request prepared by this enclave for the completed review.
func (p *Publisher) UploadLog(ctx context.Context, body json.RawMessage) (*receipt.RekorReceipt, error) {
	if p.rekorURL == "" && p.mockLogURL == "" {
		return nil, fmt.Errorf("transparency log URL is required")
	}
	target := p.rekorURL + "/api/v1/log/entries"
	if p.mockLogURL != "" {
		target = p.mockLogURL
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := readLimited(resp.Body, 2<<20)
	if err != nil {
		return nil, err
	}
	status := resp.StatusCode
	if p.mockLogURL != "" {
		if status < 200 || status >= 300 {
			return nil, fmt.Errorf("log HTTP status %d", status)
		}
		return nil, nil
	}
	if status != http.StatusCreated && status != http.StatusOK {
		return nil, fmt.Errorf("Rekor HTTP status %d", status)
	}
	var parsed map[string]json.RawMessage
	if err := json.Unmarshal(raw, &parsed); err != nil || len(parsed) != 1 {
		return nil, fmt.Errorf("invalid Rekor entry response")
	}
	for uuid := range parsed {
		if !rekorUUID.MatchString(uuid) {
			return nil, fmt.Errorf("invalid Rekor entry id")
		}
		return &receipt.RekorReceipt{URL: p.rekorURL + "/api/v1/log/entries/" + uuid, Entry: raw}, nil
	}
	panic("one Rekor entry required")
}

// CheckLog checks current reachability, not whether a later upload will succeed.
// A POST-only capture server may reject HEAD with 405 and still be reachable.
func (p *Publisher) CheckLog(ctx context.Context) error {
	method, target := http.MethodHead, p.mockLogURL
	if target == "" {
		if p.rekorURL == "" {
			return fmt.Errorf("transparency log URL is required")
		}
		origin, err := url.Parse(p.rekorURL)
		if err != nil {
			return err
		}
		origin.Path, origin.RawPath, origin.RawQuery, origin.Fragment = "/api/v1/log", "", "", ""
		method, target = http.MethodGet, origin.String()
	}
	req, err := http.NewRequestWithContext(ctx, method, target, nil)
	if err != nil {
		return err
	}
	resp, err := p.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Do not buffer an untrusted preflight response or drain it without a bound.
	if _, err := io.CopyN(io.Discard, resp.Body, 64<<10); err != nil && err != io.EOF {
		return err
	}
	if (resp.StatusCode >= 200 && resp.StatusCode < 300) || resp.StatusCode == http.StatusMethodNotAllowed {
		return nil
	}
	return fmt.Errorf("log preflight HTTP status %d", resp.StatusCode)
}
