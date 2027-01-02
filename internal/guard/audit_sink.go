package guard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	auditEventVersion = 1
	maxAuditLogSize   = 64 * 1024 * 1024
	maxAuditLineSize  = 1024 * 1024
)

// AuditEvent is one immutable, hash-chained structured event emitted to a local JSONL
// audit log or an external HTTPS webhook sink.
type AuditEvent struct {
	Version        int       `json:"version"`
	Seq            int       `json:"seq"`
	At             time.Time `json:"at"`
	Cluster        string    `json:"cluster"`
	Kind           string    `json:"kind"` // cycle, evidence, execution, exception, or rollout
	Ref            string    `json:"ref,omitempty"`
	Outcome        string    `json:"outcome,omitempty"`
	Level          string    `json:"level,omitempty"`
	Detail         string    `json:"detail,omitempty"`
	PreviousDigest string    `json:"previousDigest,omitempty"`
	Digest         string    `json:"digest"`
}

// eventHash computes the canonical SHA-256 of e without its Digest field.
func (e *AuditEvent) eventHash() (string, error) {
	c := *e
	c.Digest = ""
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum), nil
}

// Verify checks required fields, valid sequence number, and canonical SHA-256 digest.
func (e *AuditEvent) Verify() error {
	if e == nil {
		return errors.New("audit event is required")
	}
	if e.Version != auditEventVersion || e.Seq < 1 || e.At.IsZero() || e.Cluster == "" || e.Kind == "" {
		return errors.New("audit event is missing required version, seq, timestamp, cluster or kind")
	}
	if e.PreviousDigest != "" && !validFingerprint(e.PreviousDigest) {
		return errors.New("audit event previousDigest must be a valid SHA-256 digest")
	}
	want, err := e.eventHash()
	if err != nil {
		return err
	}
	if e.Digest != want {
		return errors.New("audit event digest does not match its contents")
	}
	return nil
}

// JSONLAuditSink appends hash-chained AuditEvent lines to a regular file (0600) via os.OpenRoot.
// Opening an existing log verifies its chain tail and resumes Seq and PreviousDigest.
type JSONLAuditSink struct {
	path string

	mu   sync.Mutex
	seq  int
	prev string
}

// OpenJSONLAuditSink validates any existing audit log at path and returns a sink ready to append.
func OpenJSONLAuditSink(path string) (*JSONLAuditSink, error) {
	events, err := VerifyAuditLog(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	s := &JSONLAuditSink{path: path}
	if len(events) > 0 {
		last := events[len(events)-1]
		s.seq = last.Seq
		s.prev = last.Digest
	}
	return s, nil
}

// Emit seals ev onto the hash chain and appends one JSON line atomically through os.OpenRoot.
func (s *JSONLAuditSink) Emit(ev AuditEvent) (*AuditEvent, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if ev.At.IsZero() {
		ev.At = time.Now().UTC()
	} else {
		ev.At = ev.At.UTC()
	}
	ev.Version = auditEventVersion
	ev.Seq = s.seq + 1
	ev.PreviousDigest = s.prev
	d, err := ev.eventHash()
	if err != nil {
		return nil, err
	}
	ev.Digest = d
	if err := ev.Verify(); err != nil {
		return nil, err
	}
	line, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	line = append(line, '\n')

	dir, base := filepath.Dir(s.path), filepath.Base(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if info, err := root.Lstat(base); err == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("audit log path %q is not a regular file", base)
		}
		if info.Size()+int64(len(line)) > maxAuditLogSize {
			return nil, errors.New("audit log exceeds maximum size")
		}
	}
	f, err := root.OpenFile(base, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(line); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	s.seq = ev.Seq
	s.prev = ev.Digest
	return &ev, nil
}

// VerifyAuditLog reads a regular JSONL audit log through os.OpenRoot and verifies every
// event's digest, contiguous sequence numbering, and PreviousDigest hash-chain link.
func VerifyAuditLog(path string) ([]AuditEvent, error) {
	dir, base := filepath.Dir(path), filepath.Base(path)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("audit log path %q is not a regular file", base)
	}
	if info.Size() > maxAuditLogSize {
		return nil, errors.New("audit log exceeds maximum size")
	}
	f, err := root.Open(base)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), maxAuditLineSize)
	var out []AuditEvent
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			return nil, fmt.Errorf("audit log line %d invalid JSON: %w", len(out)+1, err)
		}
		if err := ev.Verify(); err != nil {
			return nil, fmt.Errorf("audit log line %d: %w", len(out)+1, err)
		}
		wantSeq := len(out) + 1
		if ev.Seq != wantSeq {
			return nil, fmt.Errorf("audit log sequence gap at line %d (got %d, want %d)", wantSeq, ev.Seq, wantSeq)
		}
		if len(out) == 0 && ev.PreviousDigest != "" {
			return nil, errors.New("audit log entry 1 cannot have a previousDigest")
		}
		if len(out) > 0 && ev.PreviousDigest != out[len(out)-1].Digest {
			return nil, fmt.Errorf("audit log chain broken at entry %d", wantSeq)
		}
		out = append(out, ev)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// WebhookAuditSink posts signed AuditEvent JSON payloads over HTTPS (or loopback HTTP for tests)
// with an HMAC-SHA256 X-DiamondKube-Signature header.
type WebhookAuditSink struct {
	Endpoint string
	Secret   []byte
	Client   *http.Client
}

// NewWebhookAuditSink validates endpoint security (HTTPS required unless loopback) and secret.
func NewWebhookAuditSink(endpoint string, secret []byte, timeout time.Duration) (*WebhookAuditSink, error) {
	u, err := url.Parse(strings.TrimSpace(endpoint))
	if err != nil || u.Host == "" {
		return nil, errors.New("audit webhook requires a valid URL")
	}
	if u.User != nil {
		return nil, errors.New("audit webhook URL must not contain credentials")
	}
	if u.Scheme != "https" {
		host := u.Hostname()
		ip := net.ParseIP(host)
		if u.Scheme != "http" || (host != "localhost" && (ip == nil || !ip.IsLoopback())) {
			return nil, errors.New("audit webhook must use https:// (plaintext http:// is allowed only on loopback)")
		}
	}
	if len(secret) < 16 {
		return nil, errors.New("audit webhook secret must be at least 16 bytes")
	}
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	return &WebhookAuditSink{
		Endpoint: u.String(),
		Secret:   append([]byte(nil), secret...),
		Client:   &http.Client{Timeout: timeout},
	}, nil
}

// Emit verifies ev, signs its JSON body with HMAC-SHA256, and POSTs it to Endpoint.
func (w *WebhookAuditSink) Emit(ctx context.Context, ev *AuditEvent) error {
	if err := ev.Verify(); err != nil {
		return err
	}
	body, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, w.Secret)
	mac.Write(body)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-DiamondKube-Signature", sig)

	resp, err := w.Client.Do(req)
	if err != nil {
		return fmt.Errorf("send audit webhook: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("audit webhook returned HTTP %d", resp.StatusCode)
	}
	return nil
}
