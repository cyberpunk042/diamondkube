package guard

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJSONLAuditSinkAndVerify(t *testing.T) {
	t.Parallel()
	logPath := filepath.Join(t.TempDir(), "audit.jsonl")
	t0 := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)

	sink, err := OpenJSONLAuditSink(logPath)
	if err != nil {
		t.Fatal(err)
	}
	e1, err := sink.Emit(AuditEvent{At: t0, Cluster: "prod", Kind: "cycle", Ref: "c1", Outcome: "converged", Level: AssuranceVerified})
	if err != nil || e1.Seq != 1 || e1.PreviousDigest != "" {
		t.Fatalf("unexpected e1: %+v err=%v", e1, err)
	}

	// Re-opening resumes seq and previousDigest seamlessly.
	sink2, err := OpenJSONLAuditSink(logPath)
	if err != nil {
		t.Fatal(err)
	}
	e2, err := sink2.Emit(AuditEvent{At: t0.Add(time.Minute), Cluster: "prod", Kind: "execution", Ref: "p1", Outcome: "completed", Level: AssuranceVerified})
	if err != nil || e2.Seq != 2 || e2.PreviousDigest != e1.Digest {
		t.Fatalf("unexpected e2: %+v err=%v", e2, err)
	}

	verified, err := VerifyAuditLog(logPath)
	if err != nil || len(verified) != 2 {
		t.Fatalf("expected 2 verified events, got %d err=%v", len(verified), err)
	}

	// Tampering any byte breaks VerifyAuditLog.
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := strings.Replace(string(raw), "converged", "drifted!!", 1)
	if err := os.WriteFile(logPath, []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyAuditLog(logPath); err == nil {
		t.Fatal("expected tampered audit log rejection")
	}
}

func TestWebhookAuditSink(t *testing.T) {
	t.Parallel()
	secret := []byte("0123456789abcdef0123456789abcdef")

	// Plaintext non-loopback rejected; short secret rejected; credentials rejected.
	if _, err := NewWebhookAuditSink("http://example.com/audit", secret, 0); err == nil {
		t.Fatal("expected non-loopback http rejection")
	}
	if _, err := NewWebhookAuditSink("https://example.com/audit", []byte("short"), 0); err == nil {
		t.Fatal("expected short secret rejection")
	}
	if _, err := NewWebhookAuditSink("https://user:pass@example.com/audit", secret, 0); err == nil {
		t.Fatal("expected embedded credentials rejection")
	}

	var gotSig string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-DiamondKube-Signature")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	ws, err := NewWebhookAuditSink(srv.URL, secret, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	sink, err := OpenJSONLAuditSink(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	ev, err := sink.Emit(AuditEvent{At: time.Now(), Cluster: "prod", Kind: "evidence", Outcome: "verified"})
	if err != nil {
		t.Fatal(err)
	}
	if err := ws.Emit(t.Context(), ev); err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("signature mismatch: got %q, want %q", gotSig, wantSig)
	}
}
