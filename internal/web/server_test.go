package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// testHandler builds the real routes on a Server whose cluster is nil. The
// tests below stop at the host guard, the token, or a decode error, all
// before the cluster is touched.
func testHandler(t *testing.T) *Server {
	t.Helper()
	return &Server{
		token: "test-token",
		host:  "127.0.0.1:12345",
		file:  filepath.Join(t.TempDir(), "diamondkube.yaml"),
	}
}

func do(t *testing.T, h http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.Host = "127.0.0.1:12345"
	if token != "" {
		req.Header.Set("X-DiamondKube-Token", token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestGuardRejectsWrongHost(t *testing.T) {
	s := testHandler(t)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Host = "evil.example"
	rec := httptest.NewRecorder()
	s.routes().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("got %d, want %d", rec.Code, http.StatusForbidden)
	}
	for name, want := range map[string]string{
		"Content-Security-Policy": "default-src 'none'",
		"X-Content-Type-Options":  "nosniff",
		"Cache-Control":           "no-store",
		"Referrer-Policy":         "no-referrer",
	} {
		if got := rec.Header().Get(name); !strings.Contains(got, want) {
			t.Errorf("%s = %q, want it to contain %q", name, got, want)
		}
	}
}

func TestStaticPageIsServedWithoutToken(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodGet, "/", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d, want %d", rec.Code, http.StatusOK)
	}
	if !strings.Contains(rec.Body.String(), "<html") {
		t.Errorf("static page looks wrong: %.80q", rec.Body.String())
	}
}

func TestAPIDeniesMissingAndWrongToken(t *testing.T) {
	h := testHandler(t).routes()
	for _, tc := range []struct {
		name  string
		token string
	}{
		{"no token", ""},
		{"wrong token", "nope"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if rec := do(t, h, http.MethodGet, "/api/diamond", "", tc.token); rec.Code != http.StatusUnauthorized {
				t.Fatalf("got %d, want %d", rec.Code, http.StatusUnauthorized)
			}
		})
	}
}

func TestDecodeRejectsUnknownFieldAndOversizeBody(t *testing.T) {
	var v struct {
		Profile string `json:"profile"`
	}
	r := httptest.NewRequest(http.MethodPost, "/api/plan", strings.NewReader(`{"profile":"Production","surprise":1}`))
	if err := decode(r, &v); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown field: err = %v", err)
	}
	r = httptest.NewRequest(http.MethodPost, "/api/plan", bytes.NewReader(bytes.Repeat([]byte(" "), 1<<20+1)))
	if err := decode(r, &v); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversize body: err = %v", err)
	}
	r = httptest.NewRequest(http.MethodPost, "/api/why", strings.NewReader(`{"said":"pod"}`))
	var w struct {
		Said string `json:"said"`
	}
	if err := decode(r, &w); err != nil || w.Said != "pod" {
		t.Fatalf("good body: err=%v w=%+v", err, w)
	}
}

func TestWhyReturnsReasonsWithoutCluster(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/why", `{"said":"x"}`, "test-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if _, ok := got["reasons"]; !ok {
		t.Errorf("answer has no reasons: %v", got)
	}
}

func TestWhyRejectsUnknownFieldAs400(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/why", `{"said":"x","typo":1}`, "test-token")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("got %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}

func TestStopLearningUsesStrictDecode(t *testing.T) {
	// A typo must be a 400 from decode, before any cluster call.
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/learn-stop", `{"forget":false,"typo":1}`, "test-token")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("got %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}

func TestSaveWhileAnotherChangeRunsSaysSo(t *testing.T) {
	s := testHandler(t)
	s.mu.Lock()
	defer s.mu.Unlock()
	rec := do(t, s.routes(), http.MethodPost, "/api/save", "", "test-token")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("got %d, want %d: %s", rec.Code, http.StatusBadGateway, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "another change") {
		t.Errorf("body does not say another change is running: %s", rec.Body.String())
	}
}

func TestSavedWithNoFileDoesNotTouchCluster(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodGet, "/api/saved", "", "test-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["answers"] != nil {
		t.Errorf("answers = %v, want nil", got["answers"])
	}
}

func TestCappedBodyStopsAtLimit(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/api/rights-audit", strings.NewReader(strings.Repeat("x", 10)))
	body, err := io.ReadAll(cappedBody(r, 4))
	var tooBig *http.MaxBytesError
	if !errors.As(err, &tooBig) {
		t.Fatalf("err = %v, want a MaxBytesError", err)
	}
	if string(body) != "xxxx" {
		t.Fatalf("cappedBody returned %q, want %q", body, "xxxx")
	}
}

func TestOpenRejectsNonSetupAs400(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/open", "not yaml", "test-token")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("got %d, want %d: %s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}
