package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cyberpunk042/diamondkube/internal/guard"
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

func want(t *testing.T, rec *httptest.ResponseRecorder, code int) {
	t.Helper()
	if rec.Code != code {
		t.Fatalf("got %d, want %d: %s", rec.Code, code, rec.Body.String())
	}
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

func TestSaveAppendsImmutableRevision(t *testing.T) {
	s := testHandler(t)
	s.file = filepath.Join(t.TempDir(), "diamondkube.yaml")
	s.record = &guard.Record{
		Version:  1,
		Cluster:  "cluster-one",
		Answers:  guard.Choices{Profile: guard.Dev, Strictness: guard.Enforce, Runtime: "Off", Network: "Off", Images: "Off"},
		Places:   []string{},
		Policies: []map[string]any{},
	}
	rec := do(t, s.routes(), http.MethodPost, "/api/save", "", "test-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"revision":1`) || !strings.Contains(rec.Body.String(), `"digest":"`) {
		t.Fatalf("missing revision metadata in response: %s", rec.Body.String())
	}
	list, err := guard.ListRevisions(guard.RevisionsNextTo(s.file))
	if err != nil || len(list) != 1 || list[0].Seq != 1 || list[0].Note != "saved from wizard" {
		t.Fatalf("unexpected revision store: %+v err=%v", list, err)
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

// A bad profile is a 400 from Validate, before any cluster call.
func TestPlanRejectsBadProfileAs400(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/plan", `{"profile":"Bogus"}`, "test-token")
	want(t, rec, http.StatusBadRequest)
	rec = do(t, testHandler(t).routes(), http.MethodPost, "/api/plan", `{"profile":"Production","surprise":1}`, "test-token")
	want(t, rec, http.StatusBadRequest)
}

func writeKubeconfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	body := `apiVersion: v1
kind: Config
current-context: alpha
clusters:
- cluster: {server: "https://127.0.0.1:6443"}
  name: alpha
- cluster: {server: "https://127.0.0.1:6444"}
  name: beta
contexts:
- context: {cluster: alpha, user: alpha}
  name: alpha
- context: {cluster: beta, user: beta}
  name: beta
users:
- name: alpha
  user: {}
- name: beta
  user: {}
`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFleetRejectsUnknownContextAs400(t *testing.T) {
	s := testHandler(t)
	s.kubeconfig = writeKubeconfig(t)
	rec := do(t, s.routes(), http.MethodPost, "/api/fleet", `{"contexts":["gamma"]}`, "test-token")
	want(t, rec, http.StatusBadRequest)
	if !strings.Contains(rec.Body.String(), "gamma") {
		t.Errorf("body should name the unknown context: %s", rec.Body.String())
	}
	rec = do(t, s.routes(), http.MethodPost, "/api/fleet", `{"contexts":["alpha"],"typo":1}`, "test-token")
	want(t, rec, http.StatusBadRequest)
}

// A saved-setup file that exists but won't parse is an error, not "no file" —
// silently treating it as absent made the fleet view call every cluster unsaved.
func TestFleetRejectsUnparsableSavedFile(t *testing.T) {
	s := testHandler(t)
	s.kubeconfig = writeKubeconfig(t)
	if err := os.WriteFile(s.file, []byte("not: [valid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := do(t, s.routes(), http.MethodPost, "/api/fleet", `{"contexts":["alpha"]}`, "test-token")
	want(t, rec, http.StatusBadGateway)
	if !strings.Contains(rec.Body.String(), "diamondkube.yaml") {
		t.Errorf("body should name the unparsable file: %s", rec.Body.String())
	}
}

func TestContextsWithMissingKubeconfig(t *testing.T) {
	s := testHandler(t)
	s.kubeconfig = filepath.Join(t.TempDir(), "missing.yaml")
	rec := do(t, s.routes(), http.MethodGet, "/api/contexts", "", "test-token")
	want(t, rec, http.StatusBadGateway)
}

func TestAssistantSetsSettingsWithoutKey(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/assistant", `{"kind":"openai","url":"http://localhost:11434/v1","model":"llama3","key":"secret"}`, "test-token")
	want(t, rec, http.StatusOK)
	if strings.Contains(rec.Body.String(), "secret") {
		t.Errorf("the key came back in the answer: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"model":"llama3"`) {
		t.Errorf("answer has no model: %s", rec.Body.String())
	}
}

func TestAssistantRejectsBadSettingsAs400(t *testing.T) {
	h := testHandler(t).routes()
	want(t, do(t, h, http.MethodPost, "/api/assistant", `{"kind":"openai","url":"http://localhost:11434/v1","model":""}`, "test-token"), http.StatusBadRequest)
	want(t, do(t, h, http.MethodPost, "/api/assistant", `{"kind":"bogus","url":"https://example.com/v1","model":"m"}`, "test-token"), http.StatusBadRequest)
	want(t, do(t, h, http.MethodPost, "/api/assistant", `{"kind":"openai","url":"http://example.com/v1","model":"m"}`, "test-token"), http.StatusBadRequest)
}

func TestAssistantModelsRejectsPlainHTTPAs400(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/assistant-models", `{"kind":"openai","url":"http://example.com/v1","model":"m"}`, "test-token")
	want(t, rec, http.StatusBadRequest)
}

func TestAskWithoutFactsSaysUnseen(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/ask", `{"question":"hi","digest":""}`, "test-token")
	want(t, rec, http.StatusOK)
	if !strings.Contains(rec.Body.String(), `"unseen":true`) {
		t.Errorf("answer should say the facts were not seen: %s", rec.Body.String())
	}
}

func TestMoveNeedsOpenedSetup(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/move", `{}`, "test-token")
	want(t, rec, http.StatusBadRequest)
	if !strings.Contains(rec.Body.String(), "open a setup") {
		t.Errorf("body should say to open a setup first: %s", rec.Body.String())
	}
}

func TestSaveWithoutAppliedRules(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/save", "", "test-token")
	want(t, rec, http.StatusBadGateway)
	if !strings.Contains(rec.Body.String(), "step 5") {
		t.Errorf("body should say to turn the rules on first: %s", rec.Body.String())
	}
}

func TestSaveFixesWithoutFixes(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/save-fixes", "", "test-token")
	want(t, rec, http.StatusBadGateway)
	if !strings.Contains(rec.Body.String(), "no fixes") {
		t.Errorf("body should say there are no fixes: %s", rec.Body.String())
	}
}

func TestExportZipWithoutSavedSetup(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/export-zip", "", "test-token")
	want(t, rec, http.StatusBadGateway)
}

func TestFixesZipWithoutFixes(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/fixes-zip", "", "test-token")
	want(t, rec, http.StatusBadGateway)
	if !strings.Contains(rec.Body.String(), "no fixes") {
		t.Errorf("body should say there are no fixes: %s", rec.Body.String())
	}
}

func TestExportRejectsUnknownFieldAndMissingSetup(t *testing.T) {
	h := testHandler(t).routes()
	want(t, do(t, h, http.MethodPost, "/api/export", `{"write":false,"typo":1}`, "test-token"), http.StatusBadRequest)
	want(t, do(t, h, http.MethodPost, "/api/export", `{"write":false}`, "test-token"), http.StatusBadGateway)
}

func TestWatcherTestNeedsASender(t *testing.T) {
	h := testHandler(t).routes()
	want(t, do(t, h, http.MethodPost, "/api/watcher-test", `{}`, "test-token"), http.StatusBadRequest)
	want(t, do(t, h, http.MethodPost, "/api/watcher-test", `{"slack":"http://example.com/hook"}`, "test-token"), http.StatusBadRequest)
}

// A bad daily time or zone must fail the test send, as it fails installing.
func TestWatcherTestValidatesTheWish(t *testing.T) {
	h := testHandler(t).routes()
	want(t, do(t, h, http.MethodPost, "/api/watcher-test", `{"daily":"25:61","zone":"Europe/Paris"}`, "test-token"), http.StatusBadRequest)
	want(t, do(t, h, http.MethodPost, "/api/watcher-test", `{"daily":"08:00","zone":"Not/AZone"}`, "test-token"), http.StatusBadRequest)
}

func TestUndoWithoutChange(t *testing.T) {
	rec := do(t, testHandler(t).routes(), http.MethodPost, "/api/undo", "", "test-token")
	want(t, rec, http.StatusBadGateway)
	if !strings.Contains(rec.Body.String(), "nothing to undo") {
		t.Errorf("body should say there is nothing to undo: %s", rec.Body.String())
	}
}

func TestRunsAreEmptyWithoutWaiting(t *testing.T) {
	h := testHandler(t).routes()
	want(t, do(t, h, http.MethodGet, "/api/runs", "", "test-token"), http.StatusOK)
	want(t, do(t, h, http.MethodPost, "/api/runs-stop", "", "test-token"), http.StatusOK)
}

// A saved setup file that exists but won't parse is a problem, not
// "no answers": the response says so without touching the cluster.
func TestSavedWithBrokenFileReportsProblem(t *testing.T) {
	s := testHandler(t)
	if err := os.WriteFile(s.file, []byte("{not yaml: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := do(t, s.routes(), http.MethodGet, "/api/saved", "", "test-token")
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d, want %d: %s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["answers"] != nil || got["problem"] == nil || got["problem"] == "" {
		t.Errorf("answers=%v problem=%v", got["answers"], got["problem"])
	}
}

// Undoing a change gets at least double the time making it took, never less
// than a minute, and never more than apply's own 20-minute ceiling.
func TestUndoLimitScalesWithTheChange(t *testing.T) {
	for _, x := range []struct {
		took time.Duration
		want time.Duration
	}{{0, time.Minute}, {10 * time.Second, time.Minute}, {time.Minute, 2 * time.Minute}, {15 * time.Minute, 20 * time.Minute}, {time.Hour, 20 * time.Minute}} {
		s := testHandler(t)
		s.took = x.took
		if got := s.undoLimit(); got != x.want {
			t.Errorf("took %s: limit %s, want %s", x.took, got, x.want)
		}
	}
}
