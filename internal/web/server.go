// Package web serves DiamondKube and its API on this computer only.
package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/cyberpunk042/diamondkube/internal/alert"
	"github.com/cyberpunk042/diamondkube/internal/guard"
)

// FixesFolder is where fixes are saved, next to the saved setup.
const FixesFolder = "diamondkube-fixes"

// ExportFolder is where the browser exports to, next to the saved setup.
const ExportFolder = "diamondkube-infra"

//go:embed static
var static embed.FS

// Server connects the browser to one cluster.
type Server struct {
	cluster *guard.Cluster
	token   string
	host    string
	file    string // where the setup is saved

	mu     sync.Mutex // one change at a time
	before guard.Snapshot
	undo   bool          // before holds a snapshot that can be restored
	record *guard.Record // what is on now, if this program turned it on
	fixes  []guard.Fix   // the last ones written, not saved yet
	setup  []byte        // what the watcher used before the last change
}

// New returns the HTTP handler. Every API call needs the token, and the exact host.
func New(c *guard.Cluster, token, host, file string) http.Handler {
	s := &Server{cluster: c, token: token, host: host, file: file}
	files, err := fs.Sub(static, "static")
	if err != nil {
		panic(err) // the files are built in, so this can't happen
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(files))
	mux.HandleFunc("GET /api/diamond", s.api(s.diamond))
	mux.HandleFunc("GET /api/vulnerabilities", s.api(func(r *http.Request) (any, error) { return s.cluster.Vulnerabilities(r.Context()) }))
	mux.HandleFunc("GET /api/overview", s.api(func(r *http.Request) (any, error) { return s.cluster.Scan(r.Context()) }))
	mux.HandleFunc("GET /api/check", s.api(func(r *http.Request) (any, error) { return s.cluster.Check(r.Context()) }))
	mux.HandleFunc("GET /api/saved", s.api(s.saved))
	mux.HandleFunc("POST /api/save", s.api(s.save))
	mux.HandleFunc("POST /api/export", s.slow(s.export))
	mux.HandleFunc("POST /api/plan", s.api(s.plan))
	mux.HandleFunc("POST /api/fixes", s.slow(s.writeFixes))
	mux.HandleFunc("POST /api/save-fixes", s.api(s.saveFixes))
	mux.HandleFunc("GET /api/watcher", s.api(func(r *http.Request) (any, error) { return s.cluster.WatcherState(r.Context()) }))
	mux.HandleFunc("POST /api/watcher", s.slow(s.watcher))
	mux.HandleFunc("POST /api/watcher-test", s.api(s.watcherTest))
	mux.HandleFunc("POST /api/watcher-remove", s.slow(func(r *http.Request) (any, error) {
		if err := s.cluster.RemoveWatcher(r.Context()); err != nil {
			return nil, err
		}
		return s.cluster.WatcherState(r.Context())
	}))
	mux.HandleFunc("POST /api/apply", s.apply)
	mux.HandleFunc("POST /api/undo", s.api(s.undoLast))
	mux.HandleFunc("POST /api/remove", s.api(s.remove))
	mux.HandleFunc("POST /api/prove", s.api(func(r *http.Request) (any, error) { return s.cluster.Prove(r.Context()) }))
	mux.HandleFunc("POST /api/prove-runtime", s.slow(func(r *http.Request) (any, error) { return s.cluster.ProveRuntime(r.Context()) }))
	mux.HandleFunc("POST /api/prove-network", s.slow(func(r *http.Request) (any, error) { return s.cluster.ProveConnections(r.Context()) }))
	return s.guard(mux)
}

// guard stops other websites from using this server through the person's browser.
func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if r.Host != s.host {
			http.Error(w, "wrong host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) allowed(w http.ResponseWriter, r *http.Request) bool {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-DiamondKube-Token")), []byte(s.token)) == 1 {
		return true
	}
	fail(w, http.StatusUnauthorized, errors.New("open the full link shown in the terminal"))
	return false
}

func fail(w http.ResponseWriter, code int, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func (s *Server) api(f func(*http.Request) (any, error)) http.HandlerFunc {
	return s.within(time.Minute, f)
}

// slow is for tests inside the cluster. Nothing may change while one runs.
func (s *Server) slow(f func(*http.Request) (any, error)) http.HandlerFunc {
	return s.within(4*time.Minute, func(r *http.Request) (any, error) {
		if !s.mu.TryLock() {
			return nil, errors.New("another change or test is still running")
		}
		defer s.mu.Unlock()
		return f(r)
	})
}

func (s *Server) within(limit time.Duration, f func(*http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.allowed(w, r) {
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), limit)
		defer cancel()
		v, err := f(r.WithContext(ctx))
		if err != nil {
			status := http.StatusBadGateway // the cluster didn't do it
			if errors.Is(err, errInput) {
				status = http.StatusBadRequest
			}
			fail(w, status, err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
}

func decode(r *http.Request, v any) error {
	d := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	d.DisallowUnknownFields()
	return d.Decode(v)
}

var errInput = errors.New("bad input")

// badInput marks an answer that can't be used, and keeps its own words.
type badInput struct{ error }

func (badInput) Is(target error) bool { return target == errInput }

func (s *Server) plan(r *http.Request) (any, error) {
	var c guard.Choices
	if err := decode(r, &c); err != nil {
		return nil, err
	}
	if err := c.Validate(); err != nil {
		return nil, badInput{err}
	}
	ws, err := s.cluster.Workloads(r.Context())
	if err != nil {
		return nil, err
	}
	facts, err := s.cluster.Facts(r.Context(), ws, c)
	if err != nil {
		return nil, err
	}
	return guard.BuildPlan(ws, c, facts)
}

// diamond judges every side of the cluster's protection.
func (s *Server) diamond(r *http.Request) (any, error) {
	saved := false
	if old, err := guard.LoadRecord(s.file); err == nil {
		if saved, err = s.cluster.Is(r.Context(), old); err != nil {
			return nil, err
		}
	}
	return s.cluster.Diamond(r.Context(), saved)
}

// writeFixes writes a patch for each weak app. Only this program's own patches can be saved.
func (s *Server) writeFixes(r *http.Request) (any, error) {
	var c guard.Choices
	if err := decode(r, &c); err != nil {
		return nil, err
	}
	fixes, err := s.cluster.Fixes(r.Context(), c)
	if err != nil {
		return nil, err
	}
	s.fixes = fixes
	return fixes, nil
}

func (s *Server) saveFixes(*http.Request) (any, error) {
	if !s.mu.TryLock() {
		return nil, errors.New("another change or test is still running")
	}
	defer s.mu.Unlock()
	dir := filepath.Join(filepath.Dir(s.file), FixesFolder)
	files, err := guard.SaveFixes(dir, s.fixes)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, errors.New("there are no fixes to save")
	}
	return map[string]any{"path": dir, "files": files}, nil
}

// saved returns the answers from an earlier save for this cluster, to start from.
func (s *Server) saved(r *http.Request) (any, error) {
	out := map[string]any{"path": s.file, "answers": nil}
	old, err := guard.LoadRecord(s.file)
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err == nil {
		var same bool
		if same, err = s.cluster.Is(r.Context(), old); err != nil {
			return nil, err
		}
		if same {
			out["answers"] = old.Answers
			return out, nil
		}
		err = guard.ErrOtherCluster
	}
	out["problem"] = err.Error()
	return out, nil
}

func (s *Server) save(*http.Request) (any, error) {
	if !s.mu.TryLock() {
		return nil, errors.New("another change is still running")
	}
	defer s.mu.Unlock()
	if s.record == nil {
		return nil, errors.New("turn your rules on in step 5 first")
	}
	if err := s.record.Save(s.file); err != nil {
		return nil, err
	}
	return map[string]string{"path": s.file}, nil
}

// export writes the saved setup as files, or only says what it would write.
func (s *Server) export(r *http.Request) (any, error) {
	var in struct {
		Write bool `json:"write"`
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	saved, err := guard.LoadRecord(s.file)
	if err != nil {
		return nil, err
	}
	at := filepath.Dir(s.file)
	dir := filepath.Join(at, ExportFolder)
	files, err := s.cluster.Export(r.Context(), saved, dir, filepath.Join(at, FixesFolder), in.Write)
	if err != nil {
		return nil, err
	}
	return map[string]any{"path": dir, "files": files, "written": in.Write}, nil
}

// apply streams one JSON object per line. It carries on if the browser goes away,
// so a closed tab can't leave the cluster half changed.
func (s *Server) apply(w http.ResponseWriter, r *http.Request) {
	if !s.allowed(w, r) {
		return
	}
	var in struct {
		Choices guard.Choices `json:"choices"`
		Digest  string        `json:"digest"`
	}
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err)
		return
	}
	if !s.mu.TryLock() {
		fail(w, http.StatusConflict, errors.New("another change is still running"))
		return
	}
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Minute)
	defer cancel()

	w.Header().Set("Content-Type", "application/x-ndjson")
	out, flush := json.NewEncoder(w), http.NewResponseController(w)
	emit := func(e guard.Event) { _ = out.Encode(e); _ = flush.Flush() }
	// Otherwise the watcher would raise the alarm about the wizard's own changes.
	setup, end, err := s.cluster.PauseWatcher(ctx)
	if err != nil {
		_ = out.Encode(map[string]any{"done": true, "error": err.Error()})
		return
	}
	before, record, err := s.cluster.Apply(ctx, in.Choices, in.Digest, emit)
	if err != nil {
		if stuck := end(nil); stuck != nil {
			err = errors.Join(err, stuck)
		}
		_ = out.Encode(map[string]any{"done": true, "error": err.Error(), "changed": errors.Is(err, guard.ErrChanged)})
		return
	}
	s.before, s.undo, s.record, s.setup = before, true, record, setup
	now, err := record.Bytes()
	if err == nil {
		err = end(now)
	}
	if err != nil {
		emit(guard.Event{Level: "error", Message: "Your rules are on, but the watcher still has the earlier ones: " + err.Error(), Percent: 100})
	} else if setup != nil {
		emit(guard.Event{Level: "ok", Message: "The watcher now compares your cluster with these rules.", Percent: 100})
	}
	_ = out.Encode(map[string]any{"done": true})
}

// watcher installs the watcher, or changes it. It uses the saved setup.
func (s *Server) watcher(r *http.Request) (any, error) {
	var in guard.WatcherWish
	if err := decode(r, &in); err != nil {
		return nil, badInput{err}
	}
	if err := in.Validate(); err != nil {
		return nil, badInput{err}
	}
	to, err := alert.Senders(in.Settings)
	if err != nil {
		return nil, badInput{err}
	}
	var names []string
	for _, x := range to {
		names = append(names, x.Name())
	}
	saved, err := guard.LoadRecord(s.file)
	if err != nil {
		return nil, err
	}
	if err := s.cluster.InstallWatcher(r.Context(), saved, in, names); err != nil {
		return nil, err
	}
	return s.cluster.WatcherState(r.Context())
}

// watcherTest sends one message from this computer, so a wrong address shows up before anything
// is installed.
func (s *Server) watcherTest(r *http.Request) (any, error) {
	var in guard.WatcherWish
	if err := decode(r, &in); err != nil {
		return nil, badInput{err}
	}
	to, err := alert.Senders(in.Settings)
	if err != nil {
		return nil, badInput{err}
	}
	if len(to) == 0 {
		return nil, badInput{errors.New("fill in Slack or email first")}
	}
	names := []string{}
	for _, x := range to {
		if err := x.Send(r.Context(), alert.Test(time.Now())); err != nil {
			return nil, badInput{fmt.Errorf("%s: %w", x.Name(), err)}
		}
		names = append(names, x.Name())
	}
	return map[string]any{"sent": names}, nil
}

func (s *Server) undoLast(r *http.Request) (any, error) {
	return s.restore(r, func(ctx context.Context) error {
		if !s.undo {
			return errors.New("there is nothing to undo since the wizard started")
		}
		_, end, err := s.cluster.PauseWatcher(ctx)
		if err != nil {
			return err
		}
		if err := s.cluster.Restore(ctx, s.before); err != nil {
			return errors.Join(err, end(nil))
		}
		return end(s.setup)
	})
}

// remove takes out every policy, and the watcher with them. It would have nothing left to watch.
func (s *Server) remove(r *http.Request) (any, error) {
	return s.restore(r, func(ctx context.Context) error {
		if err := s.cluster.RemoveWatcher(ctx); err != nil {
			return err
		}
		return s.cluster.RemoveAll(ctx)
	})
}

func (s *Server) restore(r *http.Request, do func(context.Context) error) (any, error) {
	if !s.mu.TryLock() {
		return nil, errors.New("another change is still running")
	}
	defer s.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
	defer cancel()
	if err := do(ctx); err != nil {
		return nil, err
	}
	s.before, s.undo, s.record, s.setup = nil, false, nil, nil
	return map[string]bool{"ok": true}, nil
}
