//go:build cluster

package guard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	mail "github.com/cyberpunk042/diamondkube/internal/alert"
)

// A deleted rule and a blocked shell each give exactly one message, also after a restart.
func TestWatch(t *testing.T) {
	c, err := Connect(os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG"), "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	armor := os.Getenv("DIAMONDKUBE_TEST_RUNTIME") != ""
	ws, err := c.Workloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ch := Choices{Profile: Dev, Strictness: AuditOnly, Network: NetworkDeny}
	if armor {
		ch.Runtime = RuntimeBlock
	}
	facts, err := c.Facts(ctx, ws, ch)
	if err != nil {
		t.Fatal(err)
	}
	p, err := BuildPlan(ws, ch, facts)
	if err != nil {
		t.Fatal(err)
	}
	before, r, err := c.Apply(ctx, ch, p.Digest, func(Event) {})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Restore(context.Background(), before); err != nil {
			t.Error(err)
		}
	})

	var mu sync.Mutex
	var got []string
	slack := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		var m struct{ Text string }
		b, _ := io.ReadAll(q.Body)
		_ = json.Unmarshal(b, &m)
		mu.Lock()
		got = append(got, m.Text)
		mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	defer slack.Close()
	tell, err := mail.Senders(func(n string) (string, error) { return map[string]string{"slack-webhook": slack.URL}[n], nil })
	if err != nil {
		t.Fatal(err)
	}
	notes := NotesFile(filepath.Join(t.TempDir(), "notes.json"))
	start := func() (stop func()) {
		ctx, cancel := context.WithCancel(ctx)
		done := make(chan error)
		w := &Watcher{Cluster: c, Name: "test", Tell: tell, Keep: notes, Daily: 8 * time.Hour, Log: func(s string) { t.Log(s) },
			Load:  func(context.Context) (*Record, error) { return r, nil },
			Quick: 2 * time.Second, Full: 20 * time.Second, Read: 2 * time.Second, Settle: time.Second}
		go func() { done <- w.Run(ctx) }()
		return func() {
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}
	next := func(want string) string {
		t.Helper()
		for range 60 {
			mu.Lock()
			if len(got) > 0 {
				m := got[0]
				got = got[1:]
				mu.Unlock()
				if !strings.Contains(m, want) {
					t.Fatalf("got %q, want %q", m, want)
				}
				return m
			}
			mu.Unlock()
			time.Sleep(time.Second)
		}
		t.Fatalf("no message about %q", want)
		return ""
	}
	quiet := func() {
		t.Helper()
		time.Sleep(8 * time.Second)
		mu.Lock()
		defer mu.Unlock()
		if len(got) > 0 {
			t.Fatalf("one message too many: %q", got)
		}
	}
	stop := start()
	t.Log(next("DiamondKube now watches test"))
	quiet()

	const rule = policyPrefix + "same-namespace-only"
	if err := c.dyn.Resource(networkGVR).Namespace("payments").Delete(ctx, rule, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Log(next("1 protection stopped working on test"))
	quiet()
	stop()
	stop = start()
	quiet()
	defer func() { stop() }()
	v, err := c.Review(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.PutBack(ctx, v, func(string) {}); err != nil {
		t.Fatal(err)
	}
	next("Working again on test")
	quiet()
	b, err := notes.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var n Notes
	if err := json.Unmarshal(b, &n); err != nil {
		t.Fatal(err)
	}
	for _, f := range facets {
		if (n.Diamond.levelOf(f.ID) == unseen) != (f.ID == itself) {
			t.Errorf("%s in the history: level %d", f.ID, n.Diamond.levelOf(f.ID))
		}
	}

	if !armor {
		return
	}
	i := -1
	for j, w := range ws {
		if w.Namespace == "frontend" && w.Name == "storefront" {
			i = j
		}
	}
	for range 5 {
		if ps := c.attackApp(ctx, ws[i], Guards[2:3]); ps[0].Outcome != "blocked" {
			t.Fatalf("%+v", ps)
		}
	}
	m := next("Blocked on test: 1 attempt")
	if !strings.Contains(m, "storefront in frontend: open a shell") {
		t.Error(m)
	}
	t.Log(m)
	quiet()
}
