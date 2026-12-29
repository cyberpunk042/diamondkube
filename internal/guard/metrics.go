package guard

import (
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"
)

const metricsPort = 9464

// measure writes down what Prometheus may read.
func (w *Watcher) measure() {
	n, b := w.notes, &strings.Builder{}
	about := func(name, help string) { fmt.Fprintf(b, "# HELP %s %s\n# TYPE %s gauge\n", name, help, name) }
	at := func(t time.Time) int64 {
		if t.IsZero() {
			return 0
		}
		return t.Unix()
	}
	about("diamondkube_last_check_timestamp_seconds", "When the last check that worked was done.")
	fmt.Fprintf(b, "diamondkube_last_check_timestamp_seconds %d\n", at(n.Checked))
	about("diamondkube_rules", "Saved rules that the check compares.")
	fmt.Fprintf(b, "diamondkube_rules %d\n", n.Policies)
	about("diamondkube_problems", "Open problems by level. Broken means that protection is missing.")
	for _, l := range []string{Broken, Unsure, Warning} {
		k := 0
		for _, p := range n.Problems {
			if p.Level == l && p.Gone.IsZero() {
				k++
			}
		}
		fmt.Fprintf(b, "diamondkube_problems{level=%s} %d\n", label(strings.ToLower(l)), k)
	}
	about("diamondkube_exploited_apps", "Running apps with this vulnerability, which attackers are known to use.")
	for _, id := range slices.Sorted(maps.Keys(n.Problems)) {
		if p := n.Problems[id]; len(p.Apps) > 0 && p.Gone.IsZero() {
			_, cve, _ := strings.Cut(id, "/")
			fmt.Fprintf(b, "diamondkube_exploited_apps{vulnerability=%s} %d\n", label(cve), len(p.Apps))
		}
	}
	about("diamondkube_messages_waiting", "Messages that couldn't be sent yet.")
	fmt.Fprintf(b, "diamondkube_messages_waiting %d\n", len(n.Waiting))
	about("diamondkube_attack_last_timestamp_seconds", "When KubeArmor or Tetragon last saw this, by app and attack.")
	for _, id := range slices.Sorted(maps.Keys(n.Attacks)) {
		if x := n.Attacks[id]; !x.Test {
			fmt.Fprintf(b, "diamondkube_attack_last_timestamp_seconds{app=%s,attack=%s,stopped=\"%t\"} %d\n", label(x.Where), label(x.What), x.Stopped, at(x.Last))
		}
	}
	s := b.String()
	w.page.Store(&s)
	w.turned.Store(time.Now().Unix())
}

// label writes a value the way Prometheus reads it.
func label(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s) + `"`
}

// ServeHTTP answers Prometheus, and the cluster's question whether the watcher still works.
func (w *Watcher) ServeHTTP(out http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/metrics":
		if p := w.page.Load(); p != nil {
			out.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
			_, _ = io.WriteString(out, *p)
			return
		}
		http.Error(out, "not ready yet", http.StatusServiceUnavailable)
	case "/healthz":
		// Before the first round it's only starting. One round can take minutes on a large cluster.
		if t := w.turned.Load(); t != 0 && time.Since(time.Unix(t, 0)) > 15*time.Minute {
			http.Error(out, "stuck", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(out, "ok\n")
	default:
		http.NotFound(out, r)
	}
}
