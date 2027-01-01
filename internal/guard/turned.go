package guard

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	mail "github.com/cyberpunk042/diamondkube/internal/alert"
)

// The watcher also tells you what your rules didn't let start. Two kinds can't wait for the daily summary. An app
// whose pods are refused is down, or soon will be, and whoever changed it may not look. And who tries to start a
// pod that could take over its node made a big mistake, or is up to something.

const (
	maxTurned  = 300 // different refusals that are remembered
	maxServers = 6   // API servers whose counters are remembered
)

// nodeRules are the rules whose pods could take over a node.
var nodeRules = []string{"no-privileged", "no-host-access", "no-host-files"}

// turned is something that wasn't allowed to start. Repeats only count up.
type turned struct {
	What  string    `json:"what"`
	By    string    `json:"by"`
	Why   []string  `json:"why"`
	App   bool      `json:"app,omitempty"`
	Last  time.Time `json:"last"`
	Count int       `json:"count"` // since the last summary
}

// risky tells whether what was refused could have taken over a node.
func risky(why []string) bool {
	return slices.ContainsFunc(nodeRules, func(id string) bool { return slices.Contains(why, ruleByID(id).Title) })
}

// because puts the reasons into words.
func because(by string, why []string) string {
	if strings.HasPrefix(by, "A ") || strings.HasPrefix(by, "The ") {
		by = lower(by)
	}
	if len(why) == 0 {
		return "Refused by " + by + "."
	}
	return "Refused by " + by + ". What's missing: " + few3(why) + "."
}

// turnedAway adds what the cluster didn't let start.
func (n *Notes) turnedAway(now time.Time, cluster string, l []Refusal) {
	var down, odd []mail.Item
	for _, r := range l {
		if r.At.Before(n.Started) && !r.Now {
			continue
		}
		var why []string
		for _, x := range r.Reasons {
			why = append(why, x.Title)
		}
		id := r.Namespace + "/" + r.Kind + "/" + r.Name
		if r.Kind == "Pod" || r.Kind == "Job" { // each has a new name
			id = r.Namespace + "/" + r.Kind + "/" + strings.Join(why, "/")
		}
		x := n.Turned[id]
		if x == nil && len(n.Turned) >= maxTurned {
			continue
		}
		first := x == nil || now.Sub(x.Last) > day
		if first {
			x = &turned{What: r.Name + " in " + r.Namespace, App: r.App}
			n.Turned[id] = x
		} else if !r.At.After(x.Last) && !r.Now {
			continue // the same event again
		}
		again := r.At.After(x.Last)
		x.By, x.Why, x.App = r.By, why, r.App
		if x.Last = later(x.Last, r.At); r.Now {
			x.Last = now // it stays news that it's down, not that it still is
		}
		if again || first {
			x.Count++
		}
		if !first {
			continue
		}
		switch {
		case r.App:
			down = append(down, mail.Item{Title: x.What + " can't start new pods", Detail: because(x.By, why)})
		case risky(why):
			odd = append(odd, mail.Item{Title: "Someone tried to start " + x.What, Detail: because(x.By, why) + " It could have taken over its node."})
		}
	}
	if len(down) > 0 {
		n.say(now, "Can't start on "+cluster+": "+plural(len(down), "app", "apps"), down,
			"Its old pods keep running, if there are any. To see what to change: diamondkube, then Ask, Why was it refused?")
	}
	if len(odd) > 0 {
		n.say(now, "Refused on "+cluster+": "+plural(len(odd), "dangerous pod", "dangerous pods"), odd,
			"It didn't start. If it wasn't you or a colleague, find out whose account it was. Your cluster's audit log knows, if it's on.")
	}
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// counted adds how often Kubernetes itself refused something, by rule. It doesn't say what, or whose it was.
func (n *Notes) counted(now time.Time, cluster string, by map[string]int) {
	var why []string
	for _, id := range slices.Sorted(maps.Keys(by)) {
		r := ruleByID(id)
		if r == nil || by[id] <= 0 {
			continue
		}
		n.Locked[id] += by[id]
		// An app that tries again and again counts here too, and we know that one by name.
		known := slices.ContainsFunc(slices.Collect(maps.Values(n.Turned)), func(x *turned) bool {
			return slices.Contains(x.Why, r.Title) && now.Sub(x.Last) < 2*time.Hour
		})
		if slices.Contains(nodeRules, id) && !known && now.Sub(n.Warned) > day {
			why = append(why, r.Title)
		}
	}
	if len(why) == 0 {
		return
	}
	n.Warned = now
	n.say(now, "Refused on "+cluster+": a dangerous pod", []mail.Item{{Title: "Someone tried to start a pod that could take over its node", Detail: because("Kubernetes itself", why)}},
		"It didn't start. Kubernetes only counts these, so we can't say whose it was. Your cluster's audit log knows, if it's on. More of the same only shows up in the daily summary.")
}

// refusedPods lists for the daily summary what couldn't start, and forgets what's over.
func (n *Notes) refusedPods(now time.Time) (items []mail.Item) {
	for _, id := range slices.Sorted(maps.Keys(n.Turned)) {
		x := n.Turned[id]
		if x.Count > 0 {
			t := "Someone tried to start " + x.What
			if x.App {
				t = x.What + " couldn't start new pods"
			}
			items = append(items, mail.Item{Title: t, Detail: because(x.By, x.Why)})
		}
		if x.Count = 0; now.Sub(x.Last) > day {
			delete(n.Turned, id)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(n.Locked)) {
		if r := ruleByID(id); r != nil {
			items = append(items, mail.Item{Title: "Kubernetes itself refused " + plural(n.Locked[id], "pod", "pods") + ": " + r.Title, Detail: "Each new try of the same app counts. It doesn't note whose they were."})
		}
	}
	clear(n.Locked)
	return items
}

// refused looks for what couldn't start since the last time.
func (w *Watcher) refused(ctx context.Context, full bool) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	l, err := w.Cluster.Refusals(ctx)
	if err != nil {
		if ctx.Err() == nil && !w.said["refused"] {
			w.said["refused"] = true
			w.Log("Can't see what was refused: " + err.Error())
		}
	} else {
		w.notes.turnedAway(time.Now(), w.Name, l)
	}
	if !full {
		return
	}
	server, now, err := w.Cluster.lockCounts(ctx)
	if err != nil {
		if ctx.Err() == nil && !w.said["counts"] {
			w.said["counts"] = true
			w.Log("Can't read how often Kubernetes itself refused something: " + err.Error())
		}
		return
	}
	// Our own tests count too, so what came while they ran is left out.
	tested := false
	if w.Tested != nil {
		_, to := w.Tested(ctx)
		tested = to.After(w.notes.Counted)
	}
	by := w.notes.since(server, now)
	if w.notes.Counted = time.Now(); !tested {
		w.notes.counted(time.Now(), w.Name, by)
	}
}

// since returns how much a server's counters went up. Each server counts for itself, and starts again at zero.
func (n *Notes) since(server string, now map[string]int) map[string]int {
	if server == "" {
		return nil
	}
	old, known := n.Servers[server]
	n.Servers[server] = now
	for len(n.Servers) > maxServers { // the names are start times, so the first one is the oldest
		delete(n.Servers, slices.Min(slices.Collect(maps.Keys(n.Servers))))
	}
	if t, err := strconv.ParseFloat(server, 64); !known && (err != nil || time.Unix(int64(t), 0).Before(n.Started)) {
		return nil // it counted long before we looked
	}
	out := map[string]int{}
	for id, k := range now {
		out[id] = k - old[id]
	}
	return out
}

var (
	lockCount = regexp.MustCompile(`^apiserver_validating_admission_policy_check_total\{(.*)\} ([0-9.e+]+)$`)
)

// lockName finds the rule behind a policy name of any brand: the first segment is the brand, the
// rest the rule's id. A name with no dash is another brand's, not one of ours.
func lockName(brand string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|,)policy="` + regexp.QuoteMeta(brand) + `-([a-z0-9-]+)"`)
}

// lockCounts reads how often each rule of ours was broken, from one API server's own numbers. The server's name
// is the moment that it started. It's "" if the server doesn't tell.
func (c *Cluster) lockCounts(ctx context.Context) (server string, by map[string]int, err error) {
	if !c.serves(lockGVR) {
		return "", nil, nil
	}
	r, err := c.kube.CoreV1().RESTClient().Get().AbsPath("/metrics").Stream(ctx)
	if err != nil {
		return "", nil, err
	}
	defer r.Close()
	return readCounts(r, c.brandPrefix())
}

// readCounts finds our numbers among some ten thousand others, without keeping those. prefix is the
// brand's, so a renamed setup's own rules count and another brand's never do.
func readCounts(r io.Reader, prefix string) (server string, by map[string]int, err error) {
	by = map[string]int{}
	name := lockName(strings.TrimSuffix(prefix, "-"))
	b := bufio.NewReaderSize(r, 64<<10)
	for {
		line, long, err := b.ReadLine()
		if errors.Is(err, io.EOF) {
			return server, by, nil
		}
		if err != nil {
			return "", nil, fmt.Errorf("read its numbers: %w", err)
		}
		if long || len(line) == 0 || line[0] != 'a' && line[0] != 'p' {
			continue
		}
		s := string(line)
		if v, ok := strings.CutPrefix(s, "process_start_time_seconds "); ok {
			server = v
			continue
		}
		m := lockCount.FindStringSubmatch(s)
		if m == nil || !strings.Contains(m[1], `enforcement_action="deny"`) {
			continue
		}
		p := name.FindStringSubmatch(m[1])
		k, err := strconv.ParseFloat(m[2], 64)
		if p == nil || err != nil {
			continue
		}
		by[cmp.Or(strings.TrimSuffix(p[1], "-debug"), p[1])] += int(k)
	}
}
