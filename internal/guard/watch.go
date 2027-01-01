package guard

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	mail "github.com/cyberpunk042/diamondkube/internal/alert"
	"github.com/cyberpunk042/diamondkube/internal/traffic"
)

// The watcher runs the check by itself and tells people what it finds. It keeps notes, so that one
// problem gives one message, also after a restart. What it decides is written down before it's
// sent, so a message can come twice in rare cases, but never gets lost.

const (
	// WatcherSpace is the namespace where the watcher lives.
	WatcherSpace = "diamondkube"
	// WatcherNotes is the config map with what it remembers.
	WatcherNotes = "diamondkube-watcher"
	notesKey     = "notes.json"

	day        = 24 * time.Hour
	maxTold    = 3   // messages about one problem that keeps coming back
	maxAttacks = 500 // different ones that are remembered
	maxWaiting = 50  // messages that couldn't be sent yet
	maxFailed  = 3   // checks in a row that didn't work, before that's a problem itself
)

// trouble is one problem that the watcher knows about, from the first time it saw it until it's over.
type trouble struct {
	Level   string    `json:"level"`
	Title   string    `json:"title"`
	Detail  string    `json:"detail"`
	Since   time.Time `json:"since"`
	Gone    time.Time `json:"gone,omitzero"`
	Told    int       `json:"told,omitempty"`
	Slow    bool      `json:"slow,omitempty"`    // only the full check can see it
	Fixable bool      `json:"fixable,omitempty"` // putting the saved policy back solves it
	Apps    []string  `json:"apps,omitempty"`    // with a vulnerability that's being exploited
}

// attack is one kind of attack on one app. Repeats only count up.
type attack struct {
	Where   string    `json:"where"`
	What    string    `json:"what"`
	Program string    `json:"program"`
	By      string    `json:"by,omitempty"` // the tool that saw it. Empty means KubeArmor, in notes of older versions
	Stopped bool      `json:"stopped"`
	Test    bool      `json:"test,omitempty"` // it came while DiamondKube ran its own
	Last    time.Time `json:"last"`
	Count   int       `json:"count"` // since the last summary
}

// Notes are everything the watcher remembers.
type Notes struct {
	Started  time.Time           `json:"started"`
	Checked  time.Time           `json:"checked"` // the last check that worked
	Alerts   time.Time           `json:"alerts"`  // alerts about running apps are read up to here
	Summary  time.Time           `json:"summary"`
	Through  []string            `json:"through"` // how it tells people
	Policies int                 `json:"policies"`
	Tips     int                 `json:"tips"`
	Failed   int                 `json:"failed,omitempty"`
	Scanned  time.Time           `json:"scanned,omitzero"` // when we last read what the scanner found
	Problems map[string]*trouble `json:"problems"`
	Attacks  map[string]*attack  `json:"attacks"`
	Waiting  []mail.Message      `json:"waiting,omitempty"`

	// Refused connections, by the app that asked, and when we last told about them. Ears are what reports them.
	Callers map[string]*caller `json:"callers,omitempty"`
	Called  time.Time          `json:"called,omitzero"`
	Ears    []string           `json:"ears,omitempty"`
	// What couldn't start, and what Kubernetes itself counted: by rule, and how far each API server's counters were.
	Turned  map[string]*turned        `json:"turned,omitempty"`
	Locked  map[string]int            `json:"locked,omitempty"`
	Servers map[string]map[string]int `json:"servers,omitempty"`
	Counted time.Time                 `json:"counted,omitzero"`
	Warned  time.Time                 `json:"warned,omitzero"`
	// How the diamond changed.
	Diamond History `json:"diamond"`
}

// fill makes the maps that aren't there yet, also in notes of an older version.
func (n *Notes) fill() {
	if n.Problems == nil {
		n.Problems = map[string]*trouble{}
	}
	if n.Attacks == nil {
		n.Attacks = map[string]*attack{}
	}
	if n.Callers == nil {
		n.Callers = map[string]*caller{}
	}
	if n.Turned == nil {
		n.Turned = map[string]*turned{}
	}
	if n.Locked == nil {
		n.Locked = map[string]int{}
	}
	if n.Servers == nil {
		n.Servers = map[string]map[string]int{}
	}
}

// say puts a message in the queue. If too many wait, the oldest go.
func (n *Notes) say(now time.Time, title string, items []mail.Item, next string) {
	n.Waiting = append(n.Waiting, mail.New(now, title, items, next))
	if len(n.Waiting) > maxWaiting {
		n.Waiting = n.Waiting[len(n.Waiting)-maxWaiting:]
	}
}

// problemID stays the same as long as the problem does, so that you hear about it once.
func problemID(x Notice) string {
	id := x.Level + "/" + cmp.Or(x.id, x.Title)
	if x.policy != nil {
		id += "/" + key(x.policy)
	}
	return id
}

// news tells whether a check found missing protection that wasn't known yet.
func (n *Notes) news(v *Review) bool {
	return slices.ContainsFunc(v.Notices, func(x Notice) bool {
		p := n.Problems[problemID(x)]
		return x.Level == Broken && (p == nil || !p.Gone.IsZero())
	})
}

// learn compares a check with the notes, and writes the messages that are due.
func (n *Notes) learn(now time.Time, cluster string, v *Review) {
	if n.Failed >= maxFailed {
		n.say(now, "DiamondKube can check "+cluster+" again", nil, "")
	}
	n.Failed, n.Checked, n.Policies = 0, now, v.Checked
	if v.full {
		n.Tips = v.Count(Tip)
	}
	if v.scanned != nil {
		n.Scanned = now
	}
	seen := map[string]bool{}
	var broken, fixed, holes, closed []mail.Item
	fixable, again := false, false
	for i, x := range v.Notices {
		if x.Level == Tip {
			continue
		}
		id := problemID(x)
		seen[id] = true
		p := n.Problems[id]
		if p == nil || !p.Gone.IsZero() {
			if p == nil {
				p = &trouble{Level: x.Level, Title: x.Title, Slow: i >= v.quick}
				n.Problems[id] = p
			}
			p.Since, p.Gone, p.Apps = now, time.Time{}, nil
			if x.Level == Broken && p.Told < maxTold {
				p.Told++
				again = again || p.Told == maxTold
				broken = append(broken, mail.Item{Title: x.Title, Detail: x.Detail})
				fixable = fixable || x.policy != nil
			}
		}
		p.Title, p.Detail, p.Fixable = x.Title, x.Detail, x.policy != nil
		if x.apps != nil {
			fresh := slices.DeleteFunc(slices.Clone(x.apps), func(a string) bool { return slices.Contains(p.Apps, a) })
			if len(fresh) > 0 && p.Told < maxTold {
				p.Told++
				detail := x.Detail
				if len(p.Apps) > 0 {
					detail = "New in " + few3(fresh) + ". " + detail
				}
				holes = append(holes, mail.Item{Title: x.Title, Detail: detail})
			}
			// An app that the scanner is looking at again hasn't become safe.
			p.Apps = append(slices.Clone(x.apps), slices.DeleteFunc(p.Apps, func(a string) bool { return slices.Contains(x.apps, a) || !v.unsure(a) })...)
		}
	}
	for _, id := range slices.Sorted(maps.Keys(n.Problems)) {
		p := n.Problems[id]
		switch {
		case seen[id] || p.Slow && !v.full:
		case p.Gone.IsZero() && len(p.Apps) > 0 && (v.scanned == nil || slices.ContainsFunc(p.Apps, v.unsure)): // nobody knows
		case p.Gone.IsZero():
			p.Gone = now
			if p.Told > 0 && len(p.Apps) > 0 {
				id, _, _ := strings.Cut(p.Title, " ")
				closed = append(closed, mail.Item{Title: id, Detail: "It was in " + few3(p.Apps) + "."})
			} else if p.Told > 0 {
				fixed = append(fixed, mail.Item{Title: p.Title})
			}
		case now.Sub(p.Gone) > day:
			delete(n.Problems, id)
		}
	}
	if len(broken) > 0 {
		next := "To see everything: diamondkube check"
		if fixable {
			next = "If nobody meant to do this, find out who did. To put your saved rules back: diamondkube check -restore"
		}
		if again {
			next += ". This keeps coming back, so you won't get another message about it until it has been fine for a day."
		}
		n.say(now, plural(len(broken), "protection", "protections")+" stopped working on "+cluster, broken, next)
	}
	if len(fixed) > 0 {
		n.say(now, "Working again on "+cluster, fixed, "")
	}
	if len(holes) > 0 {
		n.say(now, "Attackers can use "+plural(len(holes), "vulnerability", "vulnerabilities")+" in your apps on "+cluster, holes,
			"Update the most exposed app first. To see them in order, with newer images: diamondkube, then the facet Vulnerabilities.")
	}
	if len(closed) > 0 {
		n.say(now, "No longer in your apps on "+cluster, closed, "")
	}
}

// failed notes a check that didn't work. A short hiccup is normal, for example during an upgrade.
func (n *Notes) failed(now time.Time, cluster string, err error) {
	if n.Failed++; n.Failed == maxFailed {
		n.say(now, "DiamondKube can't check "+cluster, []mail.Item{{Title: "The last 3 checks didn't work", Detail: err.Error()}}, "Until this works again, you won't hear about missing protection.")
	}
}

// attacked adds what KubeArmor or Tetragon saw. Only the first of each kind is urgent. Our own test attacks are
// kept apart, so that they never hide a real one.
func (n *Notes) attacked(now time.Time, cluster string, as []alert, ours func(alert) bool) {
	var fresh []mail.Item
	for _, a := range as {
		stopped := a.Action == "Block"
		if !stopped && a.Action != "Audit" {
			continue
		}
		for _, name := range strings.Split(a.PolicyName, ",") {
			g, app := guardOf(name)
			if g == nil {
				continue
			}
			id, test := a.Action+"/"+a.NamespaceName+"/"+name, ours(a)
			if test {
				id += "/test"
			}
			x := n.Attacks[id]
			if x == nil && len(n.Attacks) >= maxAttacks {
				continue
			}
			first := x == nil || now.Sub(x.Last) > day
			if first {
				old := 0
				if x != nil {
					old = x.Count
				}
				x = &attack{Where: app + " in " + a.NamespaceName, What: g.Attack, Program: a.ProcessName, By: a.by, Stopped: stopped, Test: test, Count: old}
				n.Attacks[id] = x
			}
			x.Last = now
			x.Count++
			if first && stopped && !test {
				fresh = append(fresh, mail.Item{Title: x.Where + ": " + lower(x.What), Detail: cmp.Or(x.By, kubeArmor.name) + " stopped it. Program: " + x.Program})
			}
		}
	}
	if len(fresh) == 0 {
		return
	}
	const next = "If it wasn't you, treat the app as broken into: look at what else it did, and replace its pods. More of the same only shows up in the daily summary."
	n.say(now, "Blocked on "+cluster+": "+plural(len(fresh), "attempt", "different attempts"), fresh, next)
}

// guardOf finds the guard and the app behind a policy's name. Any brand can prefix it, so the
// first segment is the brand and the rest must be a guard's id and the app's kind and name.
func guardOf(name string) (*Guard, string) {
	brand, rest, ok := strings.Cut(name, "-")
	if !ok || brand == "" {
		return nil, ""
	}
	for i, g := range Guards {
		if tail, ok := strings.CutPrefix(rest, g.ID+"-"); ok {
			_, app, _ := strings.Cut(tail, "-") // the kind comes first
			return &Guards[i], app
		}
	}
	return nil, ""
}

// summarize writes the daily summary. It's also the sign that the watcher still works.
func (n *Notes) summarize(now time.Time, cluster string, hello bool) {
	var items []mail.Item
	add := func(level, prefix string) (found int) {
		for _, id := range slices.Sorted(maps.Keys(n.Problems)) {
			if p := n.Problems[id]; p.Level == level && p.Gone.IsZero() {
				items = append(items, mail.Item{Title: prefix + p.Title, Detail: p.Detail})
				found++
			}
		}
		return found
	}
	broken := add(Broken, "Not working: ")
	for _, id := range slices.Sorted(maps.Keys(n.Attacks)) {
		x := n.Attacks[id]
		if x.Count > 0 {
			by := cmp.Or(x.By, kubeArmor.name)
			did := by + " stopped it "
			if !x.Stopped {
				did = by + " only watches this, and saw it "
			}
			if x.Test {
				did = "During DiamondKube's own test. " + did
			}
			items = append(items, mail.Item{Title: x.Where + ": " + lower(x.What), Detail: did + plural(x.Count, "time", "times") + ". Program: " + x.Program})
		}
		if x.Count = 0; now.Sub(x.Last) > day {
			delete(n.Attacks, id)
		}
	}
	items = append(items, n.movedSince()...)
	items = append(items, n.refusedPods(now)...)
	items = append(items, n.refusedCalls(now)...)
	add(Unsure, "Couldn't check: ")
	add(Warning, "")
	title := "Still protected: " + cluster
	switch {
	case n.Failed >= maxFailed:
		title = "Unknown: " + cluster + " can't be checked right now"
	case broken > 0:
		title = "Not protected: " + plural(broken, "problem", "problems") + " on " + cluster
	}
	if hello {
		title = "DiamondKube now watches " + cluster
	}
	if broken == 0 && n.Failed < maxFailed {
		items = append([]mail.Item{{Title: plural(n.Policies, "rule", "rules") + " match your saved setup"}}, items...)
	}
	next := "You get this every day. If it doesn't come, the watcher has stopped."
	if n.Tips > 0 {
		next += " " + plural(n.Tips, "tip", "tips") + " for you: diamondkube check"
	}
	n.say(now, title, items, next)
	n.Summary = now
}

// due tells whether a daily summary should have been sent since the last one.
func due(now, last time.Time, at time.Duration) bool {
	y, m, d := now.Date()
	t := time.Date(y, m, d, int(at/time.Hour), int(at%time.Hour/time.Minute), 0, 0, now.Location())
	if t.After(now) {
		t = time.Date(y, m, d-1, t.Hour(), t.Minute(), 0, 0, now.Location())
	}
	return last.Before(t)
}

// Watcher runs until its context ends.
type Watcher struct {
	Cluster *Cluster
	Load    func(context.Context) (*Record, error) // read again each time, so a newer save counts at once
	Name    string                                 // what to call the cluster
	Tell    []mail.Sender
	Keep    Keeper
	Daily   time.Duration // when the summary goes out, after midnight
	// Refresh keeps the lists of refused and scanned images up to date, and lets pods start after their scan. Only the watcher in the cluster does.
	Refresh bool
	Log     func(string)
	// Tested tells when DiamondKube last ran its own test attacks, if it can know.
	Tested func(context.Context) (from, to time.Time)
	// Hear finds what reports refused connections. It may return nothing. Without it, only the proxies of a mesh count.
	Hear func(context.Context) (traffic.Source, error)

	// How often. Zero means the usual.
	Quick, Full, Read, Settle time.Duration

	notes  *Notes
	lines  map[[32]byte]time.Time // alerts that were counted
	waits  map[string]*wait       // by sender
	stored string
	saved  time.Time
	heard  knocks
	reads  map[string]time.Time   // when each kind of proxy was last read
	said   map[string]bool        // what the log says only once
	looked time.Time              // when it last judged the diamond
	doubt  string                 // what changed there, if only one look saw it so far
	page   atomic.Pointer[string] // its metrics
	turned atomic.Int64           // when it last came round
}

// ErrChanging means that the wizard is changing the rules right now.
var ErrChanging = errors.New("the wizard is changing the rules")

// wait is how long to leave a sender alone after it failed. It doubles each time.
type wait struct {
	until time.Time
	next  time.Duration
}

// Keeper stores the notes.
type Keeper interface {
	Load(context.Context) ([]byte, error) // nothing means there are none yet
	Save(context.Context, []byte) error
}

// Run watches. It only returns an error that waiting won't solve.
func (w *Watcher) Run(ctx context.Context) error {
	w.Quick, w.Full, w.Read, w.Settle = cmp.Or(w.Quick, time.Minute), cmp.Or(w.Full, 15*time.Minute), cmp.Or(w.Read, 20*time.Second), cmp.Or(w.Settle, 15*time.Second)
	w.lines, w.waits, w.reads, w.said = map[[32]byte]time.Time{}, map[string]*wait{}, map[string]time.Time{}, map[string]bool{}
	if err := w.open(ctx); err != nil {
		return err
	}
	if w.Hear != nil {
		listening, end := context.WithCancel(ctx)
		done := make(chan struct{})
		defer func() { end(); <-done }()
		go func() {
			defer close(done)
			w.hear(listening)
		}()
	}
	var quick, full, read, refused time.Time
	for {
		now := time.Now()
		if now.Sub(quick) >= w.Quick {
			all := now.Sub(full) >= w.Full
			err := w.check(ctx, all)
			if errors.Is(err, ErrOtherCluster) {
				return err
			}
			if !errors.Is(err, ErrChanging) {
				w.denied(ctx, all)
				if all || now.Sub(refused) >= w.Full/3 { // this reads more than the quick check does
					w.refused(ctx, all)
					refused = now
				}
			}
			if quick = now; all && err == nil {
				full = now
				w.look(ctx)
			}
		}
		if now.Sub(read) >= w.Read {
			w.alerts(ctx)
			w.release(ctx)
			read = now
		}
		w.notes.callers(time.Now(), w.Name)
		if n := w.notes; n.Summary.IsZero() {
			if !n.Checked.IsZero() || n.Failed >= maxFailed {
				n.summarize(time.Now(), w.Name, true)
			}
		} else if due(time.Now(), n.Summary, w.Daily) {
			n.summarize(time.Now(), w.Name, false)
		}
		if err := w.save(ctx); err != nil && ctx.Err() == nil {
			w.Log("The notes can't be saved, so a restart may repeat messages: " + err.Error())
		}
		w.deliver(ctx)
		w.measure()
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(min(w.Read, w.Quick, 5*time.Second)):
		}
	}
}

// open reads the notes of an earlier run, or starts new ones.
func (w *Watcher) open(ctx context.Context) error {
	b, err := w.Keep.Load(ctx)
	if err != nil {
		return fmt.Errorf("read the watcher's notes: %w", err)
	}
	n := &Notes{}
	if len(b) > 0 {
		if err := json.Unmarshal(b, n); err != nil {
			return fmt.Errorf("the watcher's notes are damaged. Delete them to start again: %w", err)
		}
	}
	now := time.Now()
	if n.Started.IsZero() {
		n.Started, n.Alerts = now, now
	}
	n.fill()
	n.Through = nil
	for _, s := range w.Tell {
		n.Through = append(n.Through, s.Name())
	}
	w.notes = n
	return nil
}

// check compares the cluster with the saved setup once, and notes what's new. A full check also looks at
// apps, images and connections.
func (w *Watcher) check(ctx context.Context, full bool) error {
	look := func() (*Review, error) {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		r, err := w.Load(ctx)
		if err != nil {
			return nil, err
		}
		v, err := w.Cluster.review(ctx, r, full)
		if err != nil {
			return nil, err
		}
		if k := keptBy(r.policies()); full && k != nil {
			if on, err := w.Cluster.alertsOn(ctx, k); err != nil {
				return nil, err
			} else if !on {
				v.add(Unsure, "Blocked attacks can't be seen", k.name+" doesn't write its alerts where DiamondKube can read them. Step 2 of the wizard shows how to turn that on.")
			}
		}
		if full && r.Answers.refusesExploited() && w.Refresh {
			if err := w.Cluster.refreshRefused(ctx, r.Answers.grace()); err != nil {
				v.add(Unsure, "The list of refused images can't be updated", err.Error())
			}
		}
		if full && r.Answers.scansFirst() && w.Refresh {
			if err := w.Cluster.refreshScanned(ctx); err != nil {
				v.add(Unsure, "The list of scanned images can't be updated", err.Error())
			}
		}
		return v, nil
	}
	v, err := look()
	if err == nil && w.notes.news(v) {
		// Something may be in the middle of an update. Look again before waking anyone.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(w.Settle):
		}
		v, err = look()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, ErrChanging) {
		return err
	}
	if err != nil {
		w.Log("The check didn't work: " + err.Error())
		w.notes.failed(time.Now(), w.Name, err)
		return err
	}
	w.notes.learn(time.Now(), w.Name, v)
	return nil
}

// alerts reads what KubeArmor or Tetragon saw since the last time, and a little before, in case a line was late.
func (w *Watcher) alerts(ctx context.Context) {
	const late = 10 * time.Second
	now := time.Now()
	as, err := w.Cluster.alerts(ctx, min(now.Sub(w.notes.Alerts), day)+late)
	if err != nil { // the full check says so
		if !errors.Is(err, errNoAlerts) && ctx.Err() == nil {
			w.Log(err.Error())
		}
		return
	}
	var fresh []alert
	for _, a := range after(as, w.notes.Started) {
		if _, ok := w.lines[a.id]; !ok {
			fresh = append(fresh, a)
		}
		w.lines[a.id] = now
	}
	maps.DeleteFunc(w.lines, func(_ [32]byte, t time.Time) bool { return now.Sub(t) > 5*time.Minute })
	var from, to time.Time
	if len(fresh) > 0 && w.Tested != nil {
		from, to = w.Tested(ctx)
	}
	w.notes.attacked(now, w.Name, fresh, func(a alert) bool {
		at, err := time.Parse(time.RFC3339Nano, a.UpdatedTime)
		return err == nil && !at.Before(from) && !at.After(to)
	})
	w.notes.Alerts = now
}

// release lets new pods start whose images were scanned.
func (w *Watcher) release(ctx context.Context) {
	if !w.Refresh {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	n, err := w.Cluster.release(ctx, w.Load)
	if n > 0 {
		w.Log(plural(n, "pod", "pods") + " may start now, after the scan")
	}
	if err != nil && !errors.Is(err, ErrChanging) && ctx.Err() == nil { // the check says what's missing
		w.Log(err.Error())
	}
}

// after leaves out what happened before the watcher first started. That isn't news.
func after(as []alert, start time.Time) []alert {
	return slices.DeleteFunc(as, func(a alert) bool {
		at, err := time.Parse(time.RFC3339Nano, a.UpdatedTime)
		return err == nil && at.Before(start)
	})
}

// stuck counts the messages that should have been sent by now. Each one waits for a moment first, because the
// notes are saved before it goes out.
func (n *Notes) stuck(now time.Time) (count int) {
	for _, m := range n.Waiting {
		if now.Sub(m.At) > time.Minute {
			count++
		}
	}
	return count
}

// save writes the notes when something in them matters, and otherwise only now and then.
func (w *Watcher) save(ctx context.Context) error {
	n := *w.notes
	n.Checked, n.Alerts, n.Counted = time.Time{}, time.Time{}, time.Time{}
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	if string(b) == w.stored && time.Since(w.saved) < 2*time.Minute {
		return nil
	}
	all, err := json.Marshal(w.notes)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := w.Keep.Save(ctx, all); err != nil {
		return err
	}
	w.stored, w.saved = string(b), time.Now()
	return nil
}

// deliver sends what's waiting, in order. Slack takes about one message per second.
func (w *Watcher) deliver(ctx context.Context) {
	n := w.notes
	if len(w.Tell) == 0 {
		n.Waiting = nil // whoever reads the metrics knows it all
		return
	}
	changed := false
	for _, s := range w.Tell {
		x := w.waits[s.Name()]
		if x == nil {
			x = &wait{}
			w.waits[s.Name()] = x
		}
		for i := range n.Waiting {
			m := &n.Waiting[i]
			if slices.Contains(m.Sent, s.Name()) {
				continue
			}
			if ctx.Err() != nil || time.Now().Before(x.until) {
				break
			}
			err := s.Send(ctx, *m)
			p := (*mail.Problem)(nil)
			if err != nil && (!errors.As(err, &p) || !p.Useless) {
				x.next = min(max(2*x.next, 15*time.Second), 10*time.Minute)
				pause := x.next
				if p != nil {
					pause = max(pause, p.After)
				}
				x.until = time.Now().Add(pause)
				w.Log(fmt.Sprintf("%s didn't take a message, so we try again in %s: %v", s.Name(), pause, err))
				break
			}
			if err != nil {
				w.Log(fmt.Sprintf("%s refused a message for good: %v", s.Name(), err))
			} else {
				w.Log("Sent through " + s.Name() + ": " + m.Title)
			}
			m.Sent, x.next, x.until, changed = append(m.Sent, s.Name()), 0, time.Now().Add(1100*time.Millisecond), true
			select {
			case <-ctx.Done():
			case <-time.After(time.Until(x.until)):
			}
		}
	}
	if !changed {
		return
	}
	n.Waiting = slices.DeleteFunc(n.Waiting, func(m mail.Message) bool {
		return !slices.ContainsFunc(w.Tell, func(s mail.Sender) bool { return !slices.Contains(m.Sent, s.Name()) })
	})
	// Also when we're being stopped: otherwise the next start would send it again.
	if err := w.save(context.WithoutCancel(ctx)); err != nil {
		w.Log("The notes can't be saved, so a restart may repeat messages: " + err.Error())
	}
}

// NotesFile keeps the notes in a file.
type NotesFile string

// Load reads the file. No file means no notes yet.
func (f NotesFile) Load(context.Context) ([]byte, error) {
	b, err := os.ReadFile(string(f))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// Save replaces the file in one step, so an interruption can't leave half of it.
func (f NotesFile) Save(_ context.Context, b []byte) error {
	t, err := os.CreateTemp(filepath.Dir(string(f)), ".diamondkube-*")
	if err != nil {
		return err
	}
	defer os.Remove(t.Name())
	_, err = t.Write(b)
	if err = errors.Join(err, t.Close()); err != nil {
		return err
	}
	return os.Rename(t.Name(), string(f))
}

// notesMap keeps them in a config map. It must exist, so the watcher needs no right to make one.
type notesMap struct{ c *Cluster }

// NotesInCluster keeps the notes in the watcher's own config map.
func (c *Cluster) NotesInCluster() Keeper { return notesMap{c} }

// get reads the config map with the watcher's notes.
func (k notesMap) get(ctx context.Context) (*corev1.ConfigMap, error) {
	space, name := k.c.brandName(), k.c.watcherName(WatcherNotes)
	m, err := k.c.kube.CoreV1().ConfigMaps(space).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("the config map %s in %s is missing. It comes with the watcher", name, space)
	}
	return m, err
}

// Load reads the notes from the config map.
func (k notesMap) Load(ctx context.Context) ([]byte, error) {
	m, err := k.get(ctx)
	if err != nil {
		return nil, err
	}
	return []byte(m.Data[notesKey]), nil
}

// Save writes the notes into the config map.
func (k notesMap) Save(ctx context.Context, b []byte) error {
	m, err := k.get(ctx)
	if err != nil {
		return err
	}
	if m.Data == nil {
		m.Data = map[string]string{}
	}
	m.Data[notesKey] = string(b)
	_, err = k.c.kube.CoreV1().ConfigMaps(m.Namespace).Update(ctx, m, metav1.UpdateOptions{FieldManager: managedBy})
	return err
}
