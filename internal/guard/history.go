package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	mail "github.com/cyberpunk042/diamondkube/internal/alert"
)

// How the diamond changed over time. Only changes are kept, so years fit in a small file. The watcher writes them
// down as they happen, and the wizard each time you look at a cluster that has a saved setup.

const (
	// HistoryFile is next to the saved setup, so that it can go into Git with it.
	HistoryFile = "diamondkube-history.json"
	maxChanges  = 1000 // the oldest go first
	unseen      = -1   // the level before the first look
	// The watcher can't judge itself: who hears its alerts is only readable for someone who may talk to every pod.
	itself = "watching"
)

// Shift is one facet that went from one level to another.
type Shift struct {
	At    time.Time `json:"at"`
	Facet string    `json:"facet"`
	From  int       `json:"from"` // -1 for the first look
	To    int       `json:"to"`
	Why   []string  `json:"why,omitempty"` // what we saw that wasn't so before
}

// History is every change, oldest first, and what the last look saw of each facet.
type History struct {
	Cluster string              `json:"cluster,omitempty"` // which one, if it's in a file
	Changes []Shift             `json:"changes"`
	Seen    map[string][]string `json:"seen"`
}

// levelOf returns the last known level of a facet.
func (h *History) levelOf(facet string) int {
	for _, c := range slices.Backward(h.Changes) {
		if c.Facet == facet {
			return c.To
		}
	}
	return unseen
}

// marks are the things that hold a facet up or down, in words.
func marks(f Facet) []string {
	var l []string
	for _, x := range f.Facts {
		if x.Kind == Good || x.Kind == Gap {
			l = append(l, x.Kind+": "+x.Text)
		}
	}
	return l
}

// changes compares a look with the last one. A facet that we couldn't read hasn't changed.
func (h *History) changes(now time.Time, d *Diamond) (l []Shift) {
	for _, f := range d.Facets {
		from := h.levelOf(f.ID)
		if f.Unknown != "" || from == f.Level {
			continue
		}
		c := Shift{At: now.UTC().Truncate(time.Second), Facet: f.ID, From: from, To: f.Level}
		kind := Good
		if f.Level < from {
			kind = Gap
		}
		if from != unseen {
			for _, m := range marks(f) {
				if text, ok := strings.CutPrefix(m, kind+": "); ok && !slices.Contains(h.Seen[f.ID], m) && len(c.Why) < 3 {
					c.Why = append(c.Why, shorten(text))
				}
			}
		}
		l = append(l, c)
	}
	return l
}

// add notes a look, and returns what changed since the last one.
func (h *History) add(now time.Time, d *Diamond) []Shift {
	l := h.changes(now, d)
	h.Changes = append(h.Changes, l...)
	h.trim(maxChanges)
	if h.Seen == nil {
		h.Seen = map[string][]string{}
	}
	for _, f := range d.Facets {
		if f.Unknown == "" {
			h.Seen[f.ID] = marks(f)
		}
	}
	return l
}

// trim forgets the oldest changes. What's left still says where each facet came from.
func (h *History) trim(most int) {
	if n := len(h.Changes) - most; n > 0 {
		h.Changes = slices.Clone(h.Changes[n:])
	}
}

// merge adds what someone else noted about the same cluster. Two who saw the same change count as one.
func (h *History) merge(other []Shift) {
	all := slices.Concat(h.Changes, other)
	slices.SortStableFunc(all, func(a, b Shift) int { return a.At.Compare(b.At) })
	h.Changes = []Shift{}
	for _, c := range all {
		if c.From = h.levelOf(c.Facet); c.From != c.To {
			h.Changes = append(h.Changes, c)
		}
	}
	h.trim(maxChanges)
}

// facetTitle is what the diamond calls a facet.
func facetTitle(facet string) string {
	for _, x := range facets {
		if x.ID == facet {
			return x.Title
		}
	}
	return facet
}

// levelWord is a level in words, for a sentence.
func levelWord(n int) string {
	if n < 0 || n >= len(levelNames) {
		return "not known"
	}
	return levelNames[n]
}

// line says what happened to a facet.
func (c Shift) line() string {
	return facetTitle(c.Facet) + ": from " + levelWord(c.From) + " to " + levelWord(c.To)
}

// readHistory reads the file of a cluster. No file means that nothing was kept yet.
func readHistory(path, cluster string) (*History, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &History{Cluster: cluster, Changes: []Shift{}}, nil
	}
	if err != nil {
		return nil, err
	}
	h := &History{}
	if err := json.Unmarshal(b, h); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", path, err)
	}
	if h.Cluster != cluster {
		return nil, fmt.Errorf("%s belongs to another cluster", path)
	}
	return h, nil
}

// watched reads what the watcher in the cluster noted.
func (c *Cluster) watched(ctx context.Context) ([]Shift, error) {
	m, err := c.kube.CoreV1().ConfigMaps(c.brandName()).Get(ctx, c.watcherName(WatcherNotes), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the watcher's notes: %w", err)
	}
	n := Notes{}
	if s := m.Data[notesKey]; s != "" {
		if err := json.Unmarshal([]byte(s), &n); err != nil {
			return nil, fmt.Errorf("the watcher's notes are damaged: %w", err)
		}
	}
	return n.Diamond.Changes, nil
}

// History puts together what the wizard kept in that file and what the watcher noted.
func (c *Cluster) History(ctx context.Context, path string) (*History, error) {
	id, err := c.clusterID(ctx)
	if err != nil {
		return nil, err
	}
	l, err := c.watched(ctx)
	if err != nil {
		return nil, err
	}
	h, err := readHistory(path, id)
	if err != nil {
		return nil, err
	}
	h.merge(l)
	return h, nil
}

// Remember adds the history to a diamond. If this cluster has a saved setup, what's new goes into the file next to it.
// Before that, only session has it, in memory. So the file also knows how it was before you saved for the first time.
// A history that can't be read or written says so, and doesn't hide the diamond.
func (c *Cluster) Remember(ctx context.Context, d *Diamond, path string, saved bool, session *History) {
	if !saved { // nobody asked us to write anything yet
		session.add(time.Now(), d)
	}
	h, err := c.History(ctx, path)
	if err != nil {
		d.Unkept = err.Error()
		return
	}
	h.merge(session.Changes)
	if !saved {
		d.History = h.Changes
		return
	}
	if h.Seen == nil {
		h.Seen = session.Seen
	}
	h.add(time.Now(), d)
	*session = History{}
	d.History, d.Kept = h.Changes, path
	b, err := json.MarshalIndent(h, "", " ")
	if err == nil {
		b = append(b, '\n')
		if old, _ := os.ReadFile(path); !bytes.Equal(old, b) {
			err = NotesFile(path).Save(ctx, b)
		}
	}
	if err != nil {
		d.Kept, d.Unkept = "", "It can't be saved: "+err.Error()
	}
}

// Recall adds the history to a report. It writes nothing.
func (c *Cluster) Recall(ctx context.Context, r *Report, path string) {
	h, err := c.History(ctx, path)
	if err != nil {
		r.Unkept = err.Error()
		return
	}
	r.History = h.Changes
}

// HistoryNextTo is the file with the history that belongs to a saved setup.
func HistoryNextTo(setup string) string { return filepath.Join(filepath.Dir(setup), HistoryFile) }

// moved notes a look at the diamond, and tells about facets that lost a level. If protection is missing, there's
// already a message about that, so then it only comes in the daily summary.
func (n *Notes) moved(now time.Time, cluster string, d *Diamond) {
	var fell []mail.Item
	for _, c := range n.Diamond.add(now, d) {
		if c.From > c.To {
			fell = append(fell, mail.Item{Title: c.line(), Detail: strings.Join(c.Why, " ")})
		}
	}
	for _, p := range n.Problems {
		if p.Level == Broken && p.Gone.IsZero() {
			return
		}
	}
	if len(fell) > 0 {
		n.say(now, "Less protected than before: "+cluster, fell, "To see what each side needs: diamondkube")
	}
}

// movedSince lists what changed since the last summary.
func (n *Notes) movedSince() (l []mail.Item) {
	for _, c := range n.Diamond.Changes {
		if c.From != unseen && c.At.After(n.Summary) {
			l = append(l, mail.Item{Title: c.line(), Detail: strings.Join(c.Why, " ")})
		}
	}
	return l
}

// look judges the diamond about once an hour. A change only counts if the next look sees it too, because an app may
// just be in the middle of an update.
func (w *Watcher) look(ctx context.Context) {
	now := time.Now()
	if w.doubt == "" && now.Sub(w.looked) < 4*w.Full {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	d, _, err := w.Cluster.judge(ctx, true, itself)
	if err != nil {
		if ctx.Err() == nil {
			w.Log("The diamond can't be judged: " + err.Error())
		}
		return
	}
	for _, f := range d.Facets {
		if f.Unknown != "" && !w.said[f.ID+f.Unknown] {
			w.said[f.ID+f.Unknown] = true
			w.Log(f.Title + ": " + f.Unknown)
		}
	}
	doubt := ""
	for _, c := range w.notes.Diamond.changes(now, d) {
		if c.From != unseen {
			doubt += c.line() + "\n"
		}
	}
	if w.looked = now; doubt != w.doubt {
		w.doubt = doubt
		if doubt != "" {
			return
		}
	}
	w.doubt = ""
	w.notes.moved(now, w.Name, d)
}
