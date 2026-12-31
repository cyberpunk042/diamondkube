package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// looks makes a diamond with these levels. A negative one couldn't be read.
func looks(network, images int, facts ...Fact) *Diamond {
	d := &Diamond{}
	for id, l := range map[string]int{"network": network, "images": images} {
		f := Facet{ID: id, Level: max(l, 0)}
		if l < 0 {
			f.Unknown = "We couldn't look"
		}
		if id == "network" {
			f.Facts = facts
		}
		d.Facets = append(d.Facets, f)
	}
	return d
}

// Only changes are kept, with what's new about them. Not being able to look isn't a change.
func TestHistory(t *testing.T) {
	t.Parallel()
	h, at := &History{}, time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	if l := h.add(at, looks(1, 2, Fact{Gap, "db is open"})); len(l) != 2 || l[0].From != unseen {
		t.Fatalf("the first look: %+v", l)
	}
	if l := h.add(at.Add(time.Hour), looks(1, -1, Fact{Good, "all fine"})); len(l) != 0 || h.levelOf("images") != 2 {
		t.Fatalf("nothing changed: %+v", l)
	}
	l := h.add(at.Add(2*time.Hour), looks(0, 2, Fact{Good, "all fine"}, Fact{Good, "something good"}, Fact{Gap, "web is open"}, Fact{Info, "a note"}))
	if len(l) != 1 || l[0].line() != "Network: from baseline to nothing yet" || len(l[0].Why) != 1 || l[0].Why[0] != "web is open" {
		t.Fatalf("%+v", l)
	}

	// Two who saw the same: it happened once, when the first of them noticed.
	mine, late := &History{Changes: h.Changes[:2]}, h.Changes[2]
	late.At = late.At.Add(time.Hour)
	mine.merge(append([]Shift{h.Changes[2], late}, Shift{At: at.Add(-time.Hour), Facet: "images", From: unseen, To: 0}))
	if len(mine.Changes) != 4 || mine.levelOf("network") != 0 || mine.levelOf("images") != 2 || mine.Changes[3].At != h.Changes[2].At {
		t.Errorf("%+v", mine.Changes)
	}
	mine.trim(1)
	if len(mine.Changes) != 1 || mine.Changes[0].Facet != "network" {
		t.Errorf("the newest stay: %+v", mine.Changes)
	}
}

// A lost level is news once. If a rule is gone, that has a message of its own already.
func TestSlipped(t *testing.T) {
	t.Parallel()
	n, now := emptyNotes(), time.Now()
	n.Summary = now
	n.moved(now, "prod", looks(2, 2))
	n.moved(now.Add(time.Hour), "prod", looks(3, 2))
	if len(n.Waiting) != 0 {
		t.Fatalf("a first look and an improvement can wait for the summary: %+v", n.Waiting)
	}
	n.moved(now.Add(2*time.Hour), "prod", looks(1, 2, Fact{Gap, "web is open"}))
	if len(n.Waiting) != 1 || !strings.Contains(n.Waiting[0].Text(), "Network: from zero trust to baseline") || !strings.Contains(n.Waiting[0].Text(), "web is open") {
		t.Fatalf("%+v", n.Waiting)
	}
	n.Problems["x"] = &trouble{Level: Broken}
	n.moved(now.Add(3*time.Hour), "prod", looks(0, 2))
	if len(n.Waiting) != 1 {
		t.Errorf("two messages about one problem: %+v", n.Waiting)
	}
	if l := n.movedSince(); len(l) != 3 {
		t.Errorf("the summary has them all: %+v", l)
	}
}

// The file belongs to one cluster, and a damaged one is never replaced.
func TestHistoryFile(t *testing.T) {
	t.Parallel()
	at := HistoryNextTo(filepath.Join(t.TempDir(), "diamondkube.yaml"))
	if h, err := readHistory(at, "a"); err != nil || len(h.Changes) != 0 {
		t.Fatal(h, err)
	}
	for text, want := range map[string]string{`{"cluster":"a","changes":[{"facet":"network","to":2}]}`: "", `{"cluster":"b"}`: "another cluster", `{`: "damaged"} {
		if err := os.WriteFile(at, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := readHistory(at, "a")
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", text, err)
		}
	}
}
