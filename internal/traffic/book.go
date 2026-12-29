package traffic

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

// Book is what was learned so far. It says who connects to whom, and also when nobody was looking.
type Book struct {
	Version int    `json:"version"`
	Network string `json:"network"`           // Cilium or Calico
	Cluster string `json:"cluster,omitempty"` // which one, if these notes are in a file
	// Watched are the times that we listened. Between them, we know nothing.
	Watched []Span `json:"watched"`
	Lost    uint64 `json:"lost,omitempty"` // flows that the network couldn't write down in time
	Deaf    []Span `json:"deaf,omitempty"` // times that at least one node didn't answer
	Full    bool   `json:"full,omitempty"` // there was more than fits
	Sides   []Side `json:"sides"`
	Lines   []Line `json:"lines"`
}

// Span is a time that we listened.
type Span struct {
	From time.Time `json:"from"`
	To   time.Time `json:"to"`
}

// Line is one kind of connection. From and To are places in Sides.
type Line struct {
	From    int       `json:"from"`
	To      int       `json:"to"`
	Port    int32     `json:"port"`
	UDP     bool      `json:"udp,omitempty"`
	Refused bool      `json:"refused,omitempty"`
	Address string    `json:"address,omitempty"` // of a place outside
	Names   []string  `json:"names,omitempty"`
	Days    int       `json:"days"` // on how many days we saw it
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
}

const (
	bookVersion = 1
	maxLines    = 4000
	maxSides    = 1000
	maxPlaces   = 100       // addresses outside, for each app. A crawler has thousands
	maxSpans    = 200       // after that, the oldest go
	maxBook     = 900 << 10 // a config map takes 1 MB
	quiet       = 90 * time.Second
)

// Recorder keeps a book.
type Recorder struct {
	mu     sync.Mutex
	b      Book
	side   map[string]int
	line   map[string]int
	places map[int]int
	serves map[[2]int]bool // a side, and a port that it answers on
	deaf   bool
	fresh  bool
}

// NewRecorder goes on with a book, or starts one if there are no notes.
func NewRecorder(network string, notes []byte) (*Recorder, error) {
	r := &Recorder{b: Book{Version: bookVersion, Network: network}, side: map[string]int{}, line: map[string]int{}, places: map[int]int{}, serves: map[[2]int]bool{}, fresh: true}
	if len(notes) == 0 {
		return r, nil
	}
	b, err := Read(notes)
	if err != nil {
		return nil, err
	}
	if b.Network != network {
		return nil, fmt.Errorf("these notes are about %s, and this cluster has %s", b.Network, network)
	}
	r.b = *b
	for i, s := range b.Sides {
		r.side[s.key()] = i
	}
	for i, l := range b.Lines {
		r.line[l.key()] = i
		if !l.Refused {
			r.serves[[2]int{l.To, int(l.Port)}] = true
		}
		if l.Address != "" {
			r.places[l.From]++
		}
	}
	return r, nil
}

// Read reads a book, and checks that it holds together.
func Read(notes []byte) (*Book, error) {
	b := &Book{}
	if err := json.Unmarshal(notes, b); err != nil {
		return nil, fmt.Errorf("the notes are damaged: %w", err)
	}
	if b.Version != bookVersion {
		return nil, fmt.Errorf("the notes are of version %d, and this program reads version %d", b.Version, bookVersion)
	}
	for _, l := range b.Lines {
		if min(l.From, l.To) < 0 || max(l.From, l.To) >= len(b.Sides) {
			return nil, fmt.Errorf("the notes are damaged: a connection has no side %d", max(l.From, l.To))
		}
	}
	return b, nil
}

// key is the same for all copies of an app, and differs for everything else.
func (s Side) key() string {
	b := &strings.Builder{}
	fmt.Fprintf(b, "%s|%s|%s", s.Place, s.Namespace, s.Pod)
	for _, k := range slices.Sorted(maps.Keys(s.Labels)) {
		fmt.Fprintf(b, "|%s=%s", k, s.Labels[k])
	}
	return b.String()
}

func (l Line) key() string {
	return fmt.Sprintf("%d>%d:%d %t %t %s", l.From, l.To, l.Port, l.UDP, l.Refused, l.Address)
}

// Last is until when we listened.
func (b *Book) Last() time.Time {
	if len(b.Watched) == 0 {
		return time.Time{}
	}
	return b.Watched[len(b.Watched)-1].To
}

// Since is when we started.
func (b *Book) Since() time.Time {
	if len(b.Watched) == 0 {
		return time.Time{}
	}
	return b.Watched[0].From
}

// Heard is how long we listened, and Missed how long we didn't in between.
func (b *Book) Heard() (heard, missed time.Duration) {
	for i, s := range b.Watched {
		heard += s.To.Sub(s.From)
		if i > 0 {
			missed += s.From.Sub(b.Watched[i-1].To)
		}
	}
	return heard, missed
}

// Covers tells whether we listened during all of that time.
func (b *Book) Covers(from, to time.Time) bool {
	return slices.ContainsFunc(b.Watched, func(s Span) bool { return !from.Before(s.From) && !to.After(s.To) })
}

// Last is until when the recorder listened.
func (r *Recorder) Last() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.b.Last()
}

// Again says that the source starts over, so what comes next may not join what we have.
func (r *Recorder) Again() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.fresh, r.deaf = true, false
}

// Tell writes down what a source reports.
func (r *Recorder) Tell(x Report) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.b.Lost += x.Lost
	if x.Ears {
		r.deaf = len(x.Deaf) > 0
	}
	if !x.Upto.IsZero() {
		r.b.Watched = extend(r.b.Watched, Span{x.From, x.Upto}, !r.fresh)
		if r.deaf {
			r.b.Deaf = extend(r.b.Deaf, Span{x.Upto, x.Upto}, true)
		}
		r.fresh = false
	}
	if x.Flow != nil {
		r.flow(*x.Flow)
	}
}

// extend lets the last span grow, or adds one. A source that starts over can still join it, if it
// remembers what happened in between.
func extend(l []Span, s Span, joined bool) []Span {
	s.From, s.To = s.From.UTC().Truncate(time.Second), s.To.UTC().Truncate(time.Second)
	if n := len(l) - 1; n >= 0 {
		gap := s.To.Sub(l[n].To)
		if joined && gap <= quiet || !joined && !s.From.After(l[n].To) {
			if gap > 0 {
				l[n].To = s.To
			}
			return l
		}
		if s.From.Before(l[n].To) { // it fell asleep in the middle
			s.From = s.To
		}
	}
	if l = append(l, s); len(l) > maxSpans {
		l = l[1:]
	}
	return l
}

// at returns the place of a side in the book, and adds it when it's new. It's -1 when the book is full.
// Addresses aren't kept: they change, and they would tell who visited.
func (r *Recorder) at(s Side) int {
	s.Address, s.Names = "", nil
	k := s.key()
	i, ok := r.side[k]
	if !ok {
		if len(r.b.Sides) >= maxSides {
			return -1
		}
		i = len(r.b.Sides)
		r.side[k] = i
		r.b.Sides = append(r.b.Sides, s)
	}
	if s.Name != "" { // a flow from another node doesn't have it
		r.b.Sides[i].Kind, r.b.Sides[i].Name = s.Kind, s.Name
	}
	return i
}

// flow adds one connection. It leaves out connections without an app on either side, and the health checks of
// nodes.
func (r *Recorder) flow(f Flow) {
	if f.From.Place != App && f.To.Place != App || f.From.Place == Node && !f.Refused {
		return // nodes check every app's health, and no rule stops them
	}
	l := Line{Port: f.Port, UDP: f.UDP, Refused: f.Refused, First: f.At.UTC().Truncate(time.Second), Days: 1}
	l.Last = l.First
	if f.To.Place != App {
		l.Address = f.To.Address
	}
	if l.From, l.To = r.at(f.From), r.at(f.To); l.From < 0 || l.To < 0 {
		r.b.Full = true
		return
	}
	// An answer to someone who's already gone looks like a new connection.
	if f.FromPort != 0 && f.From.Place == App && r.serves[[2]int{l.From, int(f.FromPort)}] {
		return
	}
	if !l.Refused {
		r.serves[[2]int{l.To, int(l.Port)}] = true
	}
	i, ok := r.line[l.key()]
	if !ok && l.Address != "" && r.places[l.From] >= maxPlaces {
		l.Address, f.To.Names = "", nil // many places, which nobody would read one by one
		i, ok = r.line[l.key()]
	}
	if !ok {
		if len(r.b.Lines) >= maxLines {
			r.b.Full = true
			return
		}
		if l.Address != "" {
			r.places[l.From]++
		}
		i = len(r.b.Lines)
		r.line[l.key()] = i
		r.b.Lines = append(r.b.Lines, l)
	}
	x := &r.b.Lines[i]
	if l.Last.After(x.Last) {
		if l.Last.Format(time.DateOnly) != x.Last.Format(time.DateOnly) {
			x.Days++
		}
		x.Last = l.Last
	} else if l.First.Before(x.First) {
		x.First = l.First
	}
	if l.Address != "" {
		for _, n := range f.To.Names {
			if n = strings.TrimSuffix(n, "."); !slices.Contains(x.Names, n) && len(x.Names) < 5 {
				x.Names = append(x.Names, n)
				slices.Sort(x.Names)
			}
		}
	}
}

// Bytes are the notes to keep. If they don't fit, what we saw longest ago goes.
func (r *Recorder) Bytes() ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	b := r.b
	for {
		out, err := json.Marshal(b)
		if err != nil || len(out) <= maxBook {
			return out, err
		}
		b.Full = true
		b.Lines = slices.Clone(b.Lines)
		slices.SortStableFunc(b.Lines, func(x, y Line) int { return cmp.Compare(y.Last.Unix(), x.Last.Unix()) })
		b.Lines = b.Lines[:len(b.Lines)*3/4]
	}
}

// Mark notes which cluster a book is about.
func Mark(notes []byte, cluster string) []byte {
	b, err := Read(notes)
	if err != nil {
		return notes
	}
	b.Cluster = cluster
	out, err := json.Marshal(b)
	if err != nil {
		return notes
	}
	return out
}
