package guard

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/clientcmd"
)

// Several clusters at once. An attacker picks the weakest, so that one comes first.

// Standing is what one cluster looks like from every side.
type Standing struct {
	Context string   `json:"context"`
	Also    []string `json:"also,omitempty"` // other names in your kubeconfig for the same cluster
	Version string   `json:"version,omitempty"`
	Level   int      `json:"level"`
	Apps    int      `json:"apps"`
	Sides   []Side   `json:"sides"`
	First   string   `json:"first,omitempty"` // what to do there first
	Gaps    int      `json:"gaps"`            // points that are open before production
	Problem string   `json:"problem,omitempty"`

	uid string
}

// Side is one facet, short enough for a table.
type Side struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Level   int    `json:"level"`
	Unknown string `json:"unknown,omitempty"`
}

// Contexts lists the clusters in your kubeconfig, without asking any of them something.
func Contexts(kubeconfig string) ([]string, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = kubeconfig
	raw, err := rules.Load()
	if err != nil {
		return nil, fmt.Errorf("read kubeconfig: %w", err)
	}
	return slices.Sorted(maps.Keys(raw.Contexts)), nil
}

const (
	atOnce   = 4                // clusters that we read at the same time
	patience = 45 * time.Second // for one cluster. One that's switched off must not hold up the rest
)

// orphans counts the look goroutines that outlived their patience, because a sign-in helper
// may never stop blocking. Capping them keeps a kubeconfig full of dead contexts from
// leaking a goroutine (and its socket) per cluster, per run.
//
// A semaphore, not a counter: taking a slot is the check, so no two runs can both pass
// a Load() just before the cap and spawn one helper too many.
var orphans = make(chan struct{}, maxOrphans)

const maxOrphans = 8

// Fleet reads each of these clusters. It changes nothing. setup is your saved setup, if there is one.
func Fleet(ctx context.Context, kubeconfig string, contexts []string, setup *Record) []Standing {
	return fleet(ctx, contexts, func(ctx context.Context, name string) (*Standing, error) {
		c, err := Connect(kubeconfig, name)
		if err != nil {
			return nil, err
		}
		saved := false
		if setup != nil {
			if saved, err = c.Is(ctx, setup); err != nil {
				return nil, err
			}
		}
		d, v, err := c.diamond(ctx, saved)
		if err != nil {
			return nil, err
		}
		return d.seen(len(v.ws), string(v.ns[metav1.NamespaceSystem].UID)), nil
	})
}

// seen keeps only what the view of several clusters shows.
func (d *Diamond) seen(apps int, uid string) *Standing {
	s := &Standing{Version: d.Version, Level: d.Level, Apps: apps, Sides: []Side{}, uid: uid}
	for _, f := range d.Facets {
		s.Sides = append(s.Sides, Side{f.ID, f.Title, f.Level, f.Unknown})
		if f.ID == d.First && f.Next != nil {
			s.First = f.Title + ": " + f.Next.Text
		}
	}
	for _, r := range d.Ready {
		if r.Kind == Gap {
			s.Gaps++
		}
	}
	return s
}

// fleet looks at a few clusters at a time. One that can't be reached doesn't stop the others.
func fleet(ctx context.Context, contexts []string, look func(context.Context, string) (*Standing, error)) []Standing {
	all := make([]Standing, len(contexts))
	var wg sync.WaitGroup
	turn := make(chan struct{}, atOnce)
	for i, name := range contexts {
		wg.Go(func() {
			turn <- struct{}{}
			defer func() { <-turn }()
			ctx, cancel := context.WithTimeout(ctx, patience)
			defer cancel()
			type answer struct {
				s   *Standing
				err error
			}
			// A sign-in helper may not listen when we stop waiting. If all the slots are
			// already held by stuck helpers, this cluster is skipped instead of adding
			// another orphan. The helper's goroutine holds its slot until it ends, so a
			// kubeconfig full of dead contexts can't leak one goroutine per cluster.
			select {
			case orphans <- struct{}{}:
			default:
				all[i] = Standing{Problem: fmt.Sprintf("Its sign-in helper is stuck, and %d are already stuck: skipped.", maxOrphans)}
				all[i].Context = name
				all[i].Sides = []Side{}
				return
			}
			done := make(chan answer, 1)
			go func() {
				defer func() { <-orphans }()
				s, err := look(ctx, name)
				done <- answer{s, err}
			}()
			a := answer{err: context.DeadlineExceeded}
			select {
			case a = <-done:
			case <-ctx.Done():
			}
			if a.err != nil {
				all[i] = Standing{Problem: whyNot(a.err)}
			} else {
				all[i] = *a.s
			}
			all[i].Context = name
			if all[i].Sides == nil {
				all[i].Sides = []Side{}
			}
		})
	}
	wg.Wait()

	// The same cluster can be there under several names, for example once for each person.
	out := []Standing{}
	for _, s := range all {
		if i := slices.IndexFunc(out, func(o Standing) bool { return s.uid != "" && o.uid == s.uid }); i >= 0 {
			out[i].Also = append(out[i].Also, s.Context)
			continue
		}
		out = append(out, s)
	}
	slices.SortStableFunc(out, func(a, b Standing) int {
		if (a.Problem == "") != (b.Problem == "") { // we know nothing about these, so they come last
			if a.Problem == "" {
				return -1
			}
			return 1
		}
		if a.Level != b.Level {
			return a.Level - b.Level
		}
		return a.sum() - b.sum()
	})
	return out
}

// sum orders clusters of the same level: the one with less protection comes first.
func (s Standing) sum() (n int) {
	for _, x := range s.Sides {
		n += x.Level
	}
	return n
}

func whyNot(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return fmt.Sprintf("It didn't answer within %d seconds.", int(patience.Seconds()))
	}
	return "We couldn't look: " + err.Error()
}

// FleetText shows the clusters in a terminal.
func FleetText(l []Standing) string {
	var b strings.Builder
	wide := 7
	for _, s := range l {
		wide = max(wide, len(s.Context))
	}
	for _, s := range l {
		if s.Problem != "" {
			fmt.Fprintf(&b, "%-*s  not known     %s\n", wide, s.Context, s.Problem)
			continue
		}
		fmt.Fprintf(&b, "%-*s  %-12s  ", wide, s.Context, levelNames[s.Level])
		for i, x := range s.Sides {
			if i > 0 {
				b.WriteString(", ")
			}
			if x.Unknown != "" {
				fmt.Fprintf(&b, "%s ?", x.ID)
			} else {
				fmt.Fprintf(&b, "%s %d", x.ID, x.Level)
			}
		}
		b.WriteString("\n")
		pad := strings.Repeat(" ", wide+2)
		if len(s.Also) > 0 {
			fmt.Fprintf(&b, "%sThe same cluster: %s\n", pad, strings.Join(s.Also, ", "))
		}
		if s.First != "" {
			fmt.Fprintf(&b, "%sDo this first: %s\n", pad, s.First)
		}
	}
	return b.String()
}

// LevelOf reads the name of a level.
func LevelOf(name string) (int, bool) {
	i := slices.Index(levelNames[:], strings.ReplaceAll(strings.ToLower(name), "-", " "))
	return i, i > 0
}
