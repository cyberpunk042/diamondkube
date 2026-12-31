package guard

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"
)

// An attack rarely ends where it starts. Someone gets into the app that faces the internet, and from there to what
// they want. So we look for the easiest way from outside to each thing worth having, and for what would cut it off.
//
// An arrow to another app means that the attacker can connect to it. To get in they still need a hole there, unless
// the app before it has the password. So a way with fewer holes is an easier one.

// The things worth having, the worst first.
const (
	prizeCluster = "cluster"
	prizeNode    = "node"
	prizeCloud   = "cloud"
	prizeData    = "data"
	prizeRights  = "rights"
)

var prizeOrder = []string{prizeCluster, prizeNode, prizeCloud, prizeData, prizeRights}

// holdsData are the kinds of infrastructure where the apps keep something.
var holdsData = []string{database, cache, queue, storage, secrets}

const (
	shownPaths = 12
	needsHole  = 10 // what a step costs an attacker who has to break into one more app
)

// PathStep is one app on an attacker's way.
type PathStep struct {
	App  string `json:"app"`            // as namespace/kind/name
	How  string `json:"how"`            // how they get here
	Hole bool   `json:"hole"`           // they need a hole in this app
	Need bool   `json:"need"`           // the connection is one that the apps need
	Tool string `json:"tool,omitempty"` // a tool that we know
}

// Path is the easiest way to one thing.
type Path struct {
	Prize string     `json:"prize"`
	Text  string     `json:"text"` // what they have then
	Steps []PathStep `json:"steps"`
	Holes int        `json:"holes"`
}

// Cut is something you can do, and how many of the things worth having stay in reach then.
type Cut struct {
	ID   string `json:"id"`
	Left int    `json:"left"`
}

// Paths are the ways through the cluster.
type Paths struct {
	From    string   `json:"from"`    // the app where it starts, or "" for outside
	Outside []string `json:"outside"` // the apps that can be reached from outside
	Apps    []string `json:"apps"`    // where it could start
	Found   []Path   `json:"found"`   // the worst and easiest first
	Of      int      `json:"of"`      // how many there are in all
	Cuts    []Cut    `json:"cuts"`    // the one that helps most first
	Unsure  []string `json:"unsure"`
}

// prize is something worth having, at one app.
type prize struct {
	kind, text string
	app        int
	tool       bool // that app is a tool that needs strong rights for its work
}

// Paths finds the ways from outside, or from one app. It only reads.
func (c *Cluster) Paths(ctx context.Context, from string) (*Paths, error) {
	s, err := c.survey(ctx, "")
	if err != nil {
		return nil, err
	}
	f, err := c.cloudFacts(ctx, s.all)
	if err != nil {
		return nil, err
	}
	return s.paths(from, f), nil
}

// prizes lists what there is to have in this cluster.
func (s *survey) prizes(f *cloudFacts) (out []prize) {
	keys := map[string][]string{} // by app: who it is in the cloud
	for _, a := range f.access() {
		for _, app := range a.Apps {
			k := a.Namespace + "/" + app
			if x := cmp.Or(a.Identity, a.Way) + " in " + a.Cloud; !slices.Contains(keys[k], x) {
				keys[k] = append(keys[k], x)
			}
		}
	}
	for i, r := range s.all {
		w, tool := s.ws[i], makerOf(s.ws[i]) != ""
		add := func(kind, text string) { out = append(out, prize{kind, text, i, tool}) }
		switch {
		case len(r.Kubernetes) > 0 && strings.HasPrefix(r.Kubernetes[0], "Do anything at all"):
			add(prizeCluster, "The whole cluster. "+r.Kubernetes[0]+".")
		case len(r.Kubernetes) > 0:
			add(prizeRights, "With its rights in Kubernetes: "+strings.Join(r.Kubernetes, "; ")+".")
		}
		if r.Node != "" {
			add(prizeNode, r.Node)
		}
		if l := keys[w.Namespace+"/"+w.Name]; len(l) > 0 {
			add(prizeCloud, "What it may do in your cloud, as "+few3(l)+".")
		}
		// Tools of the cluster are often on the node's network, where nobody can close that.
		if f.name != "" && r.Cloud && !tool && (s.nets[i].host || !f.inner) {
			add(prizeCloud, "The credentials of its node in "+f.name+".")
		}
		for _, p := range s.net.pieces {
			switch {
			case !slices.Contains(holdsData, p.Kind):
			case p.Where != "outside" && p.ID == w.id():
				add(prizeData, "What the apps keep in "+p.Name+" ("+p.Product+").")
			case p.Where == "outside" && p.usedBy(w.id()):
				add(prizeData, "What the apps keep in "+p.Name+" ("+p.Product+", outside the cluster). This app can open it.")
			}
		}
	}
	return out
}

// needs is who connects to an app for its work, and why.
type needs struct {
	spaces    map[string]string // namespaces that use one of its services
	passwords map[int]bool      // apps that have what it takes to get in, by their place in the list
}

// needed finds that out for every app.
func (s *survey) needed() []needs {
	out, at, place := make([]needs, len(s.ws)), map[string][]int{}, map[string]int{}
	for i, w := range s.ws {
		place[w.id()] = i
	}
	for i, w := range s.ws {
		out[i] = needs{map[string]string{}, map[int]bool{}}
		at[w.Namespace] = append(at[w.Namespace], i)
		for _, p := range s.net.pieces {
			if p.ID == w.id() {
				for _, u := range p.Users {
					if j, ok := place[u.App]; ok {
						out[i].passwords[j] = true
					}
				}
			}
		}
	}
	for k, svc := range s.net.services {
		for _, i := range at[svc.Namespace] {
			if len(s.net.uses[k]) == 0 || !(callers{service: svc}).reaches(s.ws[i]) {
				continue
			}
			for _, u := range s.net.uses[k] {
				out[i].spaces[u.from] = u.why
			}
		}
	}
	return out
}

// by tells whether an app needs this one, why, and whether it has the password.
func (n needs) by(place int, ns string) (why string, password bool) {
	if n.passwords[place] {
		return "This app uses it, so it has what it takes to get in.", true
	}
	return n.spaces[ns], false
}

// walk is the easiest way to every app: what it costs, and the app before. closed leaves out a connection.
func (s *survey) walk(starts []int, need []needs, closed func(from, to int) bool) (cost []int, before []int32) {
	n := len(s.ws)
	cost, before = make([]int, n), make([]int32, n)
	done := make([]bool, n)
	for i := range cost {
		cost[i], before[i] = math.MaxInt, -1
	}
	for _, i := range starts {
		cost[i] = needsHole
	}
	for {
		at := -1
		for i := range cost {
			if !done[i] && cost[i] < math.MaxInt && (at < 0 || cost[i] < cost[at]) {
				at = i
			}
		}
		if at < 0 {
			return cost, before
		}
		done[at] = true
		for _, j := range s.next[at] {
			if done[j] || closed != nil && closed(at, int(j)) {
				continue
			}
			c := cost[at] + needsHole
			if _, password := need[j].by(at, s.ws[at].Namespace); password {
				c = cost[at] + 1
			}
			if c < cost[j] {
				cost[j], before[j] = c, int32(at)
			}
		}
	}
}

// paths puts it together.
func (s *survey) paths(from string, f *cloudFacts) *Paths {
	out := &Paths{Outside: []string{}, Apps: []string{}, Found: []Path{}, Cuts: []Cut{}, Unsure: []string{}}
	var starts []int
	for i, r := range s.all {
		id := s.ws[i].id()
		out.Apps = append(out.Apps, id)
		if r.Outside != "" {
			out.Outside = append(out.Outside, id)
		}
		if id == from {
			out.From, starts = from, []int{i}
		}
		for _, u := range r.Unsure {
			if !slices.Contains(out.Unsure, u) {
				out.Unsure = append(out.Unsure, u)
			}
		}
	}
	if out.From == "" {
		for i, r := range s.all {
			if r.Outside != "" {
				starts = append(starts, i)
			}
		}
	}
	prizes := s.prizes(f)
	need := s.needed()
	cost, before := s.walk(starts, need, nil)
	reached := slices.DeleteFunc(slices.Clone(prizes), func(p prize) bool { return cost[p.app] == math.MaxInt })
	out.Of = len(reached)
	rank := func(p prize) int { return slices.Index(prizeOrder, p.kind) }
	slices.SortStableFunc(reached, func(a, b prize) int {
		return cmp.Or(cmp.Compare(rank(a), rank(b)), cmp.Compare(cost[a.app], cost[b.app]))
	})
	// A few of each kind, so that one kind doesn't fill the picture.
	shown := map[string]int{}
	var first, rest []prize
	for _, p := range reached {
		if shown[p.kind]++; shown[p.kind] <= shownPaths/len(prizeOrder)+1 {
			first = append(first, p)
		} else {
			rest = append(rest, p)
		}
	}
	first = append(first, rest...)
	first = first[:min(len(first), shownPaths)]
	slices.SortStableFunc(first, func(a, b prize) int { return cmp.Compare(rank(a), rank(b)) })
	for _, p := range first {
		out.Found = append(out.Found, s.path(p, before, need))
	}

	// What helps most? Try each on its own. Tools keep what they need.
	left := func(closed func(from, to int) bool, gone func(prize) bool) int {
		cost, _ := s.walk(starts, need, closed)
		n := 0
		for _, p := range prizes {
			if cost[p.app] < math.MaxInt && (gone == nil || !gone(p)) {
				n++
			}
		}
		return n
	}
	needless := func(from, to int) bool { why, _ := need[to].by(from, s.ws[from].Namespace); return why == "" }
	for _, x := range []struct {
		id     string
		closed func(from, to int) bool
		gone   func(prize) bool
	}{
		{"connections", needless, nil},
		{prizeNode, nil, func(p prize) bool { return p.kind == prizeNode && !p.tool }},
		{prizeRights, nil, func(p prize) bool { return (p.kind == prizeRights || p.kind == prizeCluster) && !p.tool }},
		{prizeCloud, nil, func(p prize) bool {
			return p.kind == prizeCloud && strings.HasPrefix(p.text, "The credentials of its node")
		}},
	} {
		if n := left(x.closed, x.gone); n < out.Of {
			out.Cuts = append(out.Cuts, Cut{x.id, n})
		}
	}
	slices.SortStableFunc(out.Cuts, func(a, b Cut) int { return cmp.Compare(a.Left, b.Left) })
	return out
}

// path writes down the way to one thing.
func (s *survey) path(p prize, before []int32, need []needs) Path {
	x := Path{Prize: p.kind, Text: p.text, Steps: []PathStep{}}
	for i := int32(p.app); i >= 0; i = before[i] {
		w := s.ws[i]
		step := PathStep{App: w.id(), Hole: true, Need: true, Tool: makerOf(w)}
		if b := before[i]; b >= 0 {
			why, password := need[i].by(int(b), s.ws[b].Namespace)
			ports := s.rules.between(s.nets[b], s.nets[i])
			if step.How = "Connects on port " + ports + "."; strings.HasPrefix(ports, "any port") {
				step.How = "Connects on " + ports + "."
			}
			if step.Need, step.Hole = why != "", !password; why != "" {
				step.How += " " + why
			} else {
				step.How += " We see nothing that needs this connection."
			}
		} else if step.How = s.all[i].Outside; step.How == "" {
			step.How = "The attacker is in here already."
		}
		x.Steps = append(x.Steps, step)
		if step.Hole {
			x.Holes++
		}
	}
	slices.Reverse(x.Steps)
	return x
}

// prizeWords name the things worth having.
var prizeWords = map[string]string{prizeCluster: "the whole cluster", prizeNode: "a node, and everything on it", prizeCloud: "rights in the cloud account", prizeData: "data", prizeRights: "strong rights in Kubernetes"}

// lines puts the ways into words for a language model. They leave out who an app is in the cloud.
func (p *Paths) lines() (out []string) {
	for _, x := range p.Found {
		l := []string{"outside"}
		for _, s := range x.Steps {
			l = append(l, s.App)
		}
		out = append(out, fmt.Sprintf("%s. There they have %s", strings.Join(l, ", then "), prizeWords[x.Prize]))
	}
	return out
}
