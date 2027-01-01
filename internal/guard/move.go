package guard

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// How an answer from another cluster works out in this one.
const (
	MoveFits    = "fits"    // what it names is here too
	MoveAsk     = "ask"     // it can work, but probably differs between clusters. It's left out until you say yes
	MoveMissing = "missing" // what it names isn't here, so it's always left out
)

// MoveItem is one answer of a setup from another cluster.
type MoveItem struct {
	ID    string `json:"id"` // the same text for the same answer, whatever its namespaces are called here
	Text  string `json:"text"`
	Why   string `json:"why,omitempty"`
	State string `json:"state"`
	On    bool   `json:"on"`
	// Level is set for the answers of step 3. You change those there.
	Level bool `json:"level,omitempty"`
}

// MoveSpace is a namespace that the setup names, and that isn't here. It may have another name.
type MoveSpace struct {
	Name string `json:"name"`
	As   string `json:"as,omitempty"`   // what you said that it's called here
	Like string `json:"like,omitempty"` // the one here that looks the same
	Why  string `json:"why,omitempty"`  // why we think so
}

// Moved is a setup from another cluster, looked at from this one.
type Moved struct {
	Answers Choices     `json:"answers"` // only with what's on
	Items   []MoveItem  `json:"items"`
	Spaces  []MoveSpace `json:"spaces"`
	Here    []string    `json:"here"` // namespaces that one of Spaces could be
	// New are namespaces with apps that the setup knew nothing about.
	New []string `json:"new"`
}

// here is what this cluster has, as far as an answer can name it.
type here struct {
	spaces    map[string]bool // every namespace
	ws        []Workload
	keeper    bool
	mesh      bool
	scanner   bool
	gate      bool // new images can wait for their scan
	sandboxes []string
	lock      bool // Kubernetes can follow our rules by itself
	doors     map[string]bool
	noTrial   error
	now       time.Time
}

// opening is one answer that names something: a namespace, an app, an address or a door.
type opening struct {
	// text and add get a function that says what a namespace, or an app as namespace/kind/name, is called here.
	text func(to func(string) string) string
	add  func(c *Choices, to func(string) string)
	// names are the namespaces and apps that must be here.
	names []string
	// ask says why a person should look at it first. Empty if there's no reason.
	ask string
	// check finds other reasons why it can't work here.
	check func(h *here, to func(string) string) string
}

func asIs(s string) string { return s }

func (o opening) id() string { return o.text(asIs) }

// whoInWords writes who may connect: an app, a namespace, or everyone.
func whoInWords(s string) string {
	switch {
	case s == Anyone:
		return "Everyone"
	case strings.Contains(s, "/"):
		return appInWords(s)
	}
	return "Every app in " + s
}

// openings lists every answer that names something.
func (c Choices) openings() (out []opening) {
	for _, ns := range c.AuditNamespaces {
		out = append(out, opening{names: []string{ns},
			text: func(to func(string) string) string { return to(ns) + " only gets reports. Nothing is blocked there" },
			add:  func(c *Choices, to func(string) string) { c.AuditNamespaces = append(c.AuditNamespaces, to(ns)) }})
	}
	for _, ns := range c.System {
		out = append(out, opening{names: []string{ns},
			text: func(func(string) string) string { return ns + ", one of the cluster's own namespaces, is closed too" },
			add:  func(c *Choices, _ func(string) string) { c.System = append(c.System, ns) }})
	}
	for _, r := range c.Refused {
		ns, tool, _ := strings.Cut(r, "/")
		out = append(out, opening{names: []string{ns},
			text: func(to func(string) string) string { return tool + " in " + to(ns) + " gets no exception" },
			add:  func(c *Choices, to func(string) string) { c.Refused = append(c.Refused, to(ns)+"/"+tool) }})
	}
	for _, x := range c.Exceptions {
		as := func(to func(string) string) Exception { y := x; y.Namespace = to(x.Namespace); return y }
		out = append(out, opening{names: []string{x.Namespace},
			text: func(to func(string) string) string {
				t := fmt.Sprintf("An exception for the account %s in %s, with %s: %s", x.Account, to(x.Namespace), strings.Join(x.Images, ", "), strings.Join(ruleTitles(x.Rules), ", "))
				if x.Until != "" {
					t += ". Until " + x.Until
				}
				return t
			},
			add: func(c *Choices, to func(string) string) { c.Exceptions = append(c.Exceptions, as(to)) },
			check: func(h *here, to func(string) string) string {
				if x.over(h.now) {
					return "It ended on " + x.Until + "."
				}
				if !slices.ContainsFunc(h.ws, as(to).match) {
					return "No app here has that account and those images. Whoever makes one would get the exception."
				}
				return ""
			}})
	}
	for _, ns := range c.Outside {
		out = append(out, opening{names: []string{ns},
			text: func(to func(string) string) string {
				return whoInWords(to(ns)) + " may connect to anything outside the cluster"
			},
			add: func(c *Choices, to func(string) string) { c.Outside = append(c.Outside, to(ns)) }})
	}
	for _, who := range slices.Sorted(maps.Keys(c.Sites)) {
		for _, s := range c.Sites[who] {
			ask := ""
			if _, _, ok := siteAddress(s); ok {
				ask = "What answers at this address can be something else for this cluster."
			}
			out = append(out, opening{names: []string{who}, ask: ask,
				text: func(to func(string) string) string { return whoInWords(to(who)) + " may connect to " + s },
				add: func(c *Choices, to func(string) string) {
					if c.Sites == nil {
						c.Sites = map[string][]string{}
					}
					c.Sites[to(who)] = append(c.Sites[to(who)], s)
				}})
		}
	}
	for _, l := range c.Links {
		as := func(to func(string) string) Link { m := l; m.From, m.To = to(l.From), to(l.To); return m }
		out = append(out, opening{names: slices.DeleteFunc([]string{l.From, l.To}, func(s string) bool { return s == Anyone }),
			text: func(to func(string) string) string {
				m := as(to)
				return fmt.Sprintf("%s may connect to %s, port %d", whoInWords(m.From), appInWords(m.To), m.Port)
			},
			add: func(c *Choices, to func(string) string) { c.Links = append(c.Links, as(to)) }})
	}
	for _, w := range c.Ways {
		as := func(to func(string) string) Way { v := w; v.Door, v.To = doorAs(w.Door, to), to(w.To); return v }
		out = append(out, opening{names: []string{w.To}, ask: "Visitors probably use another name for this cluster. You can also add it with that name in step 4.",
			text: func(to func(string) string) string {
				return fmt.Sprintf("Visitors of %s reach %s, port %d, through %s", w.Host, appInWords(to(w.To)), w.Port, doorAs(w.Door, to))
			},
			add: func(c *Choices, to func(string) string) { c.Ways = append(c.Ways, as(to)) },
			check: func(h *here, to func(string) string) string {
				if d := as(to).Door; !h.doors[d] {
					return "Its way in isn't here: " + d + "."
				}
				return ""
			}})
	}
	for _, r := range c.KubernetesRanges {
		out = append(out, opening{ask: "Each cluster has its own addresses. We find the ones that this cluster uses now by ourselves.",
			text: func(func(string) string) string { return "Kubernetes itself may move to " + r },
			add:  func(c *Choices, _ func(string) string) { c.KubernetesRanges = append(c.KubernetesRanges, r) }})
	}
	return out
}

// doorAs renames the namespace of a gateway. A kind of Ingress has none.
func doorAs(door string, to func(string) string) string {
	if rest, ok := strings.CutPrefix(door, gatewayDoor); ok {
		if ns, name, ok := strings.Cut(rest, "/"); ok {
			return gatewayDoor + to(ns) + "/" + name
		}
	}
	return door
}

// ruleTitles writes the names of rules for people.
func ruleTitles(ids []string) (out []string) {
	for _, id := range ids {
		t := id
		if i := slices.IndexFunc(Rules, func(r Rule) bool { return r.ID == id }); i >= 0 {
			t = strings.ToLower(Rules[i].Title[:1]) + Rules[i].Title[1:]
		}
		out = append(out, t)
	}
	return out
}

// level is one answer of step 3.
type level struct{ title, value string }

var levelWords = map[string]string{
	AuditOnly: "Report only", Progressive: "Step by step", Enforce: "Block now",
	NetworkCloud: "Protect cloud keys", NetworkSeparate: "Separate namespaces", NetworkDeny: "Deny by default", NetworkApp: "App by app",
	RuntimeWatch: "Watch first", RuntimeBlock: "Block", "": "Off",
}

// levels lists the answers of step 3 in words, as the page shows them.
func (c Choices) levels() []level {
	say := func(s string) string { return cmp.Or(levelWords[s], s) }
	mesh := map[string]string{MeshEncrypt: "Require encryption", MeshLimit: "Only known callers", MeshApp: "App by app"}
	images := map[string]string{ImagesSigned: "Check signatures", ImagesKnown: "Only known places"}
	exploited := map[string]string{ExploitedLater: "Refuse after two weeks", ExploitedNow: "Refuse at once"}
	l := []level{{"For", c.Profile}, {"Strictness", say(c.Strictness)}, {"Running apps", say(c.Runtime)}, {"Network", say(c.Network)},
		{"Service identity", cmp.Or(mesh[c.Mesh], "Off")}, {"Images", cmp.Or(images[c.Images], "Any image")}, {"Exploited images", cmp.Or(exploited[c.Exploited], "Only tell me")},
		{"New images", cmp.Or(map[string]string{ScanFirstOn: "Wait for their scan"}[c.ScanFirst], "Start at once")},
		{"When Kyverno is off", cmp.Or(map[string]string{LockOn: "Kubernetes refuses too"}[c.Lock], "Nothing refuses")}}
	if len(c.Sandboxes) > 0 {
		l = append(l, level{"Code from agents", "Only in " + strings.Join(c.Sandboxes, ", ")})
	}
	if c.Name != "" {
		l = append(l, level{"Named", c.Name})
	}
	if c.Trial {
		l = append(l, level{"Network rules", "Only tried out"})
	}
	if len(c.SignedPlaces) > 0 && c.Images != ImagesOff && c.Images != "" {
		l = append(l, level{"Signed by " + c.signer(), strings.Join(slices.Sorted(slices.Values(c.SignedPlaces)), ", ")})
		for _, p := range c.Proofs {
			l = append(l, level{"Your images must", proofWords[p]})
		}
	}
	return l
}

// Move looks at a setup from another cluster, and says what of it works here. It changes nothing. names says what
// a namespace is called here, and picked which answers you want or don't want, by their ID.
func (c *Cluster) Move(ctx context.Context, r *Record, names map[string]string, picked map[string]bool) (*Moved, error) {
	l, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list namespaces: %w", err)
	}
	h := &here{spaces: map[string]bool{}, doors: map[string]bool{}, now: time.Now(), scanner: c.scanner() != "", gate: c.canGate() == nil, lock: c.serves(lockGVR)}
	for _, n := range l.Items {
		h.spaces[n.Name] = true
	}
	if h.ws, err = c.Workloads(ctx); err != nil {
		return nil, err
	}
	_, t, err := c.keeper(ctx)
	if err != nil {
		return nil, err
	}
	h.keeper = t.Installed
	if h.sandboxes, err = c.sandboxes(ctx); err != nil {
		return nil, err
	}
	mesh, err := c.meshNow(ctx)
	if err != nil {
		return nil, err
	}
	h.mesh = mesh != ""
	if len(r.Answers.Ways) > 0 || r.Answers.Trial {
		n, err := c.network(ctx, h.ws, true, &Choices{Network: NetworkDeny})
		if err != nil {
			return nil, err
		}
		h.noTrial = n.mayTryOut()
		for _, d := range n.doors {
			h.doors[d.ID] = true
		}
	}
	return move(r, h, names, picked)
}

// move is Move without the cluster.
func move(r *Record, h *here, names map[string]string, picked map[string]bool) (*Moved, error) {
	all := r.Answers.openings()
	named, saw := map[string]bool{}, map[string]bool{} // saw also has those that only a policy names
	for _, o := range all {
		for _, n := range o.names {
			ns, _, _ := strings.Cut(n, "/")
			named[ns], saw[ns] = true, true
		}
	}
	for _, o := range r.policies() {
		if ns := o.GetNamespace(); ns != "" {
			saw[ns] = true
		}
	}
	apps, own := map[string]bool{}, map[string]bool{}
	for _, w := range h.ws {
		apps[w.id()], own[w.Namespace] = true, true
	}
	out := &Moved{Items: []MoveItem{}, Spaces: []MoveSpace{}, Here: []string{}, New: []string{}}
	for from, to := range names {
		if !named[from] || h.spaces[from] {
			return nil, fmt.Errorf("the setup names no missing namespace %q", from)
		}
		if !own[to] {
			return nil, fmt.Errorf("there's no namespace %q with apps here", to)
		}
	}
	to := func(s string) string {
		ns, rest, isApp := strings.Cut(s, "/")
		ns = cmp.Or(names[ns], ns)
		if isApp {
			return ns + "/" + rest
		}
		return ns
	}
	taken := map[string]bool{}
	for ns := range saw {
		taken[to(ns)] = true
	}
	for _, ns := range slices.Sorted(maps.Keys(own)) {
		if !saw[ns] {
			out.Here = append(out.Here, ns)
		}
		if !taken[ns] && len(saw) > 0 {
			out.New = append(out.New, ns)
		}
	}
	for _, ns := range slices.Sorted(maps.Keys(named)) {
		if !h.spaces[ns] && !clusterSpace(ns) { // the cluster's own have fixed names
			s := MoveSpace{Name: ns, As: names[ns]}
			s.Like, s.Why = alike(ns, all, out.Here, apps)
			out.Spaces = append(out.Spaces, s)
		}
	}

	a := r.Answers
	a.Outside, a.Sites, a.System, a.KubernetesRanges, a.Links, a.Ways = nil, nil, nil, nil, nil, nil
	a.AuditNamespaces, a.Exceptions, a.Refused = []string{}, nil, nil
	lost := map[string]string{}
	if !h.keeper && a.Runtime != RuntimeOff && a.Runtime != "" {
		a.Runtime, lost["Running apps"] = RuntimeOff, "This needs KubeArmor or Tetragon. Install one, and open the setup again."
	}
	if !h.mesh && a.Mesh != MeshOff && a.Mesh != "" {
		a.Mesh, lost["Service identity"] = MeshOff, "This needs Istio or Linkerd. Install one, and open the setup again."
	}
	if !h.scanner && a.refusesExploited() {
		a.Exploited, lost["Exploited images"] = ExploitedOff, "This needs a vulnerability scanner, such as Trivy Operator. Install one, and open the setup again."
	}
	if !h.gate && a.scansFirst() {
		a.ScanFirst, lost["New images"] = ScanFirstOff, "This needs Trivy Operator, and Kubernetes 1.30 or later. Install the scanner, and open the setup again."
	}
	if !h.lock && a.Lock == LockOn {
		a.Lock, lost["When Kyverno is off"] = LockOff, "This needs Kubernetes 1.30 or later."
	}
	if a.Sandboxes = slices.DeleteFunc(slices.Clone(a.Sandboxes), func(n string) bool { return !slices.Contains(h.sandboxes, n) }); len(a.Sandboxes) == 0 && len(r.Answers.Sandboxes) > 0 {
		lost["Code from agents"] = "This needs the RuntimeClass " + strings.Join(r.Answers.Sandboxes, " or ") + ". Install it, and open the setup again."
	}
	if a.Trial && h.noTrial != nil {
		a.Trial, lost["Network rules"] = false, "They can't be tried out here: "+h.noTrial.Error()+". So they'd refuse connections as soon as you turn them on."
	}
	for _, x := range r.Answers.levels() {
		i := MoveItem{ID: x.title, Text: x.title + ": " + x.value, State: MoveFits, On: true, Level: true}
		if why := lost[x.title]; why != "" {
			i.State, i.On, i.Why = MoveMissing, false, why
		}
		out.Items = append(out.Items, i)
	}
	for _, o := range all {
		i := MoveItem{ID: o.id(), Text: o.text(to), State: MoveFits, On: true, Why: o.ask}
		if o.ask != "" {
			i.State, i.On = MoveAsk, false
		}
		if on, ok := picked[i.ID]; ok {
			i.On = on
		}
		if why := o.missing(h, apps, to); why != "" {
			i.State, i.On, i.Why = MoveMissing, false, why
		}
		if i.On {
			o.add(&a, to)
		}
		out.Items = append(out.Items, i)
	}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	out.Answers = a
	return out, nil
}

// missing says why an answer can't work here. Something that isn't here must not get a rule in advance: whoever
// makes it later would get what the rule opens.
func (o opening) missing(h *here, apps map[string]bool, to func(string) string) string {
	for _, n := range o.names {
		n = to(n)
		ns, _, isApp := strings.Cut(n, "/")
		switch {
		case !h.spaces[ns]:
			return "There's no namespace " + ns + " here."
		case isApp && !apps[n]:
			return "There's no " + strings.Split(n, "/")[1] + " " + appInWords(n) + " here."
		}
	}
	if o.check != nil {
		return o.check(h, to)
	}
	return ""
}

var stageWord = regexp.MustCompile(`^(dev|development|test|testing|qa|uat|stage|staging|preprod|prod|production|live)$`)

// plainName leaves out the parts of a namespace's name that say what a cluster is for, such as "-staging".
func plainName(ns string) string {
	return strings.Join(slices.DeleteFunc(strings.Split(ns, "-"), stageWord.MatchString), "-")
}

// alike finds the one namespace here that's probably the same as a missing one: it has every app that the setup
// names there, or its name only differs in a word like "staging".
func alike(ns string, all []opening, here []string, apps map[string]bool) (like, why string) {
	want := map[string]bool{}
	for _, o := range all {
		for _, n := range o.names {
			if at, app, ok := strings.Cut(n, "/"); ok && at == ns {
				want[app] = true
			}
		}
	}
	var same, named []string
	for _, x := range here {
		has := true
		for app := range want {
			has = has && apps[x+"/"+app]
		}
		if has && len(want) > 0 {
			same = append(same, x)
		}
		if has && plainName(x) == plainName(ns) && plainName(ns) != "" {
			named = append(named, x)
		}
	}
	switch {
	case len(named) == 1:
		return named[0], "It has nearly the same name."
	case len(same) == 1:
		return same[0], "It has the same apps."
	}
	return "", ""
}

// Difference is one thing that two setups don't agree on.
type Difference struct {
	What string `json:"what"`
	A    string `json:"a"` // empty if only the second one has it
	B    string `json:"b"`
}

// Compare lists where the answers of two setups differ. It needs no cluster. What each cluster runs isn't compared.
func Compare(a, b *Record) []Difference {
	out := []Difference{}
	of := func(c Choices) (map[string]string, []string) {
		m, keys := map[string]string{}, []string{}
		add := func(k, v string) {
			if _, twice := m[k]; !twice {
				keys = append(keys, k)
			}
			m[k] = v
		}
		for _, x := range c.levels() {
			add(x.title, x.value)
		}
		for _, o := range c.openings() {
			add(o.id(), "yes")
		}
		return m, keys
	}
	x, order := of(a.Answers)
	y, more := of(b.Answers)
	for _, k := range append(order, slices.DeleteFunc(more, func(k string) bool { return x[k] != "" })...) {
		if x[k] != y[k] {
			out = append(out, Difference{What: k, A: x[k], B: y[k]})
		}
	}
	return out
}

// CompareText writes the differences for a terminal. The names say which setup is which.
func CompareText(nameA, nameB string, l []Difference) string {
	if len(l) == 0 {
		return "Both setups have the same answers.\n"
	}
	b := &strings.Builder{}
	only := func(name string, first bool) {
		title := false
		for _, d := range l {
			if (first && d.A == "yes" && d.B == "") || (!first && d.B == "yes" && d.A == "") {
				if !title {
					title = true
					fmt.Fprintf(b, "Only in %s:\n", name)
				}
				fmt.Fprintf(b, "  - %s\n", d.What)
			}
		}
	}
	for _, d := range l {
		if d.A == "yes" || d.B == "yes" {
			continue
		}
		fmt.Fprintf(b, "%s:\n  %s: %s\n  %s: %s\n", d.What, nameA, cmp.Or(d.A, "no"), nameB, cmp.Or(d.B, "no"))
	}
	only(nameA, true)
	only(nameB, false)
	return b.String()
}
