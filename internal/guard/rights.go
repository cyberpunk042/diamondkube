package guard

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

// Rights are what one account may do in Kubernetes, and which apps use it. What an app may do is in the
// cluster. What it really does is only in the audit log, so that part needs one.
type Rights struct {
	Namespace string   `json:"namespace"`
	Account   string   `json:"account"`
	Apps      []string `json:"apps"`
	Tool      string   `json:"tool,omitempty"` // a tool that we know, which brings its own permissions
	May       []string `json:"may"`
	// Dangerous are the permissions that help an attacker, and Problems are what zero trust doesn't accept.
	Dangerous []string `json:"dangerous"`
	Problems  []string `json:"problems"`
	// Measured says over which days its permissions were compared with an audit log, if they still are the same.
	Measured string `json:"measured,omitempty"`

	// These need an audit log.
	Seen   bool     `json:"seen"` // the log has this account
	Uses   []string `json:"uses,omitempty"`
	Unused []string `json:"unused,omitempty"`
	YAML   string   `json:"yaml,omitempty"`
	Then   []string `json:"then,omitempty"` // commands that take the old permissions away
	Note   string   `json:"note,omitempty"`

	grants []granted
}

// granted is one rule that an account has.
type granted struct {
	rule  rbacv1.PolicyRule
	place string // a namespace, or "" for the whole cluster
	by    string // the binding, as a command names it
	alone bool   // nobody else is in that binding
}

const measuredBy = "diamondkube/measured" // on a role: the days of the log, and a fingerprint of its rules

// fingerprint changes when someone changes a role after it was measured.
func fingerprint(rules []rbacv1.PolicyRule) string {
	b, _ := json.Marshal(rules)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// isAccount tells whether a binding is for this service account. It can name the account itself, the user
// behind it, or a group that it's in. home is the binding's own namespace.
func isAccount(s rbacv1.Subject, home, ns, name string) bool {
	if s.Kind == rbacv1.GroupKind {
		return slices.Contains([]string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"}, s.Name)
	}
	return s.Kind == rbacv1.ServiceAccountKind && s.Name == name && cmp.Or(s.Namespace, home) == ns ||
		s.Kind == rbacv1.UserKind && s.Name == "system:serviceaccount:"+ns+":"+name
}

// has lists the rules of an account, without those that Kubernetes gives everyone.
func (g *grants) has(ns, name string) (out []granted) {
	take := func(kind, bound, home, role string, l []rbacv1.Subject) {
		if !slices.ContainsFunc(l, func(s rbacv1.Subject) bool { return isAccount(s, home, ns, name) }) {
			return
		}
		by := kind + " " + bound
		if home != "" {
			by += " -n " + home
		}
		for _, r := range g.roles[role] {
			out = append(out, granted{r, home, by, len(l) == 1})
		}
	}
	for _, b := range g.wide {
		if b.Labels["kubernetes.io/bootstrapping"] == "" {
			take("clusterrolebinding", b.Name, "", b.RoleRef.Name, b.Subjects)
		}
	}
	for _, b := range g.local {
		role := b.RoleRef.Name
		if b.RoleRef.Kind == "Role" {
			role = b.Namespace + "/" + role
		}
		take("rolebinding", b.Name, b.Namespace, role, b.Subjects)
	}
	return out
}

// String says it in words, such as "get, list secrets, in shop".
func (g granted) String() string {
	what := slices.Clone(g.rule.Resources)
	for i, r := range what {
		if len(g.rule.APIGroups) == 1 && g.rule.APIGroups[0] != "" && r != "*" {
			what[i] = r + "." + g.rule.APIGroups[0]
		} else if r == "*" {
			what[i] = "every kind of object"
		}
	}
	verbs := strings.ReplaceAll(strings.Join(g.rule.Verbs, ", "), "*", "do anything with")
	if len(what) == 0 {
		return verbs + " " + strings.Join(g.rule.NonResourceURLs, ", ")
	}
	s := verbs + " " + strings.Join(what, ", ")
	if n := g.rule.ResourceNames; len(n) > 0 {
		s += " named " + strings.Join(n, ", ")
	}
	if g.place == "" {
		return s + ", in the whole cluster"
	}
	return s + ", in " + g.place
}

func (g granted) wildcard() bool {
	return slices.Contains(g.rule.Verbs, "*") || slices.Contains(g.rule.Resources, "*") || slices.Contains(g.rule.APIGroups, "*") ||
		slices.ContainsFunc(g.rule.Resources, func(r string) bool { return strings.HasPrefix(r, "*/") }) || slices.Contains(g.rule.NonResourceURLs, "*")
}

// measured returns the days that a role was compared with an audit log, unless someone changed it since.
func measured(rules []rbacv1.PolicyRule, notes map[string]string) string {
	days, mark, ok := strings.Cut(notes[measuredBy], ", ")
	if !ok || mark != fingerprint(rules) {
		return ""
	}
	return days
}

// Rights lists every account that an app uses and that may do something in Kubernetes.
func (c *Cluster) Rights(ctx context.Context) ([]Rights, error) {
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	g, err := c.grants(ctx)
	if err != nil {
		return nil, err
	}
	return g.rights(ws), nil
}

// rights lists what each app's account may do, and what's wrong with that. Accounts without permissions are
// left out.
func (g *grants) rights(ws []Workload) []Rights {
	by := map[string][]Workload{}
	for _, w := range ws {
		k := w.Namespace + "/" + account(w)
		by[k] = append(by[k], w)
	}
	out := []Rights{}
	for _, k := range slices.Sorted(maps.Keys(by)) {
		ns, name, _ := strings.Cut(k, "/")
		r := Rights{Namespace: ns, Account: name, Apps: []string{}, May: []string{}, Dangerous: []string{}, Problems: []string{}, grants: g.has(ns, name)}
		if len(r.grants) == 0 {
			continue
		}
		own := map[string]bool{} // apps, without the short jobs that an operator starts for itself
		for _, w := range by[k] {
			r.Apps = append(r.Apps, w.Name)
			if w.Operator == "" {
				own[w.Name] = true
			}
			r.Tool = cmp.Or(r.Tool, makerOf(w))
		}
		r.Dangerous = g.of(by[k][0])
		var days []string
		all, wild := true, false
		for _, x := range r.grants {
			r.May = append(r.May, x.String())
			wild = wild || x.wildcard()
		}
		slices.Sort(r.May)
		r.May = slices.Compact(r.May)
		for _, role := range g.rolesOf(ns, name) {
			d := measured(g.roles[role], g.notes[role])
			if all = all && d != ""; d != "" {
				days = append(days, d)
			}
		}
		if all {
			r.Measured = strings.Join(slices.Compact(slices.Sorted(slices.Values(days))), " and ")
		}
		if r.Tool == "" {
			if name == "default" {
				r.Problems = append(r.Problems, "It uses the account \"default\", so any new app in "+ns+" gets these permissions too. Give it an account of its own.")
			}
			if len(own) > 1 {
				r.Problems = append(r.Problems, "These apps share one account, so each can do what the others need. Give each its own: "+strings.Join(slices.Sorted(maps.Keys(own)), ", ")+".")
			}
			if wild {
				r.Problems = append(r.Problems, "It has a permission with a star, which also covers everything that's added later.")
			}
			if r.Measured == "" {
				r.Problems = append(r.Problems, "Nobody compared what it may do with what it really does.")
			}
		}
		out = append(out, r)
	}
	return out
}

// rolesOf lists the roles of an account. One for a single namespace has its name in front. Those that
// Kubernetes gives everyone at its start aren't listed.
func (g *grants) rolesOf(ns, name string) (out []string) {
	for _, b := range g.wide {
		if b.Labels["kubernetes.io/bootstrapping"] == "" && slices.ContainsFunc(b.Subjects, func(s rbacv1.Subject) bool { return isAccount(s, "", ns, name) }) {
			out = append(out, b.RoleRef.Name)
		}
	}
	for _, b := range g.local {
		if slices.ContainsFunc(b.Subjects, func(s rbacv1.Subject) bool { return isAccount(s, b.Namespace, ns, name) }) {
			if role := b.RoleRef.Name; b.RoleRef.Kind == "Role" {
				out = append(out, b.Namespace+"/"+role)
			} else {
				out = append(out, role)
			}
		}
	}
	return out
}

// call is one kind of request that an account made.
type call struct {
	verb, group, resource, ns, url string
}

// Usage is what an audit log shows.
type Usage struct {
	From, To time.Time
	Events   int
	by       map[string]map[call]map[string]bool // by account, the calls, and the names in them
}

// The parts of an audit event that we need. The log can hold whole objects, also secrets, so nothing
// else of it is kept.
type auditEvent struct {
	Kind  string `json:"kind"`
	Stage string `json:"stage"`
	Verb  string `json:"verb"`
	URL   string `json:"requestURI"`
	User  struct {
		Name string `json:"username"`
	} `json:"user"`
	Object *struct {
		Resource    string `json:"resource"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
		Group       string `json:"apiGroup"`
		Subresource string `json:"subresource"`
	} `json:"objectRef"`
	Status *struct {
		Code int `json:"code"`
	} `json:"responseStatus"`
	At    time.Time         `json:"requestReceivedTimestamp"`
	Notes map[string]string `json:"annotations"`
}

// ErrNoLog means that a file isn't an audit log.
var ErrNoLog = errors.New("this isn't an audit log of Kubernetes, which has one JSON event on each line")

const longestEvent = 8 << 20

// ReadAudit reads an audit log of Kubernetes, with one event per line.
func ReadAudit(in io.Reader) (*Usage, error) {
	u := &Usage{by: map[string]map[call]map[string]bool{}}
	r, lines := bufio.NewReaderSize(in, 1<<16), 0
	for end := false; !end; {
		line, err := r.ReadBytes('\n')
		if end = errors.Is(err, io.EOF); err != nil && !end {
			return nil, fmt.Errorf("read the log: %w", err)
		}
		if len(line) > longestEvent {
			return nil, fmt.Errorf("line %d is too long for an audit log", lines+1)
		}
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		lines++
		var e auditEvent
		if json.Unmarshal(line, &e) != nil || e.Kind != "Event" || e.At.IsZero() {
			if u.Events == 0 && lines >= 5 {
				return nil, ErrNoLog
			}
			continue // the last line is often cut off
		}
		u.Events++
		if u.From.IsZero() || e.At.Before(u.From) {
			u.From = e.At
		}
		if e.At.After(u.To) {
			u.To = e.At
		}
		who, ok := strings.CutPrefix(e.User.Name, "system:serviceaccount:")
		if !ok || e.Stage == "RequestReceived" || (e.Status != nil && (e.Status.Code == 403 || e.Status.Code == 401)) {
			continue
		}
		c, name := call{verb: e.Verb}, ""
		if o := e.Object; o != nil && o.Resource != "" {
			c.group, c.resource, c.ns, name = o.Group, o.Resource, o.Namespace, o.Name
			if o.Subresource != "" {
				c.resource += "/" + o.Subresource
			}
		} else {
			c.url, _, _ = strings.Cut(e.URL, "?")
		}
		k := strings.Replace(who, ":", "/", 1)
		if u.by[k] == nil {
			u.by[k] = map[call]map[string]bool{}
		}
		if u.by[k][c] == nil {
			u.by[k][c] = map[string]bool{}
		}
		if len(u.by[k][c]) <= mostNames {
			u.by[k][c][name] = true
		}
	}
	if u.Events == 0 {
		return nil, ErrNoLog
	}
	return u, nil
}

const mostNames = 10

// covers tells whether a rule allows a call. name is "" if the call has none.
func (g granted) covers(c call, name string) bool {
	x := g.rule
	if !has(x.Verbs, c.verb) {
		return false
	}
	if c.resource == "" {
		return slices.ContainsFunc(x.NonResourceURLs, func(u string) bool {
			p, star := strings.CutSuffix(u, "*")
			return u == c.url || star && strings.HasPrefix(c.url, p)
		})
	}
	_, part, _ := strings.Cut(c.resource, "/")
	return (g.place == "" || g.place == c.ns) && has(x.APIGroups, c.group) &&
		(has(x.Resources, c.resource) || part != "" && slices.Contains(x.Resources, "*/"+part)) &&
		(len(x.ResourceNames) == 0 || slices.Contains(x.ResourceNames, name))
}

// Names of these stay the same, so a permission can be for single ones. Pods get a new name each time.
var steady = []string{"/configmaps", "/secrets", "coordination.k8s.io/leases"}

const manySpaces = 5 // an account that works in more namespaces than this works for the whole cluster

// compare fills in what each account used, and writes roles with only that.
func (u *Usage) compare(rs []Rights) {
	days := u.From.UTC().Format(dateOnly) + " to " + u.To.UTC().Format(dateOnly)
	for i := range rs {
		r := &rs[i]
		calls, seen := u.by[r.Namespace+"/"+r.Account]
		if r.Seen = seen; !seen {
			r.Note = "The log has nothing from this account. Either it uses none of its permissions, or your audit policy leaves it out."
			continue
		}
		used := map[int]bool{}
		type at struct{ place, group, resource, url string } // place "" is the whole cluster
		verbs, names := map[at]map[string]bool{}, map[at]map[string]map[string]bool{}
		spaces := map[string]bool{}
		for c := range calls {
			spaces[c.ns] = spaces[c.ns] || c.ns != ""
		}
		delete(spaces, "")
		for c, l := range calls {
			ok, wide := false, c.ns == ""
			for name := range l {
				for j, g := range r.grants {
					if g.covers(c, name) {
						used[j], ok = true, true
						wide = wide || (g.place == "" && len(spaces) > manySpaces)
					}
				}
			}
			if !ok {
				continue // Kubernetes allows this to everyone
			}
			k := at{c.ns, c.group, c.resource, c.url}
			if wide {
				k.place = ""
			}
			if verbs[k] == nil {
				verbs[k], names[k] = map[string]bool{}, map[string]map[string]bool{}
			}
			verbs[k][c.verb] = true
			if names[k][c.verb] == nil {
				names[k][c.verb] = map[string]bool{}
			}
			maps.Copy(names[k][c.verb], l)
		}
		for j, g := range r.grants {
			if !used[j] {
				r.Unused = append(r.Unused, g.String())
			}
		}
		slices.Sort(r.Unused)
		r.Unused = slices.Compact(r.Unused)

		rules := map[string][]rbacv1.PolicyRule{}
		for _, k := range slices.SortedFunc(maps.Keys(verbs), func(a, b at) int {
			return cmp.Or(strings.Compare(a.place, b.place), strings.Compare(a.group, b.group), strings.Compare(a.resource, b.resource), strings.Compare(a.url, b.url))
		}) {
			if k.resource == "" {
				rules[""] = append(rules[""], rbacv1.PolicyRule{Verbs: slices.Sorted(maps.Keys(verbs[k])), NonResourceURLs: []string{k.url}})
				continue
			}
			byNames := map[string][]string{} // the verbs that go with the same names
			for _, v := range slices.Sorted(maps.Keys(verbs[k])) {
				l := names[k][v]
				one := slices.Contains(steady, k.group+"/"+k.resource) && len(l) <= mostNames && !l[""] && !slices.Contains([]string{"list", "watch", "create", "deletecollection"}, v)
				n := ""
				if one {
					n = strings.Join(slices.Sorted(maps.Keys(l)), "\x00")
				}
				byNames[n] = append(byNames[n], v)
			}
			for _, n := range slices.Sorted(maps.Keys(byNames)) {
				x := rbacv1.PolicyRule{Verbs: byNames[n], APIGroups: []string{k.group}, Resources: []string{k.resource}}
				if n != "" {
					x.ResourceNames = strings.Split(n, "\x00")
				}
				rules[k.place] = append(rules[k.place], x)
			}
		}
		if len(rules) == 0 {
			r.Note = "It never used any of these permissions in this log."
		}
		r.YAML = rolesFor(r, rules, days)
		for place, l := range rules {
			for _, x := range l {
				r.Uses = append(r.Uses, granted{rule: x, place: place}.String())
			}
		}
		slices.Sort(r.Uses)
		old := map[string]bool{}
		for _, g := range r.grants {
			old[g.by] = old[g.by] || g.alone
		}
		for _, b := range slices.Sorted(maps.Keys(old)) {
			if old[b] {
				r.Then = append(r.Then, "kubectl delete "+b)
			} else {
				r.Then = append(r.Then, "kubectl edit "+b+"   # others use it too, so only take "+r.Account+" out")
			}
		}
	}
}

// rolesFor writes the smaller roles as YAML, with a note on how they were measured.
func rolesFor(r *Rights, rules map[string][]rbacv1.PolicyRule, days string) string {
	name := r.Account + "-used"
	var out []string
	for _, place := range slices.Sorted(maps.Keys(rules)) {
		kind, meta := "Role", map[string]any{"name": name, "namespace": place}
		bind := map[string]any{"name": name, "namespace": place}
		if place == "" {
			kind, meta = "ClusterRole", map[string]any{"name": r.Namespace + "-" + name}
			bind = map[string]any{"name": r.Namespace + "-" + name}
		}
		role := meta["name"]
		meta["annotations"] = map[string]any{measuredBy: days + ", " + fingerprint(rules[place])}
		for _, o := range []any{
			map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind, "metadata": meta, "rules": rules[place]},
			map[string]any{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": kind + "Binding", "metadata": bind,
				"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": kind, "name": role},
				"subjects": []any{map[string]any{"kind": "ServiceAccount", "name": r.Account, "namespace": r.Namespace}}},
		} {
			b, _ := yaml.Marshal(o)
			out = append(out, string(b))
		}
	}
	return strings.Join(out, "---\n")
}

// Audited is the comparison of an audit log with the permissions in the cluster.
type Audited struct {
	From   string   `json:"from"`
	To     string   `json:"to"`
	Days   int      `json:"days"`
	Events int      `json:"events"`
	Rights []Rights `json:"rights"`
}

// CompareAudit compares an audit log with what the accounts may do. The log isn't kept.
func (c *Cluster) CompareAudit(ctx context.Context, log io.Reader) (*Audited, error) {
	u, err := ReadAudit(log)
	if err != nil {
		return nil, err
	}
	rs, err := c.Rights(ctx)
	if err != nil {
		return nil, err
	}
	u.compare(rs)
	return &Audited{u.From.UTC().Format(dateOnly), u.To.UTC().Format(dateOnly), int(u.To.Sub(u.From).Hours() / 24), u.Events, rs}, nil
}

// How secrets are stored.
const (
	atRestUnknown = iota
	atRestPlain
	atRestNew // only the ones written from now on
	atRestAll
)

var transformed = regexp.MustCompile(`^apiserver_storage_transformation_operations_total\{(.*)\} ([0-9.e+]+)$`)

// readAtRest reads the API server's own numbers. It counts each object that it reads from storage or
// writes to it, with the kind of encryption. When it starts, it reads every secret once.
func readAtRest(in io.Reader) (state int, plain int) {
	labels, enc, some, noResource := regexp.MustCompile(`([a-z_]+)="([^"]*)"`), 0, false, false
	r, writes, open := bufio.NewReaderSize(in, 1<<16), false, false
	for {
		line, err := r.ReadString('\n')
		if m := transformed.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			l := map[string]string{}
			for _, x := range labels.FindAllStringSubmatch(m[1], -1) {
				l[x[1]] = x[2]
			}
			n, _ := strconv.ParseFloat(m[2], 64)
			_, has := l["resource"]
			noResource = noResource || !has
			if l["resource"] == "secrets" && l["status"] == "OK" && n > 0 {
				some = true
				switch kind := l["transformer_prefix"]; {
				case strings.HasPrefix(kind, "k8s:enc:"):
					enc++
					writes = writes || l["transformation_type"] == "to_storage"
				case kind != "" && kind != "identity": // the name of a key, counted next to its kind of encryption
				case l["transformation_type"] == "to_storage":
					open = true // it writes plain text, or did before its settings changed
					fallthrough
				default:
					plain += int(n)
				}
			}
		}
		if err != nil {
			break
		}
	}
	switch {
	case noResource:
		return atRestUnknown, 0 // an older version, which doesn't say what it encrypts
	case !some || enc == 0 || (open && !writes):
		return atRestPlain, plain
	case plain > 0:
		return atRestNew, plain
	}
	return atRestAll, 0
}

// secretsAtRest finds out whether Kubernetes encrypts the secrets that it stores. It asks for one of them, so that
// Kubernetes has something to count, and doesn't look at it.
func (c *Cluster) secretsAtRest(ctx context.Context) (state, plain int, err error) {
	l, err := c.kube.CoreV1().Secrets("").List(ctx, metav1.ListOptions{Limit: 1})
	if err != nil {
		return 0, 0, fmt.Errorf("list secrets: %w", err)
	}
	body, err := c.kube.Discovery().RESTClient().Get().AbsPath("/metrics").Stream(ctx)
	if apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) || apierrors.IsNotFound(err) {
		return atRestUnknown, 0, nil
	}
	if err != nil {
		return 0, 0, fmt.Errorf("read the API server's numbers: %w", err)
	}
	defer body.Close()
	if state, plain = readAtRest(body); state == atRestPlain && len(l.Items) == 0 {
		state = atRestUnknown // it had nothing to encrypt
	}
	return state, plain, nil
}

// encryptHow says how to turn it on for this kind of cluster.
func encryptHow(nodes []corev1.Node) (text, command string) {
	for _, n := range nodes {
		switch v := n.Status.NodeInfo.KubeletVersion; {
		case strings.Contains(v, "+k3s"):
			return "Start each k3s server with --secrets-encryption. Then encrypt the secrets that are already there.", "k3s secrets-encrypt status"
		case strings.Contains(v, "+rke2"):
			return "Check why RKE2 doesn't encrypt them. It does by default.", "rke2 secrets-encrypt status"
		case strings.Contains(v, "-eks-"), strings.Contains(v, "-gke."), strings.HasPrefix(n.Spec.ProviderID, "azure:"):
			return "Turn on encryption of secrets with a key of your own, in the settings of your cloud's Kubernetes service.", ""
		}
	}
	return "Give the API server an encryption configuration. The documentation of Kubernetes explains it under \"Encrypting Confidential Data at Rest\".", ""
}

const rewriteSecrets = "kubectl get secrets --all-namespaces -o json | kubectl replace -f -"

// judgeRights adds what zero trust asks for permissions, and for secrets.
func judgeRights(ctx context.Context, v *view, f *Facet) error {
	g, err := v.c.grants(ctx)
	if err != nil {
		return err
	}
	var bad, tools, dangerous, good []string
	first := ""
	for _, r := range g.rights(v.ws) {
		who := r.Account + " in " + r.Namespace
		switch {
		case r.Tool != "":
			tools = append(tools, r.Tool)
		case len(r.Problems) > 0:
			if bad = append(bad, who); first == "" {
				first = r.Problems[0]
			}
		default:
			good = append(good, who)
			if len(r.Dangerous) > 0 {
				dangerous = append(dangerous, who)
			}
		}
	}
	if len(tools) > 0 {
		slices.Sort(tools)
		f.say(Info, "These tools have the permissions that their makers chose: %s.", few3(slices.Compact(tools)))
	}
	if len(bad) > 0 {
		f.say(Gap, "These accounts may do more than their app was seen to need: %s. %s", few3(bad), first)
	} else if len(good) > 0 {
		f.say(Good, "Each app that uses Kubernetes has its own account, with only the permissions it was seen to use.")
	} else {
		f.say(Good, "None of your own apps has permissions in Kubernetes.")
	}
	if len(dangerous) > 0 {
		f.say(Info, "These really use a permission that would help an attacker: %s.", few3(dangerous))
	}

	keys := []string{}
	for _, w := range v.ws {
		if len(cloudKeys(w)) > 0 && makerOf(w) == "" {
			keys = append(keys, w.Name+" in "+w.Namespace)
		}
	}
	if len(keys) > 0 {
		f.say(Gap, "These apps hold a key to your cloud account that never ends by itself: %s. Whoever copies it can use it from anywhere.", few3(keys))
	}

	state, plain, err := v.c.secretsAtRest(ctx)
	if err != nil {
		return err
	}
	switch state {
	case atRestAll:
		f.say(Good, "Secrets are encrypted before Kubernetes stores them.")
	case atRestNew:
		f.say(Gap, "New secrets are encrypted, but the API server came across others that aren't, %s since it started.", plural(plain, "time", "times"))
	case atRestPlain:
		f.say(Gap, "Kubernetes stores your secrets as plain text. Whoever gets a copy of its storage, or a backup, can read them.")
		f.say(Info, "Your cloud may encrypt the disk below it. We can't see that.")
	default:
		f.say(Info, "Whether secrets are encrypted on disk can't be seen from here.")
	}
	switch {
	case len(bad) > 0:
		f.Next = &Step{Text: "Compare what they may do with your audit log. DiamondKube writes roles with only what they used.", Page: "rights",
			Risk: "Something that an app does rarely, such as once a month, may not be in the log."}
	case state == atRestPlain:
		nodes, err := v.c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
		if err != nil {
			return fmt.Errorf("list nodes: %w", err)
		}
		text, command := encryptHow(nodes.Items)
		f.Next = &Step{Text: text, Command: command, Risk: "If you lose the key, you lose every secret. Keep a copy somewhere else."}
	case state == atRestNew:
		f.Next = &Step{Text: "Write every secret again, so that it gets encrypted too. Then restart the API server, so that it counts afresh.", Command: rewriteSecrets,
			Risk: "Do this at a quiet moment. If something else changes a secret at the same time, the command says so. Run it again then."}
	case len(keys) > 0:
		f.Next = &Step{Text: "Give each of these apps an identity of its own in your cloud, and take the key away.", Page: "cloud"}
	case state == atRestAll && len(bad) == 0:
		f.Level = LevelZeroTrust
	}
	return nil
}
