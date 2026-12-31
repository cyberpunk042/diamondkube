package rewrite

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Lookup finds what the API calls a kind. The group can be empty or *, if the policy doesn't say it.
type Lookup func(group, kind string) (Resource, bool)

// Rule is what became of one rule of an old policy.
type Rule struct {
	Name string `json:"name"`
	// Does is what the rule does: validate, mutate, generate, verifyImages or cleanup.
	Does string `json:"does"`
	// Policies are the new ones. Empty if it needs a person.
	Policies []map[string]any `json:"policies,omitempty"`
	// Why says what a person must do by hand.
	Why string `json:"why,omitempty"`
	// Notes are differences that you should know.
	Notes []string `json:"notes,omitempty"`
}

// writer holds what's known while one rule is written.
type writer struct {
	lookup Lookup
	names  map[string]int
	vars   map[string]found
	kinds  []string
	pod    bool // it's about pods
	// templates says that the policy is also about what makes pods, where Kyverno puts the path of the template
	templates bool
	spec      bool // the objects always have a spec
	asks      bool // it's about who asks, which is only known at that moment
	ops       []string
	said      bool // the old rule says itself for which operations it is
	notes     []string
}

func (w *writer) note(s string) {
	if !slices.Contains(w.notes, s) {
		w.notes = append(w.notes, s)
	}
}

// only leaves out operations.
func (w *writer) only(ops map[string]bool) {
	if !w.said && !ops["CREATE"] && !ops["UPDATE"] {
		w.ops = slices.Clone(operations)
	}
	w.ops = slices.DeleteFunc(slices.Clone(w.ops), func(o string) bool { return !ops[o] })
}

// short are names for one item of a list.
var short = map[string]string{"containers": "c", "initContainers": "c", "ephemeralContainers": "c", "volumes": "v",
	"ports": "p", "rules": "rule", "env": "e", "envFrom": "e", "capabilities": "cap", "add": "cap", "drop": "cap", "verbs": "verb",
	"resources": "res", "hosts": "host", "paths": "path", "volumeMounts": "m", "key": "key", "keys": "key", "sysctls": "s"}

// name finds a name for one item that isn't in use.
func (w *writer) name(of string) string {
	n, ok := short[of]
	if !ok {
		n = strings.TrimSuffix(strings.TrimSuffix(of, "s"), "List")
		if !dotted(n) || n == "namespace" || n == "object" || n == "request" || n == "variable" || slices.Contains(reserved, n) {
			n = "item"
		}
	}
	if w.names[n] == 0 {
		return n
	}
	return fmt.Sprintf("%s%d", n, w.names[n]+1)
}

// use marks a name as in use. Call the result when it isn't any more.
func (w *writer) use(x string) func() {
	n := strings.TrimRight(x, "0123456789")
	w.names[n]++
	return func() { w.names[n]-- }
}

func object(v any) map[string]any { m, _ := v.(map[string]any); return m }

// Policy rewrites a ClusterPolicy or Policy of kyverno.io/v1. Each rule becomes a policy of its own, because
// that's how the new kinds work. Nothing is guessed: a rule that can't be carried over with the same meaning
// comes back with the reason, and without a policy.
func Policy(old map[string]any, lookup Lookup) []Rule {
	spec := object(old["spec"])
	rules, _ := spec["rules"].([]any)
	var out []Rule
	for i, r := range rules {
		r := object(r)
		name, _ := r["name"].(string)
		res := Rule{Name: cmp.Or(name, fmt.Sprint("rule ", i+1))}
		for _, does := range []string{"validate", "mutate", "generate", "verifyImages"} {
			if r[does] != nil {
				res.Does = does
			}
		}
		w := &writer{lookup: lookup, names: map[string]int{}, vars: map[string]found{}}
		if res.Does == "validate" {
			policies, err := w.validate(old, r, len(rules) > 1)
			if err != nil {
				res.Why = "It uses " + err.Error() + "."
				if strings.HasPrefix(err.Error(), "it ") {
					res.Why = "I" + err.Error()[1:] + "."
				}
			}
			res.Policies = policies
		} else {
			res.Why = byHand[res.Does]
		}
		res.Notes = w.notes
		if res.Policies == nil {
			res.Notes = nil
		}
		out = append(out, res)
	}
	return out
}

// byHand says what takes the place of rules that aren't rewritten.
var byHand = map[string]string{
	"":             "It has no part that this knows.",
	"mutate":       "It changes objects. Write it as a MutatingPolicy.",
	"generate":     "It makes other objects. Write it as a GeneratingPolicy.",
	"verifyImages": "It checks signatures. Write it as an ImageValidatingPolicy, or let step 5 make one for your own images.",
}

// controllers are the names of what makes pods, in the old and in the new kind.
var controllers = map[string]string{"DaemonSet": "daemonsets", "Deployment": "deployments", "Job": "jobs",
	"StatefulSet": "statefulsets", "ReplicaSet": "replicasets", "CronJob": "cronjobs"}

// spread says for what makes pods the old policy also counted: nil for everything, and an empty list for nothing.
func (w *writer) spread(old map[string]any) []string {
	notes := object(object(old["metadata"])["annotations"])
	chosen, set := notes["pod-policies.kyverno.io/autogen-controllers"].(string)
	if set && (chosen == "none" || chosen == "") {
		return []string{}
	}
	rules, _ := object(old["spec"])["rules"].([]any)
	for _, r := range rules {
		r := object(r)
		if r["generate"] != nil {
			return []string{}
		}
		for _, side := range []string{"match", "exclude"} {
			m := object(r[side])
			all := append([]any{m}, append(anyList(m["any"]), anyList(m["all"])...)...)
			for _, f := range all {
				res := object(object(f)["resources"])
				kinds := list(res["kinds"])
				if res["name"] != nil || res["names"] != nil || res["selector"] != nil || res["annotations"] != nil || len(kinds) > 1 && slices.ContainsFunc(kinds, isPod) {
					return []string{}
				}
			}
		}
	}
	if !set || chosen == "all" {
		return nil
	}
	out := []string{}
	for _, c := range strings.Split(chosen, ",") {
		if n := controllers[strings.TrimSpace(c)]; n != "" {
			out = append(out, n)
		}
	}
	return out
}

func isPod(kind string) bool { return kind == "Pod" || strings.HasSuffix(kind, "/Pod") }

func anyList(v any) []any { l, _ := v.([]any); return l }

// named is a condition for the whole policy, with its name.
type named struct{ name, expression string }

// validate goes through one rule: what it is about, what is left out, when it applies, and what must hold.
func (w *writer) validate(old, r map[string]any, several bool) ([]map[string]any, error) {
	spec, v := object(old["spec"]), object(r["validate"])
	switch {
	case v["podSecurity"] != nil:
		return nil, cannot("Kubernetes' own Pod Security Standards. Step 3 has these rules, and so does the chart kyverno-policies")
	case v["manifests"] != nil:
		return nil, cannot("signed manifests, which the new kind can't check")
	case v["assert"] != nil:
		return nil, cannot("assertion trees")
	}
	var match []named
	// what it's about
	filters, every, err := w.filters(r["match"])
	if err != nil {
		return nil, err
	}
	resources := []any{}
	seen := map[Resource]bool{}
	for _, f := range filters {
		for _, k := range f.kinds {
			kind, res, err := w.resource(k)
			if err != nil {
				return nil, err
			}
			if !slices.Contains(w.kinds, kind) {
				w.kinds = append(w.kinds, kind)
			}
			seen[res] = true
		}
	}
	if len(seen) == 0 {
		return nil, cannot("no kind of object")
	}
	w.pod = len(w.kinds) == 1 && w.kinds[0] == "Pod"
	w.spec = !slices.ContainsFunc(w.kinds, func(k string) bool { return !slices.Contains(withSpec, k) })
	to := w.spread(old)
	w.templates = w.pod && (to == nil || len(to) > 0)
	w.ops = []string{"CREATE", "UPDATE"}
	for i, f := range filters {
		if len(f.ops) > 0 {
			if !w.said {
				w.ops = nil
			}
			w.said = true
			for _, o := range f.ops {
				if !slices.Contains(w.ops, o) {
					w.ops = append(w.ops, o)
				}
			}
			if i > 0 && !every && !slices.Equal(f.ops, filters[0].ops) {
				return nil, cannot("different operations for different objects")
			}
		}
	}
	var some []string
	for _, f := range filters {
		c := f.cond
		if !every && len(filters) > 1 && c != "true" && len(f.names) > 0 && len(f.names) < len(w.kinds) {
			c = and(anyLike("object.kind", f.names), c)
		}
		some = append(some, c)
	}
	if c := or(some...); !every && c != "true" {
		if len(filters) > 1 && slices.Contains(some, "true") {
			// one of them has no conditions, but only for its own kinds
			for i, f := range filters {
				if f.cond == "true" {
					some[i] = anyLike("object.kind", f.names)
				}
			}
			c = or(some...)
		}
		match = append(match, named{"chosen", c})
	} else if every && and(some...) != "true" {
		match = append(match, named{"chosen", and(some...)})
	} else if c == "true" && len(filters) > 1 && slices.ContainsFunc(some, func(s string) bool { return s != "true" }) {
		for i, f := range filters {
			if f.cond == "true" {
				some[i] = anyLike("object.kind", f.names)
			}
		}
		match = append(match, named{"chosen", or(some...)})
	}
	left, every, err := w.filters(r["exclude"])
	if err != nil {
		return nil, err
	}
	var out []string
	for _, f := range left {
		c := f.cond
		if len(f.names) > 0 {
			c = and(anyLike("object.kind", f.names), c)
		}
		if len(f.ops) > 0 {
			c = and(anyLike("request.operation", f.ops), c)
		}
		out = append(out, c)
	}
	if len(out) > 0 {
		c := or(out...)
		if every {
			c = and(out...)
		}
		match = append(match, named{"not-excluded", not(c)})
	}

	// what it reads first
	if err := w.context(anyList(r["context"])); err != nil {
		return nil, err
	}
	before, err := w.conditions(blocks(r["preconditions"]), true)
	if err != nil {
		return nil, err
	}
	for i, c := range before {
		name := "only-if"
		if len(before) > 1 {
			name = fmt.Sprintf("only-if-%d", i+1)
		}
		match = append(match, named{name, c})
	}
	for _, c := range anyList(r["celPreconditions"]) {
		c := object(c)
		name, _ := c["name"].(string)
		e, _ := c["expression"].(string)
		match = append(match, named{cmp.Or(name, "only-if"), e})
	}

	// what must hold
	var checks []any
	var vars []any
	message, _ := v["message"].(string)
	add := func(cond, text string) {
		if cond == "true" {
			return
		}
		checks = append(checks, w.check(cond, cmp.Or(text, message)))
	}
	var extra any
	switch {
	case v["cel"] != nil:
		cel := object(v["cel"])
		if cel["paramKind"] != nil || cel["paramRef"] != nil {
			return nil, cannot("parameters from another object. In the new kind, read that object with resource.Get")
		}
		vars = anyList(cel["variables"])
		extra = cel["auditAnnotations"]
		for _, e := range anyList(cel["expressions"]) {
			e := maps.Clone(object(e))
			if e["message"] == nil && e["messageExpression"] == nil && message != "" {
				e["message"] = message
			}
			checks = append(checks, e)
		}
	case v["foreach"] != nil:
		for _, f := range anyList(v["foreach"]) {
			c, err := w.foreach(object(f), 0)
			if err != nil {
				return nil, err
			}
			add(c, "")
		}
	default:
		c, err := w.check1(v, place{base: "object"}, true)
		if err != nil {
			return nil, err
		}
		add(c, "")
	}
	if len(checks) == 0 {
		return nil, cannot("a check that never refuses anything")
	}
	if len(w.ops) == 0 {
		return nil, cannot("conditions that no operation can meet")
	}
	for _, res := range slices.SortedFunc(maps.Keys(seen), func(a, b Resource) int {
		return cmp.Or(cmp.Compare(a.Group, b.Group), cmp.Compare(a.Name, b.Name), cmp.Compare(a.Version, b.Version))
	}) {
		resources = append(resources, map[string]any{"apiGroups": []any{res.Group}, "apiVersions": []any{res.Version},
			"resources": []any{res.Name}, "operations": anys(w.ops)})
	}

	next := map[string]any{
		"matchConstraints": map[string]any{"resourceRules": resources},
		"validations":      checks,
	}
	if len(match) > 0 {
		var l []any
		for _, m := range match {
			l = append(l, map[string]any{"name": m.name, "expression": m.expression})
		}
		next["matchConditions"] = l
	}
	if len(vars) > 0 {
		next["variables"] = vars
	}
	if extra != nil {
		next["auditAnnotations"] = extra
	}
	eval := map[string]any{}
	if spec["background"] == false || w.asks || !slices.Contains(w.ops, "CREATE") {
		eval["background"] = map[string]any{"enabled": false}
	}
	if spec["admission"] == false {
		eval["admission"] = map[string]any{"enabled": false}
	}
	if len(eval) > 0 {
		next["evaluation"] = eval
	}
	if w.pod && slices.ContainsFunc(resources, func(x any) bool { return object(x)["resources"].([]any)[0] == "pods" }) {
		if to != nil {
			pc := map[string]any{"enabled": len(to) > 0}
			if len(to) > 0 {
				pc["controllers"] = anys(to)
			}
			next["autogen"] = map[string]any{"podControllers": pc}
		}
	}
	hook := object(spec["webhookConfiguration"])
	if p := cmp.Or(text(hook["failurePolicy"]), text(spec["failurePolicy"])); p != "" {
		next["failurePolicy"] = p
	}
	seconds := hook["timeoutSeconds"]
	if seconds == nil {
		seconds = spec["webhookTimeoutSeconds"]
	}
	if seconds != nil {
		next["webhookConfiguration"] = map[string]any{"timeoutSeconds": seconds}
	}
	if v["allowExistingViolations"] == true {
		w.note("The old rule let objects be that broke it already. The new one also refuses a change to those.")
	}
	return withDebug(w.wrap(old, r, next, several)), nil
}

// withDebug adds a policy for containers that "kubectl debug" puts into a running pod, if the rule is about
// them. The old kind looked at those with the pod itself. The new kind has to name them, and can't do that in
// the same policy without losing the copies that it makes for Deployments and the like.
func withDebug(ps []map[string]any) []map[string]any {
	out := ps
	for _, p := range ps {
		spec := object(p["spec"])
		rules := anyList(object(spec["matchConstraints"])["resourceRules"])
		if len(rules) != 1 || list(object(rules[0])["resources"])[0] != "pods" || !slices.Contains(list(object(rules[0])["operations"]), "UPDATE") {
			continue
		}
		if !slices.ContainsFunc(append(anyList(spec["validations"]), anyList(spec["variables"])...), func(v any) bool {
			return strings.Contains(text(object(v)["expression"]), "ephemeralContainers")
		}) {
			continue
		}
		p, spec = maps.Clone(p), maps.Clone(spec)
		meta, rule := maps.Clone(object(p["metadata"])), maps.Clone(object(rules[0]))
		meta["name"] = text(meta["name"]) + "-debug"
		rule["resources"], rule["operations"] = []any{"pods/ephemeralcontainers"}, []any{"UPDATE"}
		spec["matchConstraints"] = map[string]any{"resourceRules": []any{rule}}
		spec["evaluation"] = map[string]any{"background": map[string]any{"enabled": false}}
		delete(spec, "autogen")
		p["metadata"], p["spec"] = meta, spec
		out = append(out, p)
	}
	return out
}

func text(v any) string { s, _ := v.(string); return s }

// anys is a list as it is in an object.
func anys(l []string) []any {
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

// check1 compiles what one rule, or one round of foreach, checks. It gives the condition that must hold.
func (w *writer) check1(v map[string]any, at place, take bool) (string, error) {
	switch {
	case v["deny"] != nil:
		list := blocks(object(v["deny"])["conditions"])
		conds, err := w.conditions(list, take)
		if err != nil {
			return "", err
		}
		return not(and(conds...)), nil
	case v["pattern"] != nil:
		if hasExpr(v["pattern"]) {
			return "", cannot("an expression inside a pattern")
		}
		o, err := w.shape(v["pattern"], at)
		if err != nil {
			return "", err
		}
		return o.allowed(), nil
	case v["anyPattern"] != nil:
		if hasExpr(v["anyPattern"]) {
			return "", cannot("an expression inside a pattern")
		}
		var met, about []string
		for _, p := range anyList(v["anyPattern"]) {
			o, err := w.shape(p, at)
			if err != nil {
				return "", err
			}
			met = append(met, o.met())
			about = append(about, not(o.about))
		}
		return or(append(met, and(about...))...), nil
	}
	return "", cannot("no pattern and no conditions")
}

// foreach writes a loop, which can hold others.
func (w *writer) foreach(f map[string]any, depth int) (string, error) {
	if hasExpr(f["list"]) {
		return "", cannot("a list with an expression in it")
	}
	path, err := parsePath(text(f["list"]))
	if err != nil {
		return "", cannot("the list %s, which can't be read: %v", f["list"], err)
	}
	items, err := w.items(path, found{}, false)
	if err != nil {
		return "", fmt.Errorf("the list %s: %w", f["list"], err)
	}
	saved := maps.Clone(w.vars)
	defer func() { w.vars = saved }()
	item := items
	item.loops, item.many = nil, false
	if items.maybe() { // rounds without the field aren't there
		item.place = item.known()
	}
	w.vars["element"] = item
	w.vars[fmt.Sprintf("element%d", depth)] = item
	if err := w.context(anyList(f["context"])); err != nil {
		return "", err
	}
	before, err := w.conditions(blocks(f["preconditions"]), false)
	if err != nil {
		return "", err
	}
	var c string
	if inner := anyList(f["foreach"]); inner != nil {
		var all []string
		for _, in := range inner {
			one, err := w.foreach(object(in), depth+1)
			if err != nil {
				return "", err
			}
			all = append(all, one)
		}
		c = and(all...)
	} else if c, err = w.check1(f, item.place, false); err != nil {
		return "", err
	}
	if len(before) > 0 {
		c = or(not(and(before...)), c)
	}
	if items.maybe() {
		c = or(not(items.there()), c)
	}
	for _, l := range slices.Backward(items.loops) {
		if l.cond != "" && l.cond != "true" {
			c = or(not(l.cond), c)
		}
		c = all(l.list, l.x, c)
	}
	return c, nil
}

// context reads the names that a rule gives to values.
func (w *writer) context(list []any) error {
	for _, x := range list {
		x := object(x)
		name := text(x["name"])
		switch {
		case x["variable"] != nil:
			v := object(x["variable"])
			var f found
			var err error
			switch path := text(v["jmesPath"]); {
			case path != "" && v["value"] == nil:
				f, err = w.expression(path)
			case path == "" && v["value"] != nil:
				f, err = w.operand(v["value"])
			default:
				err = cannot("a value with an expression of its own (%s)", name)
			}
			if err == nil && v["default"] != nil {
				d := literal(v["default"])
				if f.maybe() && f.alt == "" && d.kind != unknown {
					f.alt = d.base
				} else if f.maybe() {
					err = cannot("a default for %s", name)
				}
			}
			if err != nil {
				f = found{place: place{base: err.Error()}, kind: "error"}
			}
			w.vars[name] = f
		case x["apiCall"] != nil:
			w.vars[name] = found{place: place{base: "another object in the cluster (" + name + "), read with an API call. The new kind does that with resource.Get and resource.List"}, kind: "error"}
		case x["configMap"] != nil:
			w.vars[name] = found{place: place{base: "a ConfigMap (" + name + "). The new kind reads it with resource.Get"}, kind: "error"}
		case x["imageRegistry"] != nil:
			w.vars[name] = found{place: place{base: "what the registry says about an image (" + name + "). The new kind does that with image.GetMetadata"}, kind: "error"}
		default:
			w.vars[name] = found{place: place{base: "something from outside the object (" + name + ")"}, kind: "error"}
		}
	}
	return nil
}

// check puts a condition and its message together. A message with expressions becomes one in CEL.
func (w *writer) check(cond, message string) map[string]any {
	out := map[string]any{"expression": cond}
	message = strings.TrimSpace(message)
	switch {
	case message == "":
	case !hasExpr(message):
		out["message"] = strings.Join(strings.Fields(message), " ")
	default:
		vars := w.vars
		w.vars = map[string]found{}
		for k, v := range vars {
			if !strings.HasPrefix(k, "element") {
				w.vars[k] = v
			}
		}
		message = strings.Join(strings.Fields(message), " ")
		f, err := w.template(message)
		w.vars = vars
		if err == nil && !f.many {
			out["messageExpression"] = f.whole()
		}
		// what's shown if the expression can't be worked out
		var b strings.Builder
		for _, p := range cutText(message) {
			if p.is {
				b.WriteString("(" + p.expr + ")")
			} else {
				b.WriteString(p.text)
			}
		}
		out["message"] = b.String()
	}
	return out
}

// dropped are labels and annotations that belong to the old object, or to the tool that put it there.
var dropped = []string{"kubectl.kubernetes.io/", "pod-policies.kyverno.io/", "argocd.argoproj.io/", "meta.helm.sh/", "helm.sh/",
	"kustomize.toolkit.fluxcd.io/", "helm.toolkit.fluxcd.io/", "app.kubernetes.io/managed-by", "app.kubernetes.io/instance",
	"policies.kyverno.io/minversion", "kyverno.io/kyverno-version", "kyverno.io/kubernetes-version"}

// kept are the labels or annotations that the new object also gets.
func kept(v any) map[string]any {
	out := map[string]any{}
	for k, x := range object(v) {
		if !slices.ContainsFunc(dropped, func(d string) bool { return strings.HasPrefix(k, d) }) {
			out[k] = x
		}
	}
	return out
}

// Label marks what came from an old object. Its value is the name of the old policy, or "exception".
const Label = "diamondkube.dev/rewritten-from"

// wrap makes whole policies, one for each action that the old rule has somewhere.
func (w *writer) wrap(old, r, spec map[string]any, several bool) []map[string]any {
	was, v := object(old["spec"]), object(r["validate"])
	meta := object(old["metadata"])
	name := text(meta["name"])
	if several {
		name += "-" + text(r["name"])
	}
	actions := func(s string) []any {
		if strings.EqualFold(s, "enforce") {
			return []any{"Deny"}
		}
		if was["emitWarning"] == true {
			return []any{"Audit", "Warn"}
		}
		return []any{"Audit"}
	}
	main := cmp.Or(text(v["failureAction"]), text(was["validationFailureAction"]), "Audit")
	others := anyList(v["failureActionOverrides"])
	if others == nil {
		others = anyList(was["validationFailureActionOverrides"])
	}
	one := func(suffix, action, cond string) map[string]any {
		s := maps.Clone(spec)
		s["validationActions"] = actions(action)
		if cond != "" {
			s["matchConditions"] = append([]any{map[string]any{"name": "namespaces", "expression": cond}}, anyList(spec["matchConditions"])...)
		}
		m := map[string]any{"name": strings.ToLower(strings.ReplaceAll(name, " ", "-")) + suffix}
		labels := kept(meta["labels"])
		from := text(meta["name"])
		labels[Label] = strings.TrimRight(from[:min(len(from), 63)], "-.") // no label is longer
		m["labels"] = labels
		if notes := kept(meta["annotations"]); len(notes) > 0 {
			m["annotations"] = notes
		}
		kind := "ValidatingPolicy"
		if old["kind"] == "Policy" {
			kind = "NamespacedValidatingPolicy"
			m["namespace"] = cmp.Or(text(meta["namespace"]), "default")
		}
		return map[string]any{"apiVersion": "policies.kyverno.io/v1", "kind": kind, "metadata": m, "spec": s}
	}
	if len(others) == 0 {
		return []map[string]any{one("", main, "")}
	}
	var out []map[string]any
	var elsewhere []string
	where := "(has(object.metadata.namespace) ? object.metadata.namespace : '')"
	for i, o := range others {
		o := object(o)
		if o["namespaceSelector"] != nil {
			w.note("The old policy had another action for namespaces with some labels. Here, every namespace gets the same.")
			continue
		}
		c := anyLike(where, list(o["namespaces"]))
		out = append(out, one(fmt.Sprintf("-elsewhere-%d", i+1), text(o["action"]), c))
		elsewhere = append(elsewhere, c)
	}
	cond := ""
	if len(elsewhere) > 0 {
		cond = not(or(elsewhere...))
	}
	return append([]map[string]any{one("", main, cond)}, out...)
}
