package guard

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"

	"github.com/cyberpunk042/diamondkube/internal/rewrite"
)

// The first version of Kyverno that no longer runs the old kinds of policy. It keeps them, says nothing
// when a pod breaks them, and refuses new ones.
const retiredSince = 20

// The old kinds. Most rules are in the first two.
var (
	oldPolicyGVRs = []schema.GroupVersionResource{
		{Group: "kyverno.io", Version: "v1", Resource: "clusterpolicies"},
		{Group: "kyverno.io", Version: "v1", Resource: "policies"},
	}
	oldExceptionGVR = schema.GroupVersionResource{Group: "kyverno.io", Version: "v2", Resource: "policyexceptions"}
	oldCleanupGVRs  = []schema.GroupVersionResource{
		{Group: "kyverno.io", Version: "v2", Resource: "clustercleanuppolicies"},
		{Group: "kyverno.io", Version: "v2", Resource: "cleanuppolicies"},
	}
)

// Retired is what became of the policies of the old kinds.
type Retired struct {
	// Dead says that this Kyverno doesn't run them any more. Unknown says that we can't tell.
	Dead    bool   `json:"dead"`
	Unknown bool   `json:"unknown,omitempty"`
	Version string `json:"version"`
	// Policies counts the old ones, and Blocking those of them that should refuse something.
	Policies int           `json:"policies"`
	Blocking int           `json:"blocking"`
	Rules    []RetiredRule `json:"rules"`
	// Problem says why they couldn't be read.
	Problem string `json:"problem,omitempty"`
}

// RetiredRule is one rule of an old policy, or an old exception, and its new policy.
type RetiredRule struct {
	ID     string `json:"id"`     // the kind, the namespace, the policy and the rule
	Policy string `json:"policy"` // with the namespace, if it has one
	Rule   string `json:"rule"`
	Does   string `json:"does"`
	Blocks bool   `json:"blocks"`
	// Tool is what installed it, and would bring it back or undo a change.
	Tool  string        `json:"tool,omitempty"`
	Old   string        `json:"old"`
	New   []Replacement `json:"new,omitempty"`
	Why   string        `json:"why,omitempty"` // why there's no new one
	Notes []string      `json:"notes,omitempty"`
}

// Replacement is a new policy for an old rule.
type Replacement struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
	YAML string `json:"yaml"`
	// State is "" if it isn't here, "here" if it is, and "taken" if someone else's object has the name.
	State string `json:"state"`
	// Acts says that the one that's here refuses, and doesn't only report.
	Acts bool `json:"acts,omitempty"`
	// Refused are things in the cluster that it would refuse, if they were made now.
	Refused []string `json:"refused,omitempty"`
	Looked  int      `json:"looked"`           // at how many
	Unseen  string   `json:"unseen,omitempty"` // why it couldn't be tried

	object map[string]any
}

// runsOld says whether this version of Kyverno still runs the old kinds.
func runsOld(version string) (yes, known bool) {
	p := strings.SplitN(strings.TrimPrefix(version, "v"), ".", 3)
	if len(p) < 2 {
		return false, false
	}
	major, err := strconv.Atoi(p[0])
	minor, err2 := strconv.Atoi(p[1])
	if err != nil || err2 != nil {
		return false, false
	}
	return major == 1 && minor < retiredSince, true
}

// oldPolicies are the old policies in a cluster.
type oldPolicies struct {
	all []unstructured.Unstructured
	// blocking counts those that should refuse something.
	blocking int
	// left counts those with a rule that nothing here replaces yet, and leftBlocking those of them that should refuse.
	left, leftBlocking int
}

// oldPolicies reads the old policies, and which of them have new ones already.
func (c *Cluster) oldPolicies(ctx context.Context) (old oldPolicies, err error) {
	for _, gvr := range oldPolicyGVRs {
		if _, err := c.each(ctx, gvr, func(o unstructured.Unstructured) { old.all = append(old.all, o) }); err != nil {
			return old, err
		}
	}
	if len(old.all) == 0 {
		return old, nil
	}
	here := map[string]bool{}
	for _, kind := range []string{"ValidatingPolicy", "NamespacedValidatingPolicy"} {
		if _, err := c.each(ctx, newGVR(kind), func(o unstructured.Unstructured) {
			acts, _, _ := unstructured.NestedStringSlice(o.Object, "spec", "validationActions")
			if o.GetLabels()[rewrite.Label] != "" {
				here[kind+"/"+o.GetNamespace()+"/"+o.GetName()] = true
				here["acts/"+kind+"/"+o.GetNamespace()+"/"+o.GetName()] = slices.Contains(acts, "Deny")
			}
		}); err != nil {
			return old, err
		}
	}
	lookup := c.kinds()
	for _, o := range old.all {
		blocks, done := oldBlocks(o.Object), true
		for _, r := range rewrite.Policy(o.Object, lookup) {
			done = done && len(r.Policies) > 0
			for _, p := range r.Policies {
				u := unstructured.Unstructured{Object: p}
				id := u.GetKind() + "/" + u.GetNamespace() + "/" + u.GetName()
				acts, _, _ := unstructured.NestedStringSlice(p, "spec", "validationActions")
				// One that only reports doesn't replace one that should refuse.
				done = done && here[id] && (here["acts/"+id] || !slices.Contains(acts, "Deny"))
			}
		}
		if blocks {
			old.blocking++
		}
		if !done {
			old.left++
			if blocks {
				old.leftBlocking++
			}
		}
	}
	return old, nil
}

// oldBlocks tells whether any rule of an old policy refuses, and doesn't only report.
func oldBlocks(o map[string]any) bool {
	main, _, _ := unstructured.NestedString(o, "spec", "validationFailureAction")
	rules, _, _ := unstructured.NestedSlice(o, "spec", "rules")
	return slices.ContainsFunc(rules, func(r any) bool {
		v, _ := r.(map[string]any)["validate"].(map[string]any)
		if v == nil {
			return false
		}
		own, _ := v["failureAction"].(string)
		return strings.EqualFold(cmp.Or(own, main), "enforce")
	})
}

// legacyCheck is the line about them in step 2. It has no title if there are none.
func (c *Cluster) legacyCheck(ctx context.Context, k Tool) CheckItem {
	old, err := c.oldPolicies(ctx)
	if err != nil || len(old.all) == 0 {
		return CheckItem{}
	}
	i := CheckItem{Title: "Policies of an old kind", Status: "pass"}
	yes, known := runsOld(k.Version)
	if old.left == 0 && known && !yes {
		i.Detail = fmt.Sprintf("Every rule of your %s of the old kind has a new one here. Kyverno %s doesn't run the old ones, so you can delete them.", plural(len(old.all), "policy", "policies"), k.Version)
		return i
	}
	n, should := plural(old.left, "policy", "policies"), ""
	if old.leftBlocking > 0 {
		should = fmt.Sprintf(" %d should block.", old.leftBlocking)
	}
	switch {
	case old.left == 0:
		i.Detail = "Every rule of the old kind has a new one here."
	case !k.Installed || !known:
		i.Status, i.Detail = "unknown", fmt.Sprintf("You have %s of the kind that Kyverno 1.%d stopped running.%s We can't tell which version runs here.", n, retiredSince, should)
	case yes:
		i.Status, i.Detail = "warn", fmt.Sprintf("You have %s of the old kind.%s They work now, but Kyverno 1.%d stops running them. Replace them below before you upgrade.", n, should, retiredSince)
	default:
		i.Status, i.Detail = "fail", fmt.Sprintf("You have %s of a kind that Kyverno %s doesn't run any more.%s Nothing tells you when a pod breaks them. Replace them below.", n, k.Version, should)
	}
	return i
}

// Retired reads the old policies, rewrites every rule that can be, and tries the new ones on what's in the
// cluster. It changes nothing.
func (c *Cluster) Retired(ctx context.Context) (*Retired, error) {
	k, err := c.kyverno(ctx)
	if err != nil {
		return nil, err
	}
	yes, known := runsOld(k.Version)
	out := &Retired{Version: k.Version, Dead: known && !yes, Unknown: !known, Rules: []RetiredRule{}}
	old, err := c.oldPolicies(ctx)
	if apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) {
		out.Problem = "You are not allowed to read the old kinds of policy, so there could be some."
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	all := old.all
	out.Policies, out.Blocking = len(all), old.blocking
	lookup := c.kinds()
	made := map[string][]map[string]any{}
	for _, o := range all {
		where := o.GetName()
		if o.GetNamespace() != "" {
			where = o.GetNamespace() + "/" + where
		}
		rules, _, _ := unstructured.NestedSlice(o.Object, "spec", "rules")
		for i, r := range rewrite.Policy(o.Object, lookup) {
			x := RetiredRule{ID: strings.Join([]string{o.GetKind(), where, r.Name}, "/"), Policy: where, Rule: r.Name, Does: r.Does,
				Blocks: r.Does == "validate" && oldBlocks(map[string]any{"spec": map[string]any{"rules": []any{rules[i]}, "validationFailureAction": nested(o.Object, "spec", "validationFailureAction")}}),
				Tool:   installer(metav1.ObjectMeta{Labels: o.GetLabels(), Annotations: o.GetAnnotations()}), Old: yamlText(rules[i]), Why: r.Why, Notes: r.Notes}
			for _, p := range r.Policies {
				x.New = append(x.New, Replacement{object: p})
			}
			made[o.GetName()+"/"+r.Name] = r.Policies
			out.Rules = append(out.Rules, x)
		}
	}
	// exceptions, which only mean something with the policies
	off := c.exceptionsOff(ctx)
	if _, err := c.each(ctx, oldExceptionGVR, func(o unstructured.Unstructured) {
		x := RetiredRule{ID: "PolicyException/" + o.GetNamespace() + "/" + o.GetName(), Policy: o.GetNamespace() + "/" + o.GetName(), Does: "exception",
			Tool: installer(metav1.ObjectMeta{Labels: o.GetLabels(), Annotations: o.GetAnnotations()}), Old: yamlText(o.Object["spec"])}
		p, why := rewrite.Exception(o.Object, lookup, func(policy, rule string) (ps []map[string]any) {
			for _, k := range slices.Sorted(maps.Keys(made)) {
				if of, name, _ := strings.Cut(k, "/"); of == policy && fits(rule, name) {
					ps = append(ps, made[k]...)
				}
			}
			return ps
		})
		if x.Why = why; p != nil {
			x.New = []Replacement{{object: p}}
			if off {
				x.Notes = []string{"Exceptions are switched off in this Kyverno, so it does nothing, like the old one."}
			}
		}
		out.Rules = append(out.Rules, x)
	}); err != nil && !apierrors.IsForbidden(err) {
		return nil, err
	}
	for _, gvr := range oldCleanupGVRs {
		if _, err := c.each(ctx, gvr, func(o unstructured.Unstructured) {
			out.Rules = append(out.Rules, RetiredRule{ID: strings.Join([]string{o.GetKind(), o.GetNamespace(), o.GetName()}, "/"), Policy: strings.TrimPrefix(o.GetNamespace()+"/"+o.GetName(), "/"),
				Does: "cleanup", Old: yamlText(o.Object["spec"]), Why: "It deletes things by itself. Write it as a DeletingPolicy, and look at what it would delete first."})
		}); err != nil && !apierrors.IsForbidden(err) {
			return nil, err
		}
	}
	return out, c.tryNew(ctx, out)
}

// exceptionsOff tells whether Kyverno was started without exceptions, as its chart does unless you ask for them.
func (c *Cluster) exceptionsOff(ctx context.Context) bool {
	l, err := c.kube.AppsV1().Deployments("").List(ctx, metav1.ListOptions{LabelSelector: kyvernoLabels})
	return err == nil && slices.ContainsFunc(l.Items, func(d appsv1.Deployment) bool {
		return slices.ContainsFunc(d.Spec.Template.Spec.Containers, func(x corev1.Container) bool {
			return slices.Contains(x.Args, "--enablePolicyException=false")
		})
	})
}

func nested(o map[string]any, path ...string) any {
	v, _, _ := unstructured.NestedFieldNoCopy(o, path...)
	return v
}

// fits says that a name meets one with * in it.
func fits(pattern, name string) bool {
	head, tail, star := strings.Cut(pattern, "*")
	if !star {
		return pattern == name
	}
	if !strings.HasPrefix(name, head) {
		return false
	}
	for i := len(head); i <= len(name); i++ {
		if fits(tail, name[i:]) {
			return true
		}
	}
	return false
}

// yamlText is something as YAML, to show it.
func yamlText(v any) string {
	b, err := yaml.Marshal(v)
	if err != nil {
		return err.Error()
	}
	return string(b)
}

// kinds asks the cluster what it calls each kind of object, once.
func (c *Cluster) kinds() rewrite.Lookup {
	found := map[string]rewrite.Resource{}
	groups, err := c.kube.Discovery().ServerGroups()
	if err != nil {
		return nil
	}
	for _, g := range groups.Groups {
		l, err := c.kube.Discovery().ServerResourcesForGroupVersion(g.PreferredVersion.GroupVersion)
		if err != nil {
			continue
		}
		for _, r := range l.APIResources {
			if strings.Contains(r.Name, "/") {
				continue
			}
			x := rewrite.Resource{Group: g.Name, Version: g.PreferredVersion.Version, Name: r.Name}
			found[g.Name+"/"+r.Kind] = x
			if _, ok := found["*/"+r.Kind]; !ok || g.Name == "" || g.Name == "apps" {
				found["*/"+r.Kind] = x
			}
		}
	}
	return func(group, kind string) (rewrite.Resource, bool) {
		r, ok := found[cmp.Or(group, "*")+"/"+kind]
		return r, ok
	}
}

// newGVR finds where a rewritten policy goes.
func newGVR(kind string) schema.GroupVersionResource {
	name := map[string]string{"ValidatingPolicy": "validatingpolicies", "NamespacedValidatingPolicy": "namespacedvalidatingpolicies", "PolicyException": "policyexceptions"}[kind]
	return schema.GroupVersionResource{Group: policyGVR.Group, Version: policyGVR.Version, Resource: name}
}

// tryNew fills in what each new policy would do now, and whether it's here already.
func (c *Cluster) tryNew(ctx context.Context, r *Retired) error {
	trial, err := rewrite.NewTrial()
	if err != nil {
		return err
	}
	ws, err := c.Workloads(ctx)
	if err != nil {
		return err
	}
	spaces := map[string]map[string]any{}
	if _, err := c.each(ctx, schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}, func(o unstructured.Unstructured) { spaces[o.GetName()] = o.Object }); err != nil {
		return err
	}
	type thing struct {
		name string
		body map[string]any
	}
	var pods []thing
	for _, w := range ws {
		o := maps.Clone(w.Full())
		o["apiVersion"], o["kind"] = "v1", "Pod"
		o["metadata"] = map[string]any{"name": w.Name, "namespace": w.Namespace, "labels": texts(w.Labels), "annotations": texts(w.Annotations)}
		pods = append(pods, thing{w.Namespace + "/" + w.Name, o})
	}
	seen := map[schema.GroupVersionResource][]thing{}
	read := func(gvr schema.GroupVersionResource) ([]thing, error) {
		if l, ok := seen[gvr]; ok {
			return l, nil
		}
		l := []thing{}
		here, err := c.each(ctx, gvr, func(o unstructured.Unstructured) {
			if o.GetNamespace() != "" && slices.Contains(systemNamespaces, o.GetNamespace()) {
				return
			}
			l = append(l, thing{strings.TrimPrefix(o.GetNamespace()+"/"+o.GetName(), "/"), o.Object})
		})
		if err != nil || !here {
			return nil, cmp.Or(err, errors.New("the cluster doesn't have "+gvr.Resource))
		}
		seen[gvr] = l
		return l, nil
	}
	for i := range r.Rules {
		for j := range r.Rules[i].New {
			n := &r.Rules[i].New[j]
			o := &unstructured.Unstructured{Object: n.object}
			n.Kind, n.Name, n.YAML = o.GetKind(), strings.TrimPrefix(o.GetNamespace()+"/"+o.GetName(), "/"), yamlText(n.object)
			switch cur, err := c.newClient(o).Get(ctx, o.GetName(), metav1.GetOptions{}); {
			case err != nil:
			case cur.GetLabels()[rewrite.Label] == "":
				n.State = "taken"
			default:
				n.State = "here"
				acts, _, _ := unstructured.NestedStringSlice(cur.Object, "spec", "validationActions")
				n.Acts = slices.Contains(acts, "Deny")
			}
			if n.Kind == "PolicyException" {
				continue
			}
			rules, _, _ := unstructured.NestedSlice(n.object, "spec", "matchConstraints", "resourceRules")
			for _, m := range rules {
				m := m.(map[string]any)
				first := func(k string) string { s, _ := m[k].([]any)[0].(string); return s }
				gvr := schema.GroupVersionResource{Group: first("apiGroups"), Version: first("apiVersions"), Resource: first("resources")}
				var l []thing
				var err error
				switch {
				case gvr.Resource == "pods/ephemeralcontainers": // nobody runs "kubectl debug" right now
				case !slices.Contains(m["operations"].([]any), any("CREATE")):
					err = errors.New("it isn't about making something")
				case strings.ContainsAny(gvr.Resource+gvr.Group+gvr.Version, "*/"):
					err = errors.New("it's about too many kinds to look at")
				case gvr.Resource == "secrets":
					err = errors.New("DiamondKube doesn't read your secrets")
				case gvr.Resource == "pods":
					l = pods
				default:
					l, err = read(gvr)
				}
				for _, t := range l {
					ns, _, _ := unstructured.NestedString(t.body, "metadata", "namespace")
					if o.GetNamespace() != "" && ns != o.GetNamespace() {
						continue
					}
					no, _, why := trial.Refuses(n.object, t.body, spaces[ns])
					if why != nil {
						err = why
						break
					}
					n.Looked++
					if no {
						n.Refused = append(n.Refused, t.name)
					}
				}
				if err != nil {
					n.Unseen = strings.Join(strings.Fields(err.Error()), " ")
				}
			}
		}
	}
	return nil
}

// texts makes an ordinary object of labels or annotations.
func texts(m map[string]string) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// newClient gives access to where a rewritten policy or exception belongs.
func (c *Cluster) newClient(o *unstructured.Unstructured) interface {
	Get(context.Context, string, metav1.GetOptions, ...string) (*unstructured.Unstructured, error)
	Create(context.Context, *unstructured.Unstructured, metav1.CreateOptions, ...string) (*unstructured.Unstructured, error)
	Update(context.Context, *unstructured.Unstructured, metav1.UpdateOptions, ...string) (*unstructured.Unstructured, error)
	Delete(context.Context, string, metav1.DeleteOptions, ...string) error
} {
	r := c.dyn.Resource(newGVR(o.GetKind()))
	if ns := o.GetNamespace(); ns != "" {
		return r.Namespace(ns)
	}
	return r
}

// chosen finds the new policies of the rules that you picked. To make them, their names must be free.
func (r *Retired) chosen(ids []string, free bool) (out []*unstructured.Unstructured, err error) {
	for _, id := range ids {
		i := slices.IndexFunc(r.Rules, func(x RetiredRule) bool { return x.ID == id })
		if i < 0 || len(r.Rules[i].New) == 0 {
			return nil, fmt.Errorf("%s has no new policy. Look again, because the cluster changed", id)
		}
		for _, n := range r.Rules[i].New {
			if free && n.State == "taken" {
				return nil, fmt.Errorf("the cluster already has another %s called %s, so we left it alone. Rename or delete that one first", n.Kind, n.Name)
			}
			out = append(out, &unstructured.Unstructured{Object: n.object})
		}
	}
	return out, nil
}

// Replace puts in the new policies for the rules that you picked. With report, they only report at first,
// whatever the old ones did. The old ones stay where they are. Exceptions go in first, so nothing is refused
// in between.
func (c *Cluster) Replace(ctx context.Context, ids []string, report bool) (*Retired, error) {
	if !c.policyAPI() {
		return nil, errors.New("this Kyverno doesn't have the new kinds of policy (policies.kyverno.io/v1). Upgrade it first")
	}
	r, err := c.Retired(ctx)
	if err != nil {
		return nil, err
	}
	ps, err := r.chosen(ids, true)
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(ps, func(a, b *unstructured.Unstructured) int {
		first := func(o *unstructured.Unstructured) int {
			if o.GetKind() == "PolicyException" {
				return 0
			}
			return 1
		}
		return first(a) - first(b)
	})
	for _, o := range ps {
		if report && o.GetKind() != "PolicyException" {
			if err := unstructured.SetNestedStringSlice(o.Object, []string{"Audit"}, "spec", "validationActions"); err != nil {
				return nil, err
			}
		}
		cur, err := c.newClient(o).Get(ctx, o.GetName(), metav1.GetOptions{})
		switch {
		case apierrors.IsNotFound(err):
			_, err = c.newClient(o).Create(ctx, o, metav1.CreateOptions{FieldManager: managedBy})
		case err == nil && cur.GetLabels()[rewrite.Label] == "":
			err = errors.New("someone else just made one with this name")
		case err == nil:
			o.SetResourceVersion(cur.GetResourceVersion())
			_, err = c.newClient(o).Update(ctx, o, metav1.UpdateOptions{FieldManager: managedBy})
		}
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", o.GetKind(), o.GetName(), err)
		}
	}
	if err := c.waitReady(ctx, ps); err != nil {
		return nil, fmt.Errorf("the new policies are here, but %w. Look at Kyverno's own log", err)
	}
	return c.Retired(ctx)
}

// Unreplace takes out the new policies of the rules that you picked. It never touches one without our mark.
func (c *Cluster) Unreplace(ctx context.Context, ids []string) (*Retired, error) {
	r, err := c.Retired(ctx)
	if err != nil {
		return nil, err
	}
	ps, err := r.chosen(ids, false)
	if err != nil {
		return nil, err
	}
	for _, o := range ps {
		cur, err := c.newClient(o).Get(ctx, o.GetName(), metav1.GetOptions{})
		if apierrors.IsNotFound(err) || err == nil && cur.GetLabels()[rewrite.Label] == "" {
			continue
		}
		if err == nil {
			id := cur.GetUID()
			err = c.newClient(o).Delete(ctx, o.GetName(), metav1.DeleteOptions{Preconditions: &metav1.Preconditions{UID: &id}})
		}
		if err != nil && !apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("%s %s: %w", o.GetKind(), o.GetName(), err)
		}
	}
	return c.Retired(ctx)
}
