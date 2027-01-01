package play

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"

	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
	"github.com/google/cel-go/common/types/traits"
	"github.com/google/cel-go/ext"
	"google.golang.org/protobuf/types/known/structpb"
	jsonpatch "gopkg.in/evanphx/json-patch.v4"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	psa "k8s.io/pod-security-admission/api"
	pss "k8s.io/pod-security-admission/policy"

	"github.com/cyberpunk042/diamondkube/internal/rewrite"
)

const (
	policies   = "policies.kyverno.io/validatingpolicies"
	spaced     = "policies.kyverno.io/namespacedvalidatingpolicies"
	signatures = "policies.kyverno.io/imagevalidatingpolicies"
	generators = "policies.kyverno.io/generatingpolicies"
	changers   = "policies.kyverno.io/mutatingpolicies"
	locks      = "admissionregistration.k8s.io/validatingadmissionpolicies"
	bindings   = "admissionregistration.k8s.io/validatingadmissionpolicybindings"
)

// admit asks everyone who may refuse an object: Kubernetes' own level for the namespace, Kubernetes'
// own policies, then Kyverno's. old is what it replaces, or nil.
func (c *Cluster) admit(a asked, o, old object) error {
	space := c.objects["/namespaces"]["/"+a.ns]
	switch a.Kind { // the real API server rejects these before anything else
	case "Pod":
		if o["spec"] == nil {
			return apierrors.NewBadRequest("Pod 'x' is invalid: spec: Required value")
		}
		if err := podLevel(a, o, space); err != nil {
			return err
		}
	case "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job":
		if at(o, "spec", "template") == nil {
			return apierrors.NewBadRequest(fmt.Sprintf("%s 'x' is invalid: spec.template: Required value", strings.ToLower(a.Kind)))
		}
	}
	if err := c.lock(a, o, old, space); err != nil {
		return err
	}
	for _, id := range []string{policies, spaced, signatures} {
		var no []string // everything that's wrong, in one answer, as Kyverno gives it
		hook := ""
		for _, p := range c.all(id) {
			if own := text(p, "metadata", "namespace"); own != "" && own != a.ns {
				continue
			}
			now, before := o, old
			if inside := podIn(o, a); inside != nil && covers(p, asked{kind: kindNamed("Pod")}, old != nil) {
				if now = inside; old != nil { // Kyverno also checks what will start pods
					before = podIn(old, a)
				}
			} else if !covers(p, a, old != nil) {
				continue
			}
			if space != nil && !picks(at(p, "spec", "matchConstraints", "namespaceSelector"), words(at(space, "metadata", "labels"))) {
				continue
			}
			if c.excepted(p, now, a.ns) {
				continue
			}
			why, err := c.judge(p, now, before, a, id == signatures)
			if err != nil {
				if text(p, "spec", "failurePolicy") == "Ignore" {
					continue
				}
				why = "error: " + err.Error()
			} else if why != "" {
				why = "failed: " + why
			}
			if why != "" && slices.Contains(list(at(p, "spec", "validationActions")), any("Deny")) {
				no = append(no, "Policy "+text(p, "metadata", "name")+" "+why)
				if a.Kind != "Pod" && !a.dry { // for those, the controller notes it on the app
					c.noteBlocked(p, a, o, why)
				}
				hook = map[string]string{policies: "vpol", spaced: "nvpol", signatures: "ivpol"}[id] + ".validate.kyverno.svc-" + strings.ToLower(text(p, "spec", "failurePolicy"))
			}
		}
		if len(no) > 0 {
			return apierrors.NewBadRequest(fmt.Sprintf("admission webhook %q denied the request: %s", hook, strings.Join(no, "; ")))
		}
	}
	return nil
}

// JSONPatch is one change that a policy makes to a new object, as Kubernetes names it.
type JSONPatch struct {
	Op    string          `cel:"op" json:"op"`
	Path  string          `cel:"path" json:"path"`
	Value *structpb.Value `cel:"value" json:"value"`
}

// mutate lets Kyverno's policies change a new object, before anyone judges it.
func (c *Cluster) mutate(a asked, o object) error {
	space := c.objects["/namespaces"]["/"+a.ns]
	for _, p := range c.all(changers) {
		if !covers(p, a, false) || space != nil && !picks(at(p, "spec", "matchConstraints", "namespaceSelector"), words(at(space, "metadata", "labels"))) || c.excepted(p, o, a.ns) {
			continue
		}
		vars := map[string]any{}
		in := map[string]any{"object": o, "oldObject": nil, "variables": vars}
		change := func() error {
			for _, v := range list(at(p, "spec", "variables")) {
				x, err := c.eval(text(v, "expression"), in)
				if err != nil {
					return err
				}
				vars[text(v, "name")] = x
			}
			for _, m := range list(at(p, "spec", "mutations")) {
				v, err := c.eval(text(m, "jsonPatch", "expression"), in)
				if err != nil {
					return err
				}
				l, ok := v.(traits.Lister)
				if !ok {
					return errors.New("the changes aren't a list")
				}
				var steps []object
				for it := l.Iterator(); it.HasNext() == types.True; {
					x, err := it.Next().ConvertToNative(reflect.TypeFor[JSONPatch]())
					if err != nil {
						return err
					}
					s := x.(JSONPatch)
					steps = append(steps, object{"op": s.Op, "path": s.Path, "value": s.Value.AsInterface()})
				}
				if err := patch(o, steps); err != nil {
					return err
				}
			}
			return nil
		}
		if err := change(); err != nil && text(p, "spec", "failurePolicy") != "Ignore" {
			return apierrors.NewBadRequest(fmt.Sprintf("admission webhook \"mpol.mutate.kyverno.svc-fail\" denied the request: Policy %s error: %v", text(p, "metadata", "name"), err))
		}
	}
	return nil
}

// patch changes an object in place.
func patch(o object, steps []object) error {
	if len(steps) == 0 {
		return nil
	}
	b, err := json.Marshal(steps)
	if err != nil {
		return err
	}
	p, err := jsonpatch.DecodePatch(b)
	if err != nil {
		return err
	}
	if b, err = json.Marshal(o); err != nil {
		return err
	}
	if b, err = p.Apply(b); err != nil {
		return err
	}
	next, err := read(b)
	if err != nil {
		return err
	}
	clear(o)
	maps.Copy(o, next)
	return nil
}

// lock asks the policies that Kubernetes itself follows. Each only works through a binding that says so.
func (c *Cluster) lock(a asked, o, old, space object) error {
	for _, b := range c.all(bindings) {
		name := text(b, "spec", "policyName")
		p := c.objects[locks]["/"+name]
		if p == nil || !covers(p, a, old != nil) || !slices.Contains(list(at(b, "spec", "validationActions")), any("Deny")) ||
			space != nil && !picks(at(p, "spec", "matchConstraints", "namespaceSelector"), words(at(space, "metadata", "labels"))) {
			continue
		}
		why, err := c.judge(p, o, old, a, false)
		if err != nil && text(p, "spec", "failurePolicy") != "Ignore" {
			why = err.Error()
		}
		if why != "" {
			return apierrors.NewForbidden(a.GroupResource(), text(o, "metadata", "name"),
				fmt.Errorf("ValidatingAdmissionPolicy '%s' with binding '%s' denied request: %s", name, text(b, "metadata", "name"), why))
		}
	}
	return nil
}

// excepted tells whether somebody wrote an exception from a policy that covers this object.
func (c *Cluster) excepted(p, o object, ns string) bool {
	return slices.ContainsFunc(c.all("policies.kyverno.io/policyexceptions"), func(x object) bool {
		return text(x, "metadata", "namespace") == ns &&
			slices.ContainsFunc(list(at(x, "spec", "policyRefs")), func(r any) bool {
				return text(r, "kind") == p["kind"] && text(r, "name") == text(p, "metadata", "name")
			}) &&
			!slices.ContainsFunc(list(at(x, "spec", "matchConditions")), func(m any) bool {
				v, err := c.eval(text(m, "expression"), map[string]any{"object": o, "oldObject": nil, "variables": map[string]any{}})
				return err != nil || v.Value() != true
			})
	})
}

// noteBlocked writes down on a policy what it refused, as Kyverno does. The object itself never exists.
func (c *Cluster) noteBlocked(p object, a asked, o object, why string) {
	now := stamp(c.now())
	name := text(p, "metadata", "name")
	c.keep(kindNamed("Event"), object{"apiVersion": "v1", "kind": "Event", "type": "Warning", "reason": "PolicyViolation", "count": int64(1),
		"message":        fmt.Sprintf("%s %s: [%s] fail (blocked); %s", a.Kind, place(o), name, strings.TrimPrefix(why, "failed: ")),
		"metadata":       object{"name": fmt.Sprintf("%s.%d", name, c.count), "namespace": "default"},
		"involvedObject": object{"apiVersion": p["apiVersion"], "kind": p["kind"], "name": name},
		"firstTimestamp": now, "lastTimestamp": now, "source": object{"component": "kyverno-admission"}})
}

// podIn finds the pod that an app's definition holds.
func podIn(o object, a asked) object {
	path := []string{"spec", "template"}
	switch a.Kind {
	case "Deployment", "StatefulSet", "DaemonSet", "Job":
	case "CronJob":
		path = []string{"spec", "jobTemplate", "spec", "template"}
	default:
		return nil
	}
	p, _ := at(o, path...).(object)
	if p == nil {
		return nil
	}
	// Kyverno puts the path of the template into the policy, except for the name and the namespace.
	p = clone(p)
	set(p, a.Kind, "kind")
	set(p, text(o, "metadata", "name"), "metadata", "name")
	set(p, a.ns, "metadata", "namespace")
	return p
}

// covers tells whether a policy is about this kind of object, and this kind of change.
func covers(p object, a asked, update bool) bool {
	op := "CREATE"
	if update {
		op = "UPDATE"
	}
	has := func(v any, s string) bool {
		l := list(v)
		return slices.Contains(l, any(s)) || slices.Contains(l, any("*"))
	}
	return slices.ContainsFunc(list(at(p, "spec", "matchConstraints", "resourceRules")), func(r any) bool {
		return has(at(r, "apiGroups"), a.Group) && has(at(r, "resources"), a.Resource) && has(at(r, "operations"), op)
	})
}

// podLevel is Kubernetes' own check, with Kubernetes' own code, where a namespace asks for it.
func podLevel(a asked, o, space object) error {
	want := text(space, "metadata", "labels", "pod-security.kubernetes.io/enforce")
	level, err := psa.ParseLevel(want)
	if want == "" || err != nil {
		return nil
	}
	e, err := pss.NewEvaluator(pss.DefaultChecks(), nil)
	if err != nil {
		return err
	}
	var p corev1.Pod
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o, &p); err != nil {
		return apierrors.NewBadRequest(err.Error())
	}
	if r := pss.AggregateCheckResults(e.EvaluatePod(psa.LevelVersion{Level: level, Version: psa.LatestVersion()}, &p.ObjectMeta, &p.Spec)); !r.Allowed {
		return apierrors.NewForbidden(a.GroupResource(), p.Name, fmt.Errorf("violates PodSecurity %q: %s", want+":latest", r.ForbiddenDetail()))
	}
	return nil
}

// judge runs a policy's own expressions on an object. It returns the policy's message if one says no.
func (c *Cluster) judge(p, o, old object, a asked, signed bool) (string, error) {
	in := map[string]any{"object": o, "oldObject": nil, "variables": map[string]any{}, "request": map[string]any{"namespace": a.ns, "name": text(o, "metadata", "name"), "operation": "CREATE", "userInfo": map[string]any{"username": cmp.Or(a.who, "demo")}}}
	if old != nil {
		in["oldObject"] = old
		in["request"].(map[string]any)["operation"] = "UPDATE"
	}
	yes := func(expression string) (bool, error) {
		v, err := c.eval(expression, in)
		if err != nil {
			return false, err
		}
		b, ok := v.Value().(bool)
		if !ok {
			return false, fmt.Errorf("%s isn't true or false", expression)
		}
		return b, nil
	}
	for _, m := range list(at(p, "spec", "matchConditions")) {
		if ok, err := yes(text(m, "expression")); err != nil || !ok {
			return "", err
		}
	}
	for _, v := range list(at(p, "spec", "variables")) {
		x, err := c.eval(text(v, "expression"), in)
		if err != nil {
			return "", err
		}
		in["variables"].(map[string]any)[text(v, "name")] = x
	}
	checks := list(at(p, "spec", "validations"))
	if signed {
		return c.unsigned(p, o, checks)
	}
	for _, v := range checks {
		if ok, err := yes(text(v, "expression")); err != nil {
			return "", err
		} else if !ok {
			return text(v, "message"), nil
		}
	}
	return "", nil
}

// unsigned refuses every image that needs a signature: there's no registry here to read one from.
func (c *Cluster) unsigned(p, o object, checks []any) (string, error) {
	for _, l := range []string{"containers", "initContainers", "ephemeralContainers"} {
		for _, ct := range list(at(o, "spec", l)) {
			for _, m := range list(at(p, "spec", "matchImageReferences")) {
				v, err := c.eval(text(m, "expression"), map[string]any{"ref": text(ct, "image")})
				if err != nil {
					return "", err
				}
				if v.Value() == true {
					return text(checks[0], "message"), nil
				}
			}
		}
	}
	return "", nil
}

// generate runs the policies that make something for each new object, such as rules for a new namespace.
func (c *Cluster) generate(a asked, o object) {
	for _, p := range c.all(generators) {
		if !covers(p, a, false) {
			continue
		}
		vars := map[string]any{}
		in := map[string]any{"object": o, "variables": vars}
		skip := false
		for _, m := range list(at(p, "spec", "matchConditions")) {
			v, err := c.eval(text(m, "expression"), in)
			skip = skip || err != nil || v.Value() != true
		}
		if skip {
			continue
		}
		for _, v := range list(at(p, "spec", "variables")) {
			if x, err := c.eval(text(v, "expression"), in); err == nil {
				vars[text(v, "name")] = x
			}
		}
		for _, g := range list(at(p, "spec", "generate")) {
			made, err := c.eval(text(g, "expression"), in)
			if err != nil {
				continue
			}
			for _, x := range list(plain(made)) {
				x := x.(object)
				set(x, text(p, "metadata", "name"), "metadata", "labels", "generate.kyverno.io/policy-name")
				set(x, "kyverno", "metadata", "labels", "app.kubernetes.io/managed-by")
				if k, ok := c.kindOf(x); ok {
					x = clone(x)
					fill(x, k)
					c.keep(k, x)
				}
			}
		}
	}
}

// rules is the language that policies are written in, with the few helpers of Kyverno that ours use.
func (c *Cluster) rules() (*cel.Env, error) {
	str, dyn := cel.StringType, cel.DynType
	return rewrite.Language(cel.Variable("ref", str), cel.Container("play"), ext.NativeTypes(reflect.TypeFor[JSONPatch](), ext.ParseStructTags(true)),
		cel.Function("time.now", cel.Overload("time_now", nil, cel.TimestampType, cel.FunctionBinding(func(...ref.Val) ref.Val {
			return types.Timestamp{Time: c.now()}
		}))),
		cel.Function("json.unmarshal", cel.Overload("json_unmarshal", []*cel.Type{str}, dyn, cel.UnaryBinding(func(v ref.Val) ref.Val {
			var x any
			if err := json.Unmarshal([]byte(v.Value().(string)), &x); err != nil {
				return types.WrapErr(err)
			}
			return types.DefaultTypeAdapter.NativeToValue(x)
		}))),
		cel.Function("generator.apply", cel.Overload("generator_apply", []*cel.Type{str, dyn}, dyn, cel.BinaryBinding(func(_, l ref.Val) ref.Val { return l }))),
		cel.Function("resource.List", cel.Overload("resource_list", []*cel.Type{str, str, str, cel.MapType(str, str)}, dyn, cel.FunctionBinding(func(v ...ref.Val) ref.Val {
			want, _ := plain(v[3]).(object)
			items := []any{}
			for _, o := range c.all("/" + v[1].Value().(string)) {
				if text(o, "metadata", "namespace") == v[2].Value() && picks(object{"matchLabels": want}, words(at(o, "metadata", "labels"))) {
					items = append(items, o)
				}
			}
			return types.DefaultTypeAdapter.NativeToValue(map[string]any{"items": items})
		}))))
}

// eval runs one expression. It's prepared once, and kept.
func (c *Cluster) eval(expression string, in map[string]any) (ref.Val, error) {
	p := c.programs[expression]
	if p == nil {
		if c.language == nil {
			env, err := c.rules()
			if err != nil {
				return nil, err
			}
			c.language = env
		}
		ast, iss := c.language.Compile(expression)
		if iss.Err() != nil {
			return nil, iss.Err()
		}
		var err error
		if p, err = c.language.Program(ast); err != nil {
			return nil, err
		}
		c.programs[expression] = p
	}
	v, _, err := p.ContextEval(context.Background(), in)
	return v, err
}

// plain turns a value of the language into ordinary maps and lists.
func plain(v ref.Val) any {
	x, err := v.ConvertToNative(reflect.TypeFor[*structpb.Value]())
	if err != nil {
		return nil
	}
	return x.(*structpb.Value).AsInterface()
}

// inForce keeps the settings with which the API server sends pods to Kyverno, as Kyverno does.
func (c *Cluster) inForce() {
	byName := map[string][]string{}
	for _, x := range [][2]string{{policies, "vpol"}, {spaced, "nvpol"}, {signatures, "ivpol"}, {generators, "gpol"}, {changers, "mpol"}} {
		for _, p := range c.all(x[0]) {
			on := text(p, "spec", "failurePolicy")
			if on == "" {
				on = "Fail"
			}
			byName[x[1]+"/"+on] = append(byName[x[1]+"/"+on], text(p, "metadata", "name"))
			set(p, true, "status", "conditionStatus", "ready")
		}
	}
	hooks, changes := []any{}, []any{}
	for _, k := range sorted(byName) {
		how, on, _ := strings.Cut(k, "/")
		does, to := ".validate", &hooks
		if how == "mpol" {
			does, to = ".mutate", &changes
		}
		*to = append(*to, object{
			"name": how + does + ".kyverno.svc-" + strings.ToLower(on), "failurePolicy": on, "sideEffects": "NoneOnDryRun", "admissionReviewVersions": []any{"v1"},
			"rules":        []any{object{"apiGroups": []any{""}, "apiVersions": []any{"v1"}, "operations": []any{"CREATE", "UPDATE"}, "resources": []any{"pods", "pods/ephemeralcontainers"}}},
			"clientConfig": object{"service": object{"name": "kyverno-svc", "namespace": "kyverno", "port": int64(443), "path": "/" + how + "/" + strings.ToLower(on) + "/" + strings.Join(byName[k], "/")}},
		})
	}
	c.hooks("Validating", "validat", hooks)
	c.hooks("Mutating", "mutat", changes)
}

// hooks keeps one of the two lists.
func (c *Cluster) hooks(which, does string, l []any) {
	id, key := "admissionregistration.k8s.io/"+strings.ToLower(which)+"webhookconfigurations", "/kyverno-resource-"+does+"ing-webhook-cfg"
	if old := c.objects[id][key]; old != nil {
		old["webhooks"] = l
		return
	}
	i := slices.IndexFunc(builtIn, func(k kind) bool { return k.id() == id })
	c.keep(builtIn[i], object{"apiVersion": "admissionregistration.k8s.io/v1", "kind": which + "WebhookConfiguration",
		"metadata": object{"name": key[1:], "labels": object{"webhook.kyverno.io/managed-by": "kyverno"}}, "webhooks": l})
}
