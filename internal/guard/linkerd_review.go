package guard

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
)

// This file looks at Linkerd's rules after they're on: whether they still work, and how strict they are
// together with those that aren't ours.

// linkerdRule says in words what one of our objects for Linkerd does.
func linkerdRule(o *unstructured.Unstructured) string {
	ns, name := o.GetNamespace(), strings.TrimSuffix(o.GetName(), anyoneEnding)
	switch name {
	case proxyPolicy:
		return ns + ": who may read the numbers of Linkerd's proxies"
	case anyonePolicy:
		return ns + ": callers outside the mesh, where you allow them"
	case solverCalls:
		return ns + ": your certificates can be renewed through Linkerd"
	}
	app, port := name, ""
	if i := strings.LastIndex(name, "-"); i > 0 {
		app, port = name[:i], name[i+1:]
	}
	if _, x, ok := strings.Cut(strings.TrimPrefix(app, policyPrefix+"app-"), "-"); ok {
		app = x
	}
	if o.GetKind() == "Server" {
		return ns + ": port " + port + " of " + app + " refuses callers that aren't allowed"
	}
	return ns + ": who may call port " + port + " of " + app
}

// about explains one of your connections, as far as Linkerd is involved.
func (m *linkerd) about(l Link, from, to Workload, there NamespaceMesh, separate bool) (out []string) {
	in := l.From != Anyone && m.out[l.callerSpace()] == ""
	if l.fromAppAlone() {
		in = in && m.proves(from, int(l.Port))
	}
	switch {
	case !in && there.Encrypt:
		out = append(out, fmt.Sprintf("%s can't prove who it is to Linkerd. So it accepts calls to this port without encryption, from anyone outside the mesh.", l.atStart()))
		if l.From != Anyone && !onItsNode(from) {
			if separate {
				out = append(out, "Your network rules still only let "+l.caller()+" in.")
			} else {
				out = append(out, "Nothing limits this port to "+l.caller()+". Choose \"Deny by default\" for the network to do that.")
			}
		}
	case in && m.out[to.Namespace] != "":
		out = append(out, to.Name+" isn't in the mesh, so these calls aren't encrypted.")
	}
	return out
}

// reviewLinkerd looks for what stops or undoes our rules for Linkerd.
func (c *Cluster) reviewLinkerd(ctx context.Context, v *Review, saved map[string]*unstructured.Unstructured) error {
	m, err := c.linkerdNow(ctx)
	if err != nil {
		return err
	}
	if m == nil {
		v.add(Broken, "Linkerd is gone", "Nothing encrypts the calls between your apps, or checks who makes them.")
		return nil
	}
	for _, x := range []struct{ label, title, detail string }{
		{"linkerd.io/control-plane-component=destination", "Linkerd's control plane isn't running", "Running pods keep the rules that they have, but new pods and changes don't get any."},
		{"linkerd.io/control-plane-component=identity", "Linkerd can't give out certificates", "New pods can't prove who they are. Running ones can't either, once their certificate runs out after a day."},
		{"linkerd.io/control-plane-component=proxy-injector", "Linkerd doesn't add its proxy to new pods", "They start outside the mesh, or can't start at all. Then nothing of ours protects them there."},
	} {
		if t, err := c.tool(ctx, x.label); err != nil {
			return err
		} else if t.Installed && !t.Ready {
			v.add(Broken, x.title, x.detail)
		}
	}
	spaces := map[string]bool{}
	for _, o := range saved {
		if o.GetKind() == "Server" {
			spaces[o.GetNamespace()] = true
		}
	}
	for _, ns := range slices.Sorted(maps.Keys(spaces)) {
		if why := m.out[ns]; why != "" {
			v.add(Broken, ns+": calls must be encrypted", "Linkerd no longer protects all of its apps. "+why)
		}
		if why := m.rules[ns]; why != "" {
			v.add(Broken, ns+": who may call is no longer only up to our rules", why+" Delete it, or run the wizard again.")
		}
	}
	return nil
}

// portRule is what Linkerd does with calls to the ports of one Server.
type portRule struct {
	name    string
	pods    labels.Selector
	policy  string
	plain   bool // someone without an identity may call
	anyMesh bool // everyone in the mesh may call
	spaces  []string
}

// portRules reads every Server together with what allows callers there. The older one comes first, like for Linkerd.
func (c *Cluster) portRules(ctx context.Context) (map[string][]portRule, error) {
	kinds := map[string]map[string]unstructured.Unstructured{}
	for _, gvr := range linkerdGVRs {
		if _, err := c.each(ctx, gvr, func(o unstructured.Unstructured) {
			if kinds[o.GetKind()] == nil {
				kinds[o.GetKind()] = map[string]unstructured.Unstructured{}
			}
			kinds[o.GetKind()][o.GetNamespace()+"/"+o.GetName()] = o
		}); err != nil {
			return nil, err
		}
	}
	servers := slices.Collect(maps.Values(kinds["Server"]))
	slices.SortFunc(servers, func(a, b unstructured.Unstructured) int {
		x, y := a.GetCreationTimestamp(), b.GetCreationTimestamp()
		if !x.Equal(&y) {
			return x.Compare(y.Time)
		}
		return strings.Compare(a.GetName(), b.GetName())
	})
	out := map[string][]portRule{}
	for _, s := range servers {
		if s.GetName() == proxyPolicy {
			continue
		}
		raw, _, _ := unstructured.NestedMap(s.Object, "spec", "podSelector")
		var sel metav1.LabelSelector
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(raw, &sel); err != nil {
			continue
		}
		pods, err := metav1.LabelSelectorAsSelector(&sel)
		if err != nil {
			continue
		}
		p := str(s.Object, "spec", "accessPolicy")
		r := portRule{name: s.GetName(), pods: pods, policy: p, plain: strings.HasSuffix(p, "-unauthenticated") || p == "audit", anyMesh: strings.HasSuffix(p, "-authenticated")}
		for _, a := range kinds["AuthorizationPolicy"] {
			kind, name := str(a.Object, "spec", "targetRef", "kind"), str(a.Object, "spec", "targetRef", "name")
			if a.GetNamespace() != s.GetNamespace() || (kind != "Namespace" && (kind != "Server" || name != s.GetName())) {
				continue
			}
			refs, _, _ := unstructured.NestedSlice(a.Object, "spec", "requiredAuthenticationRefs")
			identity := false
			for _, x := range refs { // a caller must meet all of them
				x, _ := x.(map[string]any)
				switch str(x, "kind") {
				case "ServiceAccount":
					identity = true
				case "MeshTLSAuthentication":
					identity = true
					ns := str(x, "namespace")
					if ns == "" {
						ns = a.GetNamespace()
					}
					who := kinds["MeshTLSAuthentication"][ns+"/"+str(x, "name")]
					ids, _, _ := unstructured.NestedStringSlice(who.Object, "spec", "identities")
					r.anyMesh = r.anyMesh || slices.Contains(ids, "*")
					for _, id := range ids { // *.shop.serviceaccount.identity.linkerd.cluster.local
						if x, ok := strings.CutPrefix(id, "*."); ok {
							ns, _, _ := strings.Cut(x, ".")
							r.spaces = append(r.spaces, ns)
						}
					}
					named, _, _ := unstructured.NestedSlice(who.Object, "spec", "identityRefs")
					for _, x := range named {
						if x, _ := x.(map[string]any); str(x, "kind") == "Namespace" {
							r.spaces = append(r.spaces, str(x, "name"))
						}
					}
				}
			}
			r.plain = r.plain || !identity
		}
		out[s.GetNamespace()] = append(out[s.GetNamespace()], r)
	}
	return out, nil
}

// judgeLinkerd judges Linkerd's rules like Istio's: which namespaces are in the mesh, take only encrypted calls,
// and say who may call.
func judgeLinkerd(ctx context.Context, v *view, f *Facet, m *linkerd) error {
	f.say(Good, "Linkerd is installed.")
	var spaces, outside []string
	for _, ns := range v.spaces {
		if clusterSpace(ns) {
			continue
		}
		if spaces = append(spaces, ns); m.out[ns] != "" {
			outside = append(outside, ns)
		}
	}
	if len(spaces) == 0 {
		f.say(Info, "There are no apps yet.")
		return nil
	}
	if len(outside) > 0 {
		f.say(Gap, "Not fully in the mesh: %s.", few3(outside))
		f.Next = &Step{Text: "Add your namespaces to the mesh, one at a time. " + outside[0] + ": " + m.out[outside[0]], Command: joinLinkerd(outside[0]), Risk: "Its apps restart."}
		return nil
	}
	f.Level = LevelBaseline
	f.say(Good, "Every namespace with apps is in the mesh.")

	rules, err := v.c.portRules(ctx)
	if err != nil {
		return err
	}
	tool := v.toolSpace()
	var plain, open, doors, byNamespace, rest []string
	fix := ""
	for _, ns := range spaces {
		isPlain, isOpen, isSpace, isRest := false, false, false, false
		for _, w := range v.ws {
			if w.Namespace != ns || onItsNode(w) {
				continue
			}
			usual, mine := m.usual(w), []portRule{}
			for _, r := range rules[ns] {
				if r.pods.Matches(labels.Set(w.Labels)) {
					mine = append(mine, r)
				}
			}
			// Without any Server, what the pod started with counts for all of its ports.
			if len(mine) == 0 {
				isPlain, isOpen = isPlain || !strictDefault(usual), isOpen || usual != "deny"
			}
			for _, r := range mine {
				if r.plain {
					doors = append(doors, w.Name+" in "+ns)
				}
				isOpen = isOpen || r.anyMesh
				isSpace = isSpace || (!tool(ns) && slices.ContainsFunc(r.spaces, func(s string) bool { return !tool(s) }))
			}
			isRest = isRest || (len(mine) > 0 && usual != "deny")
		}
		for _, x := range []struct {
			is bool
			l  *[]string
		}{{isPlain, &plain}, {isOpen, &open}, {isSpace, &byNamespace}, {isRest, &rest}} {
			if x.is {
				*x.l = append(*x.l, ns)
			}
		}
	}
	doors = slices.Compact(slices.Sorted(slices.Values(doors)))
	const risk = "A call that the wizard can't see is refused. It watches your apps, and puts everything back if one breaks."
	if len(plain) > 0 {
		f.say(Gap, "Calls may still come in without encryption: %s.", few3(plain))
		f.Next = &Step{Text: "Choose \"Require encryption\" for service identity.", Wizard: true,
			Risk: "Callers outside the mesh are cut off. The wizard keeps a door open where it sees that one is needed, watches your apps, and puts everything back if one breaks."}
		return nil
	}
	f.Level = LevelIntermediary
	f.say(Good, "Calls must be encrypted.")
	if len(doors) > 0 {
		f.say(Gap, "Exceptions, which still accept calls without encryption: %s. A gateway that's in the mesh too would solve that.", few3(doors))
	}
	if len(open) > 0 {
		f.say(Gap, "Any service in the mesh may call any app in: %s.", few3(open))
		f.Next = &Step{Text: "Choose \"Only known callers\" for service identity.", Wizard: true, Risk: risk}
		return nil
	}
	f.say(Good, "Calls are denied unless a rule allows them.")
	if len(rest) > 0 {
		f.say(Gap, "Ports that nobody mentions stay open in: %s.", few3(rest))
		fix = "kubectl annotate namespace " + rest[0] + " " + defaultPolicy + "=deny --overwrite\n" + restartAll(rest[0])
	}
	if len(byNamespace) > 0 {
		f.say(Gap, "Callers are allowed by their namespace, not one app at a time: %s.", few3(byNamespace))
		f.Next = &Step{Text: "Choose \"App by app\" for service identity.", Wizard: true, Risk: risk}
		return nil
	}
	var shared []string
	own := ""
	for _, ns := range spaces {
		if tool(ns) {
			continue
		}
		for _, x := range sharedAccounts(ns, v.ws) {
			if shared = append(shared, strings.Join(x.Apps, " and ")+" in "+ns); own == "" {
				own = x.Fix
			}
		}
	}
	switch {
	case len(shared) > 0:
		f.say(Gap, "Linkerd knows an app by its account, and these share one or use the default: %s.", few3(shared))
		f.Next = &Step{Text: "Give each app an account of its own. Then run the wizard again.", Command: own, Risk: "The apps restart. If one has permissions in Kubernetes, give the new account those too."}
	case fix != "":
		f.say(Good, "Each app only accepts the apps that need it, by their own identity.")
		f.Next = &Step{Text: "Refuse calls to ports that nobody mentions. Run the wizard first: its preview shows which apps have to name a port in their own definition before that. Linkerd reads this setting as a pod starts.", Command: fix, Risk: "The apps restart. A port that's in use, but that no app or service names, is refused then."}
	case len(doors) > 0:
		f.say(Good, "Each app only accepts the apps that need it, by their own identity.")
		f.Next = &Step{Text: "Add the gateway in front of the exceptions to the mesh. Then run the wizard again."}
	default:
		f.say(Good, "Each app only accepts the apps that need it, by their own identity.")
		f.Level = LevelZeroTrust
	}
	return nil
}
