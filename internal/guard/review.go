package guard

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"

	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// How much a finding matters.
const (
	Broken  = "broken"  // protection you chose is missing or doesn't work
	Unsure  = "unsure"  // something couldn't be checked
	Warning = "warning" // something new isn't covered, or is about to go wrong
	Tip     = "tip"     // you could be stricter
)

// Notice is one thing a review found.
type Notice struct {
	Level, Title, Detail string
	// policy is the saved policy that would solve it, if putting it back is enough
	policy *unstructured.Unstructured
	// apps are those with a vulnerability that's being exploited, if that's what this is about
	apps []string
	id   string // what stays the same about it, if the title doesn't
}

// Review compares a cluster with what was saved.
type Review struct {
	Notices []Notice
	Checked int  // policies compared
	quick   int  // how many notices came from the quick part
	full    bool // the rest was compared too
	// scanned says for each app whether the scanner has seen all of its images. It's nil if we didn't look.
	scanned map[string]bool
}

func (v *Review) add(level, title, detail string) {
	v.Notices = append(v.Notices, Notice{Level: level, Title: title, Detail: detail})
}

// unsure says whether an app still runs, but the scanner has no report about it right now.
func (v *Review) unsure(app string) bool {
	done, runs := v.scanned[app]
	return runs && !done
}

// Count returns how many findings have a level.
func (v *Review) Count(level string) int {
	n := 0
	for _, x := range v.Notices {
		if x.Level == level {
			n++
		}
	}
	return n
}

// ErrOtherCluster means the file describes a different cluster.
var ErrOtherCluster = errors.New("this file was saved for another cluster. Pick the right one with -context, or run the wizard here first")

// Review looks for protection that has gone missing since the file was saved. It only reads.
func (c *Cluster) Review(ctx context.Context, r *Record) (*Review, error) {
	return c.review(ctx, r, true)
}

// review can leave out the slower part, which looks at your apps, their images and their connections.
func (c *Cluster) review(ctx context.Context, r *Record, full bool) (*Review, error) {
	if ok, err := c.Is(ctx, r); err != nil {
		return nil, err
	} else if !ok {
		return nil, ErrOtherCluster
	}
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	v := &Review{}
	saved := map[string]*unstructured.Unstructured{}
	for _, o := range r.policies() {
		saved[key(o)] = o
	}
	broken := map[string]bool{} // policies that already have a finding

	if err := c.reviewTools(ctx, v, saved); err != nil {
		return nil, err
	}
	live, err := c.reviewPolicies(ctx, v, r, ws, saved, broken)
	if err != nil {
		return nil, err
	}
	if err := c.reviewNetwork(ctx, v, saved); err != nil {
		return nil, err
	}
	if err := c.reviewAddress(ctx, v, r); err != nil {
		return nil, err
	}
	if err := c.reviewExceptions(ctx, v, r, saved); err != nil {
		return nil, err
	}

	if err := c.reviewRefused(ctx, v, r, saved); err != nil {
		return nil, err
	}

	if err := c.reviewScanned(ctx, v, r, saved); err != nil {
		return nil, err
	}

	if v.quick = len(v.Notices); !full {
		return v, nil
	}
	c.reviewTetragon(ctx, v, saved, live, broken)

	if err := c.reviewHoles(ctx, v, ws); err != nil {
		v.add(Unsure, "We couldn't read what the scanner found", err.Error())
	}

	// The rest compares with what the wizard would do today, for the same answers.
	f, err := c.Facts(ctx, ws, r.Answers)
	if err != nil {
		v.add(Unsure, "We couldn't look at your current apps", err.Error())
		return v, nil
	}
	f.Images.Places = r.Places // places that appeared since then aren't known ones
	held := []Exception{}
	for _, o := range saved {
		held = append(held, noted(o)...)
	}
	f.Held = &held
	p, err := BuildPlan(ws, r.Answers, f)
	if err != nil {
		return nil, err
	}
	for _, x := range p.Expired {
		v.add(Broken, "An exception in "+x.Namespace+" should have ended", "It was meant to last until "+x.Until+": \""+x.Why+"\" It's still in force. Run the wizard again to end it, or to give it a new date.")
	}
	if r.Answers.Trial {
		v.add(Tip, "Your network limits are only being tried out", trialTip(f.Network))
	}
	reviewApps(v, p, ws, saved, live, broken)
	if f.Network != nil {
		spaces := spacesWith(saved, separatePolicy, cloudPolicy, denyPolicy)
		if x := f.Network.cilium; x != nil && x.off != "" && len(spaces) > 0 {
			v.add(Broken, "Your network rules don't work any more", x.off+" Your rules are still there, but nothing follows them.")
		}
		for _, ns := range spaces {
			for _, k := range []string{"", ns} {
				if why := f.Network.foreign[k]; why != "" && !f.Network.standard[k] {
					v.add(Warning, ns+" has other network rules now", why+" Check that they are at least as strict.")
					break
				}
			}
		}
	}
	v.full = true
	return v, nil
}

// reviewTools checks that whatever enforces the saved policies still runs. Without its tool, a policy is only
// text.
func (c *Cluster) reviewTools(ctx context.Context, v *Review, saved map[string]*unstructured.Unstructured) error {
	uses := func(kinds ...string) bool {
		for _, o := range saved {
			if slices.Contains(kinds, o.GetKind()) {
				return true
			}
		}
		return false
	}
	if uses(lockKind) {
		if err := c.readable(ctx, lockGVR, lockBindGVR); err != nil {
			return err
		}
	}
	if uses("MutatingPolicy") {
		if err := c.readable(ctx, mutatingGVR); err != nil {
			return err
		}
	}
	if uses("ValidatingPolicy", "ImageValidatingPolicy") {
		k, err := c.kyverno(ctx)
		if err != nil {
			return err
		}
		without := func(s string) string {
			if n := locked(slices.Collect(maps.Values(saved))); n > 0 {
				return fmt.Sprintf("Kubernetes itself still refuses what breaks %d of your rules. Nothing else is checked, such as signatures and vulnerabilities, and nothing is reported.", n)
			}
			return s
		}
		switch {
		case !k.Installed:
			v.add(Broken, "Kyverno is gone", without("Nothing checks apps as they start."))
		case !k.Ready:
			v.add(Broken, "Kyverno isn't running", without("Apps start unchecked, or can't start at all, depending on your answers."))
		}
	}
	if slices.ContainsFunc(slices.Collect(maps.Values(saved)), byIstio) {
		m, err := c.istioNow(ctx)
		if err != nil {
			return err
		}
		if m == nil {
			v.add(Broken, "Istio is gone", "Nothing encrypts the calls between your apps, or checks who makes them.")
		} else {
			for _, x := range []struct{ label, title, detail string }{
				{"app=istiod", "Istio's control plane isn't running", "The rules that are on stay on, but new pods and changes don't get any."},
				{"app=ztunnel", "Istio isn't running on every node", "Apps on the other nodes can't call anything, or aren't protected."},
			} {
				if t, err := c.tool(ctx, x.label); err != nil {
					return err
				} else if t.Installed && !t.Ready {
					v.add(Broken, x.title, x.detail)
				}
			}
			if err := c.reviewMesh(ctx, v, saved, m); err != nil {
				return err
			}
		}
	}
	if slices.ContainsFunc(slices.Collect(maps.Values(saved)), byLinkerd) {
		if err := c.reviewLinkerd(ctx, v, saved); err != nil {
			return err
		}
	}
	if k := keptBy(slices.Collect(maps.Values(saved))); k != nil {
		t, err := c.keeperTool(ctx, k)
		if err != nil {
			return err
		}
		switch {
		case !t.Installed:
			v.add(Broken, k.name+" is gone", "Nothing limits what running apps do.")
		case len(t.quit) > 0:
			what, command := k.whyNot(t)
			v.add(Broken, k.name+" switched itself off", what+" To start it again: "+command)
		case !t.Ready:
			v.add(Broken, k.name+" isn't running on every node", "Apps on the other nodes aren't limited while they run.")
		default:
			n, err := c.powerless(ctx, k)
			if err != nil {
				return err
			}
			if n > 0 {
				v.add(Broken, fmt.Sprintf("%s can't block on %d of your nodes", k.name, n), "It only watches there.")
			}
		}
	}
	return nil
}

// reviewTetragon asks Tetragon whether it really uses the policies that are there. For an account that may
// only read, that means reading its log on every node, so it's left to the full check.
func (c *Cluster) reviewTetragon(ctx context.Context, v *Review, saved, live map[string]*unstructured.Unstructured, broken map[string]bool) {
	var l []*unstructured.Unstructured
	for k, o := range live { // the live one says when it changed
		if keeperOf(o) == tetragon && saved[k] != nil && !broken[k] {
			l = append(l, o)
		}
	}
	if len(l) == 0 {
		return
	}
	wrong, _, err := c.tetragonLoaded(ctx, l)
	if err != nil {
		v.add(Unsure, "Tetragon couldn't be asked whether it loaded its policies", err.Error())
	}
	for _, w := range wrong {
		v.add(Broken, "Tetragon isn't using a policy", "The policy is there, but Tetragon couldn't load it, so it protects nothing. "+w+"."+tetragonHelp(w)+" It doesn't try again by itself. Restart Tetragon once that's solved.")
	}
}

// reviewPolicies compares every saved policy with the cluster. It returns the wizard's live policies.
func (c *Cluster) reviewPolicies(ctx context.Context, v *Review, r *Record, ws []Workload, saved map[string]*unstructured.Unstructured, broken map[string]bool) (map[string]*unstructured.Unstructured, error) {
	list, err := c.managed(ctx)
	if err != nil {
		return nil, err
	}
	live := map[string]*unstructured.Unstructured{}
	for _, o := range list {
		live[key(o)] = o
	}
	about := describer(ws)
	loaded := map[string]string{}
	gone := 0
	for _, o := range r.policies() { // in the order they were applied
		title, exists := about(o)
		now := live[key(o)]
		report := func(detail string) *Notice {
			broken[key(o)] = true
			v.Notices = append(v.Notices, Notice{Level: Broken, Title: title, Detail: detail, policy: o})
			return &v.Notices[len(v.Notices)-1]
		}
		v.Checked++
		if now == nil {
			if !exists {
				gone++
				continue
			}
			why := "is missing."
			taken := false // someone may have replaced it, or removed our mark from it
			if !c.hasKind(o) {
				why = "is missing. This cluster no longer has that kind of policy."
			} else if _, err := c.client(o).Get(ctx, o.GetName(), metav1.GetOptions{}); err == nil {
				taken = true
				why = "no longer has the label " + managedByLabel + "=" + managedBy + ", so someone changed it. Delete it, then put the saved one back."
			} else if !apierrors.IsNotFound(err) {
				return nil, err
			}
			if n := report("The policy " + o.GetName() + " " + why); taken {
				n.policy = nil // it isn't ours to replace
			}
			continue
		}
		changes := diff("spec", o.Object["spec"], now.Object["spec"])
		if want := o.GetAnnotations()[placesNote]; want != now.GetAnnotations()[placesNote] {
			changes = append(changes, "the note of which images are yours changed")
		}
		if len(changes) > 0 {
			report("The policy " + o.GetName() + " was changed: " + few(changes))
			continue
		}
		if k := o.GetKind(); k == "ValidatingPolicy" || k == "ImageValidatingPolicy" || k == "MutatingPolicy" {
			loaded[o.GetName()], _, _ = unstructured.NestedString(o.Object, "spec", "failurePolicy")
		}
	}
	if len(loaded) > 0 && v.Count(Broken) == 0 {
		slow, err := c.notLoaded(ctx, loaded)
		if err != nil {
			return nil, err
		}
		if slow != "" {
			v.add(Broken, "Kyverno isn't using "+slow, "The policy is there, but the cluster doesn't send apps to Kyverno for it.")
		}
	}
	if gone > 0 {
		v.add(Tip, "Some apps in the file no longer exist", "Run the wizard again and save, to tidy up.")
	}
	extra := 0
	for k := range live {
		if saved[k] == nil && live[k].GetLabels()[generatedBy] != newSpaces && !isTemporary(live[k].GetName()) {
			extra++
		}
	}
	if extra > 0 {
		v.add(Warning, "The cluster has policies that aren't in the file", fmt.Sprintf("The wizard may have run without saving, or someone added them. There are %d, marked as the wizard's. Run it again and save.", extra))
	}
	return live, nil
}

// describer says what a policy does, and whether the app or namespace it is for still exists.
func describer(ws []Workload) func(o *unstructured.Unstructured) (string, bool) {
	guards, spaces := map[string]string{}, map[string]bool{}
	for _, ns := range systemNamespaces { // apps never are here
		spaces[ns] = true
	}
	for _, w := range ws {
		spaces[w.Namespace] = true
		for _, g := range Guards {
			guards[w.Namespace+"/"+guardName(g, w)] = w.Name + " in " + w.Namespace + ": " + lower(g.Title)
		}
	}
	return func(o *unstructured.Unstructured) (string, bool) {
		ns, name := o.GetNamespace(), o.GetName()
		if strings.HasPrefix(name, linkPrefix) {
			if what := o.GetAnnotations()[linkNote]; what != "" {
				return ns + ": you opened " + what, spaces[ns]
			}
			return ns + ": a connection that you opened", spaces[ns]
		}
		switch o.GetKind() {
		case "KubeArmorPolicy":
			if t := guards[ns+"/"+name]; t != "" {
				return t, true
			}
			return ns + ": " + name, false
		case "TracingPolicyNamespaced":
			on := tracingGuards(o, ws)
			if len(on) == 0 {
				return ns + ": " + name, false
			}
			var apps, what []string
			for _, w := range ws {
				for _, g := range Guards {
					if blocks, ok := on[w.Namespace+"/"+guardName(g, w)]; ok {
						t := lower(g.Title)
						if !blocks {
							t += " (only watched)"
						}
						apps, what = append(apps, w.Name), append(what, t)
					}
				}
			}
			slices.Sort(apps)
			slices.Sort(what)
			return few3(slices.Compact(apps)) + " in " + ns + ": " + strings.Join(slices.Compact(what), ", "), true
		case "Server", "MeshTLSAuthentication", "NetworkAuthentication":
			return linkerdRule(o), spaces[ns]
		case "PeerAuthentication":
			if name == strictPolicy {
				return ns + ": calls must be encrypted", spaces[ns]
			}
			return ns + ": " + strings.TrimPrefix(name, plainPrefix) + " can be called from outside the mesh", spaces[ns]
		case "AuthorizationPolicy":
			if byLinkerd(o) {
				return linkerdRule(o), spaces[ns]
			}
			switch name {
			case noCalls:
				return ns + ": calls are refused unless allowed", spaces[ns]
			case insideCalls:
				return ns + ": its own apps can call each other", spaces[ns]
			case metricsCalls:
				return ns + ": metrics can be collected through Istio", spaces[ns]
			case solverCalls:
				return ns + ": your certificates can be renewed through Istio", spaces[ns]
			}
			if x, ok := strings.CutPrefix(name, callsPrefix+"app-"); ok {
				_, x, _ = strings.Cut(x, "-")
				return ns + ": who may call " + x, spaces[ns]
			}
			return ns + ": others may call " + strings.TrimPrefix(name, callsPrefix), spaces[ns]
		case "NetworkPolicy", "CiliumNetworkPolicy":
			switch name {
			case reachPolicy:
				return ns + ": apps can reach Kubernetes, or what runs on your nodes", spaces[ns]
			case sitesPolicy:
				return ns + ": the websites you allowed can be reached", spaces[ns]
			case separatePolicy:
				return ns + ": other namespaces can't connect", spaces[ns]
			case denyPolicy:
				return ns + ": connections are denied by default", spaces[ns]
			case outPolicy:
				return ns + ": apps can reach what they need", spaces[ns]
			case metricsPolicy:
				return ns + ": metrics can be collected", spaces[ns]
			case healthPolicy:
				return ns + ": Kubernetes can see whether apps are healthy", spaces[ns]
			case solverPolicy:
				return ns + ": your certificates can be renewed", spaces[ns]
			case cloudPolicy:
				return ns + ": nobody asks for the cloud's credentials", spaces[ns]
			}
			if x, ok := strings.CutPrefix(name, familyPrefix); ok {
				x = strings.TrimSuffix(strings.TrimSuffix(x, "-in"), "-out")
				return ns + ": the copies of the database " + x + " can reach each other", spaces[ns]
			}
			if x, ok := strings.CutPrefix(name, systemPrefix); ok {
				return ns + ": " + x + " can reach what it needs", true
			}
			if x, ok := strings.CutPrefix(name, appPrefix); ok {
				_, x, _ = strings.Cut(x, "-") // without its kind
				if o.GetKind() == "CiliumNetworkPolicy" {
					return ns + ": " + x + " can reach Kubernetes, your nodes or websites, as far as it needs", spaces[ns]
				}
				return ns + ": " + x + " only has the connections it needs", spaces[ns]
			}
			return ns + ": " + strings.TrimPrefix(name, openPrefix) + " can be reached from outside", spaces[ns]
		}
		title := o.GetAnnotations()["policies.kyverno.io/title"]
		if k := o.GetKind(); k == "GeneratingPolicy" || k == "GlobalNetworkPolicy" || k == "CiliumClusterwideNetworkPolicy" {
			return title, true
		} else if strings.HasPrefix(k, "Staged") {
			return "A network rule that's only tried out", true
		}
		if title == "" {
			title = name
		}
		if k := o.GetKind(); name == waitPolicy || name == guardPolicy { // one of a kind, so its own title says it
		} else if k == lockBindKind {
			title += " (switches on Kubernetes' own copy)"
		} else if k == lockKind {
			title += " (Kubernetes' own copy)"
		}
		if strings.HasSuffix(name, "-debug") {
			title += " (for kubectl debug)"
		} else if strings.HasSuffix(name, "-report") {
			title += " (only reported)"
		}
		return "All apps: " + lower(title), true
	}
}

func lower(s string) string {
	if s == "" {
		return s
	}
	return strings.ToLower(s[:1]) + s[1:]
}

// reviewNetwork looks for rules that undo ours. Kubernetes adds network rules together, so one
// loose rule is enough.
func (c *Cluster) reviewNetwork(ctx context.Context, v *Review, saved map[string]*unstructured.Unstructured) error {
	spaces := spacesWith(saved, separatePolicy, cloudPolicy, denyPolicy)
	if len(spaces) == 0 {
		return nil
	}
	l, err := c.kube.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list network policies: %w", err)
	}
	for _, p := range l.Items {
		k := "NetworkPolicy/" + p.Namespace + "/"
		if saved[k+p.Name] != nil || isGuest(p) {
			continue
		}
		in, cloud := loosens(p)
		in = in && !argoOwn(&p) // we know those, and left them on purpose
		if saved[k+denyPolicy] != nil && letsOut(p) {
			v.add(Broken, p.Namespace+": outgoing connections are denied by default", "The network policy "+p.Name+" allows more of them again. Network policies add up, so ours can't stop it. Delete it, or run the wizard again.")
		}
		if in && saved[k+separatePolicy] != nil {
			v.add(Broken, p.Namespace+": other namespaces can't connect", "The network policy "+p.Name+" lets them in again. Network policies add up, so ours can't stop it. Delete it, or run the wizard again.")
		}
		if hasAppRules(saved, p.Namespace) && len(p.Spec.Ingress) > 0 && !isTemporary(p.Name) {
			v.add(Broken, p.Namespace+": each app only has the connections it needs", "The network policy "+p.Name+" allows more of them. Network policies add up, so ours can't stop it. Delete it, or run the wizard again.")
		}
		if cloud && saved[k+cloudPolicy] != nil {
			v.add(Broken, p.Namespace+": nobody asks for the cloud's credentials", "The network policy "+p.Name+" allows it again. Network policies add up, so ours can't stop it. Delete it, or run the wizard again.")
		}
	}
	return nil
}

// reviewMesh looks for what undoes Istio's rules.
func (c *Cluster) reviewMesh(ctx context.Context, v *Review, saved map[string]*unstructured.Unstructured, m *istio) error {
	encrypted, limited := map[string]bool{}, map[string]bool{}
	for _, o := range saved {
		if o.GetKind() == "PeerAuthentication" && o.GetName() == strictPolicy {
			encrypted[o.GetNamespace()] = true
		}
		if o.GetKind() == "AuthorizationPolicy" && o.GetName() == noCalls {
			limited[o.GetNamespace()] = true
		}
	}
	if m == nil || len(encrypted)+len(limited) == 0 {
		return nil
	}
	both := maps.Clone(encrypted)
	maps.Copy(both, limited)
	for _, ns := range slices.Sorted(maps.Keys(both)) {
		if why := m.out[ns]; why != "" {
			v.add(Broken, ns+": calls must be encrypted", "Istio no longer protects all of its apps. "+why)
		}
	}
	const undo = " Delete it, or run the wizard again."
	if _, err := c.each(ctx, encryptGVR, func(o unstructured.Unstructured) {
		_, some := o.Object["spec"].(map[string]any)["selector"]
		mode := str(o.Object, "spec", "mtls", "mode")
		loose := mode == "PERMISSIVE" || mode == "DISABLE"
		ports, _, _ := unstructured.NestedMap(o.Object, "spec", "portLevelMtls")
		for p := range ports {
			loose = loose || str(ports, p, "mode") != "STRICT"
		}
		// Without a selector, ours is the older one, and Istio uses that.
		if ns := o.GetNamespace(); !ours(&o) && encrypted[ns] && some && loose {
			v.add(Broken, ns+": calls must be encrypted", "The Istio rule "+o.GetName()+" lets some come in without encryption again."+undo)
		}
	}); err != nil {
		return err
	}
	if len(limited) == 0 {
		return nil
	}
	for _, ns := range slices.Sorted(maps.Keys(m.access)) {
		why := " lets more callers in. Istio adds these rules up, so ours can't stop it."
		if ns == "" {
			v.add(Broken, "The whole mesh: calls are refused unless allowed", m.access[ns])
		} else if limited[ns] {
			v.add(Broken, ns+": calls are refused unless allowed", "The Istio rule "+m.accessBy[ns]+why+undo)
		}
	}
	return nil
}

// missesRules reports whether a policy lacks an outgoing connection that the other one allows.
func missesRules(want, have *unstructured.Unstructured) bool {
	a, _, _ := unstructured.NestedSlice(want.Object, "spec", "egress")
	b, _, _ := unstructured.NestedSlice(have.Object, "spec", "egress")
	return slices.ContainsFunc(a, func(x any) bool { return !slices.ContainsFunc(b, func(y any) bool { return same(x, y) }) })
}

// letsOut reports whether a network policy allows connections to anything but its own namespace.
func letsOut(p networkingv1.NetworkPolicy) bool {
	if len(p.Spec.PolicyTypes) > 0 && !slices.Contains(p.Spec.PolicyTypes, networkingv1.PolicyTypeEgress) {
		return false
	}
	return slices.ContainsFunc(p.Spec.Egress, func(r networkingv1.NetworkPolicyEgressRule) bool {
		return len(r.To) == 0 || slices.ContainsFunc(r.To, func(x networkingv1.NetworkPolicyPeer) bool { return x.IPBlock != nil || x.NamespaceSelector != nil })
	})
}

// spacesWith are the namespaces where the setup has a network rule with one of these names.
func spacesWith(saved map[string]*unstructured.Unstructured, names ...string) []string {
	out := map[string]bool{}
	for _, o := range saved {
		if (o.GetKind() == "NetworkPolicy" || o.GetKind() == "CiliumNetworkPolicy") && slices.Contains(names, o.GetName()) {
			out[o.GetNamespace()] = true
		}
	}
	return slices.Sorted(maps.Keys(out))
}

// loosens reports whether a network policy lets other namespaces in, and whether it lets pods
// reach the cloud's credentials.
func loosens(p networkingv1.NetworkPolicy) (in, cloud bool) {
	own := func(s *metav1.LabelSelector) bool {
		return len(s.MatchExpressions) == 0 && s.MatchLabels["kubernetes.io/metadata.name"] == p.Namespace
	}
	for _, r := range p.Spec.Ingress {
		in = in || len(r.From) == 0 || slices.ContainsFunc(r.From, func(x networkingv1.NetworkPolicyPeer) bool {
			return x.IPBlock != nil || (x.NamespaceSelector != nil && !own(x.NamespaceSelector))
		})
	}
	for _, r := range p.Spec.Egress {
		web := len(r.Ports) == 0 || slices.ContainsFunc(r.Ports, func(x networkingv1.NetworkPolicyPort) bool {
			if x.Protocol != nil && *x.Protocol != "TCP" {
				return false
			}
			return x.Port == nil || x.Port.IntVal == 80 || (x.EndPort != nil && x.Port.IntVal <= 80 && *x.EndPort >= 80)
		})
		cloud = cloud || (web && (len(r.To) == 0 || slices.ContainsFunc(r.To, func(x networkingv1.NetworkPolicyPeer) bool {
			return x.IPBlock != nil && (reaches(*x.IPBlock, cloudAddress) || reaches(*x.IPBlock, cloudAddress6))
		})))
	}
	// Rules for a direction only count if the policy covers it.
	covers := func(t networkingv1.PolicyType, byDefault bool) bool {
		return slices.Contains(p.Spec.PolicyTypes, t) || (len(p.Spec.PolicyTypes) == 0 && byDefault)
	}
	return in && covers(networkingv1.PolicyTypeIngress, true), cloud && covers(networkingv1.PolicyTypeEgress, len(p.Spec.Egress) > 0)
}

// reaches tells whether a range lets a connection to this address through.
func reaches(b networkingv1.IPBlock, address string) bool {
	has := func(cidr string) bool {
		n, err := netip.ParsePrefix(cidr)
		return err == nil && n.Contains(netip.MustParseAddr(address))
	}
	return has(b.CIDR) && !slices.ContainsFunc(b.Except, has)
}

var exceptionGVR = schema.GroupVersionResource{Group: "policies.kyverno.io", Version: "v1", Resource: "policyexceptions"}

// exempts lists the policies that one of Kyverno's exceptions is about.
func exempts(o *unstructured.Unstructured) (names []string) {
	refs, _, _ := unstructured.NestedSlice(o.Object, "spec", "policyRefs")
	for _, x := range refs {
		m, _ := x.(map[string]any)
		n, _ := m["name"].(string)
		names = append(names, n)
	}
	return names
}

// exceptions lists Kyverno's exceptions to the wizard's policies, if Kyverno uses exceptions.
func (c *Cluster) exceptions(ctx context.Context) ([]*unstructured.Unstructured, error) {
	if !c.serves(exceptionGVR) {
		return nil, nil
	}
	deps, err := c.kube.AppsV1().Deployments("").List(ctx, metav1.ListOptions{LabelSelector: kyvernoLabels})
	if err != nil {
		return nil, err
	}
	for _, d := range deps.Items {
		for _, x := range d.Spec.Template.Spec.Containers {
			if slices.Contains(x.Args, "--enablePolicyException=false") {
				return nil, nil
			}
		}
	}
	l, err := c.dyn.Resource(exceptionGVR).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list Kyverno's exceptions: %w", err)
	}
	var out []*unstructured.Unstructured
	for i, o := range l.Items {
		// Without either of these, an exception exempts nothing.
		conditions, _, _ := unstructured.NestedSlice(o.Object, "spec", "matchConditions")
		images, _, _ := unstructured.NestedSlice(o.Object, "spec", "images")
		if len(conditions)+len(images) == 0 {
			continue
		}
		end, _, _ := unstructured.NestedString(o.Object, "spec", "expiresAt")
		if at, err := time.Parse(time.RFC3339, end); err == nil && at.Before(time.Now()) {
			continue
		}
		if slices.ContainsFunc(exempts(&l.Items[i]), func(n string) bool { return strings.HasPrefix(n, c.brandPrefix()) }) {
			out = append(out, &l.Items[i])
		}
	}
	return out, nil
}

// exceptionRecord is what a saved setup keeps of an exception.
func exceptionRecord(o *unstructured.Unstructured) map[string]any {
	return map[string]any{"namespace": o.GetNamespace(), "name": o.GetName(), "spec": o.Object["spec"]}
}

// reviewExceptions looks for exceptions of Kyverno that take pods out of our rules, and weren't there when you
// saved. The policy itself looks untouched then.
func (c *Cluster) reviewExceptions(ctx context.Context, v *Review, r *Record, saved map[string]*unstructured.Unstructured) error {
	l, err := c.exceptions(ctx)
	if err != nil {
		return err
	}
	for _, o := range l {
		held := true // Kubernetes itself follows each of these rules, and knows no exceptions of Kyverno
		if slices.ContainsFunc(r.Exceptions, func(x map[string]any) bool { return same(x, exceptionRecord(o)) }) {
			continue
		}
		var names []string
		for _, n := range exempts(o) {
			if saved["ValidatingPolicy//"+n] != nil || saved["ImageValidatingPolicy//"+n] != nil {
				names = append(names, n)
				held = held && saved[lockBindKind+"//"+n] != nil
			}
		}
		if len(names) > 0 && held {
			v.add(Warning, "An exception of Kyverno's has little effect", "The exception "+o.GetName()+" in "+o.GetNamespace()+" is new or changed since you saved. It covers "+strings.Join(names, ", ")+
				", but Kubernetes itself still refuses such pods. If someone needs the exception, make it in the wizard.")
		} else if len(names) > 0 {
			v.add(Broken, "Some pods may not have to follow your rules any more", "The exception "+o.GetName()+" in "+o.GetNamespace()+
				" is new or changed since you saved. It covers "+strings.Join(names, ", ")+". If that's intended, run the wizard again and save.")
		}
	}
	return nil
}

// trialTip says how to see what rules would do that are only being tried out.
func trialTip(n *Network) string {
	const tip = "They refuse nothing yet."
	if n == nil {
		return tip
	}
	if command, at := n.whisker(); command != "" {
		return tip + " To see what they would refuse: " + command + ", then open " + at + "."
	}
	return tip + " Calico's page that shows what they would refuse, Whisker, is off here."
}

// reviewApps finds apps that aren't covered yet, or that are about to have trouble.
func reviewApps(v *Review, p *Plan, ws []Workload, saved, live map[string]*unstructured.Unstructured, broken map[string]bool) {
	byGuard := map[string]Workload{}
	for _, w := range ws {
		for _, g := range Guards {
			byGuard[w.Namespace+"/"+guardName(g, w)] = w
		}
	}
	about := describer(ws)
	told := map[string]bool{}
	keep, was := keptBy(slices.Collect(maps.Values(saved))), map[string]*bool{} // the saved guards, and whether they block
	for _, o := range saved {
		if k := keeperOf(o); k != nil {
			for g, blocks := range k.guards(o, ws) {
				was[g] = &blocks
			}
		}
	}
	once := func(id, level, title, detail string) {
		if !told[id] {
			told[id] = true
			v.add(level, title, detail)
		}
	}
	// This doesn't depend on today's plan, which leaves out a namespace once somebody else adds a rule there.
	for _, w := range ws {
		k := "NetworkPolicy/" + w.Namespace + "/" + appPolicyName(w)
		if host, _, _ := unstructured.NestedBool(w.Pod, "spec", "hostNetwork"); !host && hasAppRules(saved, w.Namespace) && saved[k] == nil {
			once(k, Warning, w.Name+" in "+w.Namespace+" may be cut off from something", "It's new since you saved, so it can't connect to anything yet, and nothing can connect to it. Run the wizard again.")
		}
	}
	for _, o := range p.policies {
		k, ns, name := key(o), o.GetNamespace(), o.GetName()
		was := saved[k]
		w := byGuard[ns+"/"+name]
		app := w.Name + " in " + ns
		opening := strings.HasPrefix(name, openPrefix) && o.GetKind() == "NetworkPolicy"
		switch {
		case broken[k] || strings.HasPrefix(o.GetKind(), "Staged"):
		case was == nil && ns == cmp.Or(p.Choices.Name, brandDefault) && !slices.ContainsFunc(ws, func(w Workload) bool { return w.Namespace == ns }):
			// We made it, for the list of refused images. Nothing runs there without the watcher.
		case strings.HasPrefix(name, linkPrefix):
			if was == nil || !same(o.Object["spec"], was.Object["spec"]) {
				title, _ := about(o)
				once("link "+o.GetAnnotations()[linkNote], Warning, "A connection that you opened doesn't fit any more", title+". One of its sides changed since you saved. Run the wizard again.")
			}
		case was != nil && o.GetKind() == "GlobalNetworkPolicy" && !same(o.Object["spec"], was.Object["spec"]):
			once("calico", Warning, "Calico's rule for the whole cluster doesn't fit any more", "Your namespaces, or what they need, changed since you saved. Run the wizard again.")
		case was != nil && o.GetKind() == "CiliumClusterwideNetworkPolicy" && name != newReach && !same(o.Object["spec"], was.Object["spec"]):
			once("cilium", Warning, "Cilium's rule for the whole cluster doesn't fit any more", "Your namespaces, or what they need, changed since you saved. Run the wizard again.")
		case name == reachPolicy && saved["NetworkPolicy/"+ns+"/"+denyPolicy] != nil && (was == nil || !same(o.Object["spec"], was.Object["spec"])):
			once(k, Warning, "Apps in "+ns+" may be cut off from something", "They need Kubernetes, or something on your nodes, in another way than when the limits were set. Run the wizard again.")
		case name == outPolicy && o.GetKind() == "NetworkPolicy" && (was != nil || live[k] != nil):
			now := was
			if now == nil {
				now = live[k]
			}
			if missesRules(o, now) {
				once(k, Warning, "Apps in "+ns+" may be cut off from something", "What they connect to, or the address of Kubernetes or of name lookups, isn't the same as when the limits were set. Run the wizard again.")
			}
		case was == nil && live[k] != nil: // counted as extra
		case keeperOf(o) == tetragon: // its policies hold many apps, so those are compared below
		case was == nil && o.GetKind() == "KubeArmorPolicy":
			once("app "+app, Warning, app+" isn't limited while it runs", "It's new since you saved. Run the wizard again to cover it.")
		case was == nil && opening:
			if closed(saved, ns) || closed(live, ns) {
				service := strings.TrimPrefix(name, openPrefix)
				once(k, Warning, service+" in "+ns+" may be out of reach", openingWhy(p, ns, service)+" That's new since you saved, so other namespaces are still refused.")
			}
		case was == nil && o.GetKind() == "NetworkPolicy" && (name == metricsPolicy || name == solverPolicy) && closed(saved, ns):
			title, detail := "Metrics from "+ns+" can't be collected", "Something started to collect them since you saved, and it's still refused. Run the wizard again."
			if name == solverPolicy {
				title, detail = "Web certificates in "+ns+" can't be renewed", "Since you saved, cert-manager was set up to prove that your sites are yours. That check is still refused. Run the wizard again."
			}
			once(k, Warning, title, detail)
		case was == nil && o.GetKind() == "NetworkPolicy" && name == healthPolicy && closed(saved, ns):
			once(k, Warning, "Health checks in "+ns+" may fail", "Istio's ambient mode is new since you saved, and changes where they come from. Run the wizard again.")
		case strings.HasPrefix(name, appPrefix) && hasAppRules(saved, ns) && saved["NetworkPolicy/"+ns+"/"+name] != nil && (was == nil || !same(o.Object["spec"], was.Object["spec"])):
			_, x, _ := strings.Cut(strings.TrimPrefix(name, appPrefix), "-")
			once("NetworkPolicy/"+ns+"/"+name, Warning, x+" in "+ns+" may be cut off from something", "It connects to other apps than when you saved, or other apps connect to it. What's new is still refused. Run the wizard again.")
		case was == nil && strings.HasPrefix(name, callsPrefix) && (saved["AuthorizationPolicy/"+ns+"/"+noCalls] != nil || live["AuthorizationPolicy/"+ns+"/"+noCalls] != nil):
			service := strings.TrimPrefix(name, callsPrefix)
			if x, ok := strings.CutPrefix(service, "app-"); ok {
				_, service, _ = strings.Cut(x, "-")
			}
			once(k, Warning, service+" in "+ns+" may be out of reach", "Something new calls it since you saved, and Istio still refuses that. Run the wizard again.")
		case was == nil && (byIstio(o) || byLinkerd(o)):
			once("mesh "+ns, Warning, meshOf(o)+"'s rules for "+ns+" are out of date", "Its apps, or who calls them, changed since you saved. Run the wizard again to cover that.")
		case was != nil && (byIstio(o) || byLinkerd(o)) && !same(o.Object["spec"], was.Object["spec"]):
			once("mesh "+ns, Warning, meshOf(o)+"'s rules for "+ns+" are out of date", "Its apps, or who calls them, changed since you saved. Run the wizard again, so that everyone who needs one can call it.")
		case was == nil && hasAppRules(saved, ns) && strings.HasPrefix(name, appPrefix): // told above
		case was == nil && (o.GetKind() == "NetworkPolicy" || o.GetKind() == "CiliumNetworkPolicy"):
			once("space "+ns, Warning, ns+" has no network limits", "It's new since you saved. Run the wizard again to cover it.")
		case was == nil && !strings.HasSuffix(name, "-report"):
			title, _ := about(o)
			once(k, Warning, "This version of the wizard has another rule", title+". Run it again to turn that on.")
		case was != nil && o.GetKind() == "KubeArmorPolicy":
			want, _, _ := unstructured.NestedFieldNoCopy(o.Object, "spec", "selector")
			have, _, _ := unstructured.NestedFieldNoCopy(was.Object, "spec", "selector")
			if !same(want, have) {
				once("app "+app, Broken, app+" isn't limited while it runs", "Its labels changed, so KubeArmor no longer recognises it. Run the wizard again.")
			}
		case was != nil && opening && !same(o.Object["spec"], was.Object["spec"]):
			service := strings.TrimPrefix(name, openPrefix)
			once(k, Warning, service+" in "+ns+" is used differently now", "Its ports, or who connects to it, changed since you saved. Run the wizard again, so that everyone who needs it can connect.")
		}
	}

	names := false
	for _, l := range p.Choices.Sites {
		names = names || slices.ContainsFunc(l, func(s string) bool { _, _, ok := siteAddress(s); return !ok })
	}
	if names && p.ByNameWhy != "" {
		v.add(Broken, "Your apps can't reach the websites you allowed by name", p.ByNameWhy+" Fix that, or run the wizard again and choose another way.")
	}
	for _, x := range p.Network {
		for _, l := range x.Lost {
			if p.ByNameWhy == "" { // otherwise we just said it for all of them
				v.add(Broken, "An app can't reach "+l.Site+", which you allowed", l.For+": "+l.Why)
			}
		}
	}
	for i, res := range p.Results {
		var why []string
		for _, f := range res.Findings {
			o := saved["ValidatingPolicy//"+policyPrefix+f.Rule]
			if o == nil {
				o = saved["ImageValidatingPolicy//"+policyPrefix+f.Rule]
			}
			if o == nil || !blocks(o) || slices.Contains(excluded(o), res.Namespace) || f.From != "" { // it may still start
				continue
			}
			if f.Detail != "" {
				why = append(why, strings.TrimSuffix(f.Detail, "."))
				continue
			}
			at := slices.IndexFunc(p.Rules, func(r Rule) bool { return r.ID == f.Rule })
			why = append(why, "it breaks the rule \""+p.Rules[at].Title+"\"")
		}
		if len(why) > 0 {
			more := ""
			if t := nodeToolOf(ws[i]); t != nil {
				more = " DiamondKube knows " + t.name + ". Run the wizard again to give it the exception it needs."
			}
			v.add(Warning, res.Name+" in "+res.Namespace+" can't restart", "It would be refused: "+strings.Join(why, "; ")+"."+more)
		}
		for _, g := range res.Runtime {
			at := slices.IndexFunc(Guards, func(x Guard) bool { return x.ID == g.Guard })
			if keep == tetragon && was[res.Namespace+"/"+guardName(Guards[at], ws[i])] == nil {
				once("app "+res.Name+" in "+res.Namespace, Warning, res.Name+" in "+res.Namespace+" isn't limited while it runs", "It's new since you saved, or its labels changed. Run the wizard again to cover it.")
			}
			if g.Mode != RuntimeWatch || p.Choices.Runtime != RuntimeBlock {
				continue
			}
			if b := was[res.Namespace+"/"+guardName(Guards[at], ws[i])]; b != nil && *b {
				v.add(Warning, res.Name+" in "+res.Namespace+" may need something you block", g.Why+" The limit \""+Guards[at].Title+"\" would stop that.")
			}
		}
	}

	for _, s := range p.System {
		if !s.On && slices.Contains(p.Choices.System, s.Namespace) {
			v.add(Warning, "Something new in "+s.Namespace+" may be cut off", s.Why+" Its rules are from before that. Run the wizard again.")
		}
	}

	if p.Choices.Strictness != Progressive {
		return
	}
	ready := map[string][]string{}
	for _, r := range p.Rules {
		for _, kind := range []string{"ValidatingPolicy", "ImageValidatingPolicy"} {
			o := saved[kind+"//"+policyPrefix+r.ID+"-report"]
			if o == nil {
				continue
			}
			for _, ns := range excluded(o) { // for a report, the list says where it applies
				uses, breaks := false, false
				for _, res := range p.Results {
					if res.Namespace == ns {
						uses = true
						breaks = breaks || slices.ContainsFunc(res.Findings, func(f Finding) bool { return f.Rule == r.ID })
					}
				}
				if uses && !breaks && !slices.Contains(p.Choices.AuditNamespaces, ns) {
					ready[ns] = append(ready[ns], "\""+r.Title+"\"")
				}
			}
		}
	}
	for _, ns := range slices.Sorted(maps.Keys(ready)) {
		v.add(Tip, "You can be stricter in "+ns, "Its apps now follow "+strings.Join(ready[ns], ", ")+". Run the wizard again to block what breaks that.")
	}
}

// openingWhy finds the reason that a plan gives for opening a service.
func openingWhy(p *Plan, ns, service string) string {
	for _, n := range p.Network {
		for _, o := range n.Open {
			if n.Namespace == ns && o.Service == service {
				return o.Why
			}
		}
	}
	return ""
}

// blocks tells whether one of Kyverno's policies refuses, and doesn't only report.
func blocks(o *unstructured.Unstructured) bool {
	a, _, _ := unstructured.NestedStringSlice(o.Object, "spec", "validationActions")
	return slices.Contains(a, "Deny")
}

// plain turns any value into what JSON would give, so that numbers compare equal.
func plain(v any) any {
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	_ = json.Unmarshal(b, &out)
	return out
}

// same compares two objects by what they say. The cluster and a file write numbers differently.
func same(a, b any) bool { return reflect.DeepEqual(plain(a), plain(b)) }

// diff lists what changed between two values, in words.
func diff(path string, want, have any) []string {
	want, have = plain(want), plain(have)
	if reflect.DeepEqual(want, have) {
		return nil
	}
	text := func(v any) []rune {
		var b strings.Builder
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false) // rules are full of && and >
		_ = e.Encode(v)
		return []rune(strings.TrimSpace(b.String()))
	}
	// cut shows up to 100 characters, starting at from.
	cut := func(s []rune, from int) string {
		out, end := string(s[from:min(len(s), from+100)]), ""
		if from > 0 {
			out = "…" + out
		}
		if len(s) > from+100 {
			end = "…"
		}
		return out + end
	}
	show := func(v any) string { return cut(text(v), 0) }
	if a, ok := want.(map[string]any); ok {
		if b, ok := have.(map[string]any); ok {
			keys := map[string]bool{}
			for k := range a {
				keys[k] = true
			}
			for k := range b {
				keys[k] = true
			}
			var out []string
			for _, k := range slices.Sorted(maps.Keys(keys)) {
				x, had := a[k]
				y, has := b[k]
				switch {
				case !had:
					out = append(out, path+"."+k+" was added: "+show(y))
				case !has:
					out = append(out, path+"."+k+" was removed: "+show(x))
				default:
					out = append(out, diff(path+"."+k, x, y)...)
				}
			}
			return out
		}
	}
	a, ok1 := want.([]any)
	b, ok2 := have.([]any)
	if ok1 && ok2 && len(a) == len(b) {
		var out []string
		for i := range a {
			out = append(out, diff(fmt.Sprintf("%s[%d]", path, i), a[i], b[i])...)
		}
		return out
	}
	// Long values differ somewhere inside, so start just before that.
	x, y, from := text(want), text(have), 0
	if len(x) > 100 || len(y) > 100 {
		for from < len(x) && from < len(y) && x[from] == y[from] {
			from++
		}
		from = max(0, from-30)
	}
	return []string{path + " was " + cut(x, from) + " and is now " + cut(y, from)}
}

func few(s []string) string {
	if len(s) > 3 {
		return strings.Join(s[:3], "; ") + fmt.Sprintf("; and %d more.", len(s)-3)
	}
	return strings.Join(s, "; ") + "."
}

// PutBack restores the saved policies that a review found missing or changed, and nothing else.
func (c *Cluster) PutBack(ctx context.Context, v *Review, say func(string)) error {
	return c.WithMutationOperation(ctx, "put-back", func(m *Mutation) error { return m.PutBack(ctx, v, say) })
}

// putBack repairs policies and waits for readiness while the caller holds both mutation guards.
func (c *Cluster) putBack(ctx context.Context, v *Review, say func(string)) error {
	var done []*unstructured.Unstructured
	for _, x := range v.Notices {
		if x.policy == nil {
			continue
		}
		if err := c.put(ctx, x.policy); err != nil {
			return fmt.Errorf("put back %s: %w", x.policy.GetName(), err)
		}
		say("Put back " + nameOf(x.policy))
		done = append(done, x.policy)
	}
	if err := c.waitReady(ctx, done); err != nil {
		return err
	}
	if keptBy(done) == kubeArmor {
		time.Sleep(5 * time.Second) // KubeArmor doesn't say when it has loaded a policy
	}
	return c.waitKept(ctx, done)
}

// ReviewProofs runs every test attack and adds the ones that got through.
func (c *Cluster) ReviewProofs(ctx context.Context, v *Review, say func(string)) (stopped, tested int, err error) {
	for _, x := range []struct {
		what string
		f    func(context.Context) ([]Proof, error)
	}{{"Asking the cluster to start unsafe pods…", c.Prove}, {"Attacking the running apps…", c.ProveRuntime}, {"Trying connections…", c.ProveConnections}} {
		say(x.what)
		ps, err := x.f(ctx)
		if err != nil {
			return stopped, tested, err
		}
		for _, p := range ps {
			title := p.Name
			if p.App != "" {
				title += " (" + p.App + " in " + p.Namespace + ")"
			} else if p.Namespace != "" {
				title += " (" + p.Namespace + ")"
			}
			switch p.Outcome {
			case "blocked", "blocked-by-other":
				stopped++
				tested++
			case "allowed":
				tested++
				level := Broken
				if p.Rule == "no-shell" {
					level = Warning // often not possible, and then it never was
				}
				v.add(level, "This attack wasn't stopped: "+title, p.Detail)
			case "invalid":
				v.add(Unsure, "This attack couldn't be tested: "+title, p.Detail)
			}
		}
	}
	return stopped, tested, nil
}

// Restorable returns how many findings can be solved by putting a saved policy back.
func (v *Review) Restorable() int {
	n := 0
	for _, x := range v.Notices {
		if x.policy != nil {
			n++
		}
	}
	return n
}

// Text writes the review for a terminal, worst first.
func (v *Review) Text(cluster string) string {
	var b strings.Builder
	// Names and values come from the cluster, so keep control characters out of the terminal.
	clean := func(s string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, s)
	}
	for _, x := range []struct{ level, title string }{
		{Broken, "NOT PROTECTED: these no longer hold"}, {Unsure, "COULDN'T CHECK"}, {Warning, "TAKE NOTE"}, {Tip, "TIPS"},
	} {
		if v.Count(x.level) == 0 {
			continue
		}
		fmt.Fprintln(&b, x.title)
		for _, n := range v.Notices {
			if n.Level == x.level {
				fmt.Fprintf(&b, "  - %s\n      %s\n", clean(n.Title), clean(n.Detail))
			}
		}
		fmt.Fprintln(&b)
	}
	switch n := v.Count(Broken); {
	case n == 1:
		fmt.Fprintf(&b, "1 protection you chose is not working on %s.\n", clean(cluster))
	case n > 1:
		fmt.Fprintf(&b, "%d protections you chose are not working on %s.\n", n, clean(cluster))
	case v.Count(Unsure) > 0:
		fmt.Fprintf(&b, "Not everything could be checked on %s.\n", clean(cluster))
	default:
		fmt.Fprintf(&b, "Still protected: %s matches your saved setup (%d policies).\n", clean(cluster), v.Checked)
	}
	if v.Restorable() > 0 {
		fmt.Fprintln(&b, "To put the saved policies back: diamondkube check -restore")
	}
	return b.String()
}
