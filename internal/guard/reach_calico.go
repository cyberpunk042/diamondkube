package guard

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
)

// Calico reads its rules in order, and the first one that fits decides. Rules are in policies, policies in tiers, and
// each has an order. A rule can allow, deny, or pass a connection on to the next tier. If a tier has a policy about an
// app and none of its rules fit, the tier's default decides, which is usually to deny. Kubernetes' own rules are in
// the tier "default" at order 1000.

const kubernetesOrder = 1000

// calicoRules are all rules that a cluster with Calico follows.
type calicoRules struct {
	kube     *netRules
	tiers    []calicoTier
	sets     []calicoSet
	accounts map[string]labels.Set // labels of the accounts in Kubernetes
	known    applied[*calicoPolicy]
	seen     map[*podNet]labels.Set // what labelsOf found, by app
}

// calicoTier is a group of policies that has its turn as a whole.
type calicoTier struct {
	name     string
	order    float64
	last     verdict // what happens if no rule fits: no, or maybe for "go on"
	policies []*calicoPolicy
}

// calicoPolicy is one policy. Without a namespace it's for the whole cluster.
type calicoPolicy struct {
	name, ns string
	order    float64
	about    selector
	tier     int
	in, out  bool
	spec     map[string]any
	parsed   map[[2]string]selector // the selectors in its rules
}

// calicoSet is a named list of addresses.
type calicoSet struct {
	labels labels.Set
	nets   []string
}

// readCalico reads Calico's rules. It returns nil if there are none.
func (c *Cluster) readCalico(ctx context.Context, kube *netRules) (*calicoRules, error) {
	r := &calicoRules{kube: kube, accounts: map[string]labels.Set{}, known: applied[*calicoPolicy]{}, seen: map[*podNet]labels.Set{}}
	tiers := map[string]*calicoTier{"default": {name: "default", order: 1e6}}
	list := func(resource string, f func(unstructured.Unstructured)) error {
		gvr, ok := c.calicoReads(resource)
		if !ok {
			return nil
		}
		_, err := c.each(ctx, gvr, f)
		return err
	}
	if err := list("tiers", func(o unstructured.Unstructured) {
		t := &calicoTier{name: o.GetName(), order: orderOf(part(o.Object, "spec"))}
		if str(o.Object, "spec", "defaultAction") == "Pass" {
			t.last = maybe
		}
		tiers[t.name] = t
	}); err != nil {
		return nil, err
	}
	found := false
	for _, resource := range []string{calicoGVR.Resource, networkGVR.Resource} {
		if err := list(resource, func(o unstructured.Unstructured) {
			spec := part(o.Object, "spec")
			// The copies of Kubernetes' own rules count once. The other two kinds are for nodes only.
			if strings.HasPrefix(o.GetName(), "knp.") || part(spec, "nodeSelector") != nil || spec["doNotTrack"] == true || spec["preDNAT"] == true {
				return
			}
			found = found || !calicoOwn(o)
			tier := cmp.Or(str(spec, "tier"), "default")
			if tiers[tier] == nil { // someone removed it, or we can't see it
				tiers[tier] = &calicoTier{name: tier, order: math.Inf(1)}
			}
			tiers[tier].policies = append(tiers[tier].policies, newCalicoPolicy(o.GetNamespace(), o.GetName(), spec))
		}); err != nil {
			return nil, err
		}
	}
	if !found {
		return nil, nil
	}
	for _, resource := range []string{"globalnetworksets", "networksets"} {
		if err := list(resource, func(o unstructured.Unstructured) {
			l := labels.Set{}
			for k, v := range o.GetLabels() {
				l[k] = v
			}
			if ns := o.GetNamespace(); ns != "" {
				l["projectcalico.org/namespace"] = ns
			}
			r.sets = append(r.sets, calicoSet{l, strs(o.Object, "spec", "nets")})
		}); err != nil {
			return nil, err
		}
	}
	sas, err := c.kube.CoreV1().ServiceAccounts("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list service accounts: %w", err)
	}
	for _, s := range sas.Items {
		r.accounts[s.Namespace+"/"+s.Name] = s.Labels
	}
	for _, t := range tiers {
		r.add(t)
	}
	r.sort()
	return r, nil
}

// add puts in a tier.
func (r *calicoRules) add(t *calicoTier) {
	slices.SortStableFunc(t.policies, func(a, b *calicoPolicy) int {
		return cmp.Or(cmp.Compare(a.order, b.order), cmp.Compare(a.name, b.name))
	})
	r.tiers = append(r.tiers, *t)
}

// sort puts the tiers in their order. Then each policy knows its tier.
func (r *calicoRules) sort() {
	slices.SortFunc(r.tiers, func(a, b calicoTier) int { return cmp.Or(cmp.Compare(a.order, b.order), cmp.Compare(a.name, b.name)) })
	for i, t := range r.tiers {
		for _, p := range t.policies {
			p.tier = i
		}
	}
}

// orderOf reads the order of a tier or policy. Without one, it comes last.
func orderOf(spec map[string]any) float64 {
	if n, ok := number(spec["order"]); ok {
		return n
	}
	return math.Inf(1)
}

// newCalicoPolicy reads one policy.
func newCalicoPolicy(ns, name string, spec map[string]any) *calicoPolicy {
	p := &calicoPolicy{name: name, ns: ns, order: orderOf(spec), spec: spec, parsed: map[[2]string]selector{}}
	types := strs(spec, "types")
	p.out = slices.Contains(types, "Egress") || len(types) == 0 && spec["egress"] != nil
	p.in = slices.Contains(types, "Ingress") || len(types) == 0 && (spec["ingress"] != nil || !p.out)
	about := []selector{p.selector("", str(spec, "selector")), p.selector(spacePrefix, str(spec, "namespaceSelector")), p.selector(accountPrefix, str(spec, "serviceAccountSelector"))}
	p.about = func(l labels.Set) verdict {
		if ns != "" && l["projectcalico.org/namespace"] != ns {
			return no
		}
		return min(about[0](l), about[1](l), about[2](l))
	}
	return p
}

// selector reads one, and remembers it.
func (p *calicoPolicy) selector(prefix, text string) selector {
	k := [2]string{prefix, text}
	if p.parsed[k] == nil {
		p.parsed[k] = parseSelector(text, prefix)
	}
	return p.parsed[k]
}

const (
	spacePrefix   = "pcns."
	accountPrefix = "pcsa."
)

// labelsOf is what Calico's selectors see of an app: its labels, and those of its namespace and account.
func (r *calicoRules) labelsOf(x *podNet) labels.Set {
	if l := r.seen[x]; l != nil {
		return l
	}
	l := labels.Set{}
	for k, v := range x.labels {
		l[k] = v
	}
	if x.ns == "" {
		return l
	}
	for k, v := range r.kube.ns[x.ns] {
		l[spacePrefix+k] = v
	}
	for k, v := range r.accounts[x.ns+"/"+x.account] {
		l[accountPrefix+k] = v
	}
	l["projectcalico.org/namespace"], l["projectcalico.org/orchestrator"], l["projectcalico.org/serviceaccount"] = x.ns, "k8s", x.account
	l[spacePrefix+"projectcalico.org/name"], l[accountPrefix+"projectcalico.org/name"] = x.ns, x.account
	r.seen[x] = l
	return l
}

func (r *calicoRules) out(from, to *podNet, w wire) verdict { return r.judge(from, to, w, true) }
func (r *calicoRules) in(from, to *podNet, w wire) verdict  { return r.judge(to, from, w, false) }

// judge asks the tiers about a connection of one app, in one direction. other is the other side.
func (r *calicoRules) judge(x, other *podNet, w wire, out bool) verdict {
	if x.host || !out && other.host {
		return yes
	}
	mine := r.of(x, out)
	limited, allowed := r.kube.limits(x, other, w, out)
	// From the last tier to the first one, so that "go on" is already known.
	next := yes
	for i := len(r.tiers) - 1; i >= 0; i-- {
		t := &r.tiers[i]
		here := t.last // what happens at the end of this tier
		if here == maybe {
			here = next
		}
		result, applies := here, false
		kube := t.name == "default" && limited
		step := func() { // Kubernetes' own rules only allow
			if kube {
				kube, applies = false, true
				result = decide(says(allowed), yes, result)
			}
		}
		for ; len(mine) > 0 && mine[len(mine)-1].tier == i; mine = mine[:len(mine)-1] {
			p := mine[len(mine)-1]
			if p.order < kubernetesOrder {
				step()
			}
			applies = true
			result = decide(p.about(r.labelsOf(x)), r.policy(p, other, x, w, out, next, result), result)
		}
		step()
		if applies {
			next = result
		}
	}
	return next
}

// policy reads the rules of one, the last one first. after is what happens if none fits.
func (r *calicoRules) policy(p *calicoPolicy, other, x *podNet, w wire, out bool, next, after verdict) verdict {
	l := parts(p.spec, map[bool]string{true: "egress", false: "ingress"}[out])
	for i := len(l) - 1; i >= 0; i-- {
		then := after // Log does nothing
		switch str(l[i], "action") {
		case "Allow":
			then = yes
		case "Deny":
			then = no
		case "Pass":
			then = next
		}
		after = decide(r.fits(p, l[i], other, x, w, out), then, after)
	}
	return after
}

// fits tells whether a rule is about this connection.
func (r *calicoRules) fits(p *calicoPolicy, rule map[string]any, other, x *podNet, w wire, out bool) verdict {
	number := map[corev1.Protocol]string{corev1.ProtocolTCP: "6", corev1.ProtocolUDP: "17", corev1.ProtocolSCTP: "132"}[w.protocol]
	same := func(v any) bool {
		s := fmt.Sprint(v)
		return strings.EqualFold(s, string(w.protocol)) || s == number
	}
	if v := rule["protocol"]; v != nil && !same(v) {
		return no
	}
	if v := rule["notProtocol"]; v != nil && same(v) {
		return no
	}
	source, destination := part(rule, "source"), part(rule, "destination")
	from, to := other, x
	if out {
		from, to = x, other
	}
	v := min(r.side(p, source, from), r.side(p, destination, to))
	if l, ok := destination["ports"].([]any); ok && len(l) > 0 {
		v = min(v, says(hasPort(l, to, w)))
	}
	if l, ok := destination["notPorts"].([]any); ok {
		v = min(v, says(!hasPort(l, to, w)))
	}
	if source["ports"] != nil || source["notPorts"] != nil || rule["http"] != nil {
		v = min(v, maybe)
	}
	return v
}

// side tells whether a rule means the app on one side of a connection.
func (r *calicoRules) side(p *calicoPolicy, e map[string]any, x *podNet) verdict {
	if len(e) == 0 {
		return yes
	}
	v := yes
	own, spaces, notThese, account := str(e, "selector"), str(e, "namespaceSelector"), str(e, "notSelector"), part(e, "serviceAccounts")
	if own+spaces+notThese != "" || account != nil {
		names := strs(account, "names")
		check := func(l labels.Set, pod bool) verdict {
			if p.ns != "" && spaces == "" && l["projectcalico.org/namespace"] != p.ns {
				return no
			}
			v := p.selector("", own)(l)
			switch {
			case strings.TrimSpace(spaces) == "all()":
				v = min(v, says(l["projectcalico.org/namespace"] != ""))
			case spaces != "":
				v = min(v, p.selector(spacePrefix, spaces)(l))
			}
			if account != nil {
				v = min(v, says(pod && (len(names) == 0 || slices.Contains(names, x.account))), p.selector(accountPrefix, str(account, "selector"))(l))
			}
			if notThese != "" {
				v = min(v, p.selector("", notThese)(l).not())
			}
			return v
		}
		v = no
		if x.ns != "" && !x.host {
			v = check(r.labelsOf(x), true)
		} else if own == "" && spaces == "" && account == nil { // only "not these", and this is none of them
			v = says(p.ns == "")
		}
		v = max(v, anyOf(r.sets, func(s calicoSet) verdict {
			return min(says(slices.ContainsFunc(s.nets, x.inRange)), check(s.labels, false))
		}))
	}
	if l := strs(e, "nets"); len(l) > 0 {
		v = min(v, says(slices.ContainsFunc(l, x.inRange)))
	}
	v = min(v, says(!slices.ContainsFunc(strs(e, "notNets"), x.inRange)))
	if len(strs(e, "domains")) > 0 {
		v = min(v, map[bool]verdict{true: maybe, false: no}[x.ns == ""])
	}
	if e["services"] != nil {
		v = min(v, maybe)
	}
	return v
}

// hasPort tells whether a list of numbers, ranges and names has a port.
func hasPort(l []any, to *podNet, w wire) bool {
	return slices.ContainsFunc(l, func(v any) bool {
		if n, ok := number(v); ok {
			return int32(n) == w.port
		}
		from, till, isRange := strings.Cut(fmt.Sprint(v), ":")
		a, err := strconv.Atoi(from)
		if b, err2 := strconv.Atoi(till); isRange && err == nil && err2 == nil {
			return int32(a) <= w.port && w.port <= int32(b)
		}
		return to.calls(fmt.Sprint(v), w)
	})
}

// of finds the policies about an app.
func (r *calicoRules) of(x *podNet, out bool) []*calicoPolicy {
	if l, ok := r.known[side{x, out}]; ok && x.id != "" {
		return l
	}
	var all []*calicoPolicy
	for _, t := range r.tiers {
		all = append(all, t.policies...)
	}
	l := r.labelsOf(x)
	return r.known.about(x, out, all, func(p *calicoPolicy) bool { return (out && p.out || !out && p.in) && p.about(l) != no })
}

// ports are the ones that rules about an app mention, Kubernetes' own included.
func (r *calicoRules) ports(x *podNet, out bool) []wire {
	l := r.kube.ports(x, out)
	for _, p := range r.of(x, out) {
		for _, rule := range parts(p.spec, map[bool]string{true: "egress", false: "ingress"}[out]) {
			ports, _ := part(rule, "destination")["ports"].([]any)
			for _, v := range ports {
				for _, end := range strings.Split(fmt.Sprint(v), ":") {
					if n, ok := number(end); ok {
						l = append(l, wire{protocolOf(fmt.Sprint(rule["protocol"])), int32(n)})
					}
				}
			}
		}
	}
	return l
}

// outside tells whether a rule lets an app connect to some addresses on the internet.
func (r *calicoRules) outside(from *podNet) bool {
	return r.kube.outside(from) || slices.ContainsFunc(r.of(from, true), func(p *calicoPolicy) bool {
		return slices.ContainsFunc(parts(p.spec, "egress"), func(rule map[string]any) bool {
			to := part(rule, "destination")
			return str(rule, "action") == "Allow" && (len(strs(to, "domains")) > 0 || slices.ContainsFunc(strs(to, "nets"), isPublic))
		})
	})
}

// protocolOf reads a protocol's name or number. Without one it's TCP.
func protocolOf(s string) corev1.Protocol {
	switch strings.ToUpper(s) {
	case "UDP", "17":
		return corev1.ProtocolUDP
	case "SCTP", "132":
		return corev1.ProtocolSCTP
	}
	return corev1.ProtocolTCP
}
