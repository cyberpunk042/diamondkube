package guard

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Cilium adds up all rules about an app, its own and Kubernetes'. One that denies always wins. Otherwise, as soon as
// some rule is about an app, only what a rule allows gets through. A range of addresses means the outside, never pods.

const (
	ciliumOwnSpace = "io.kubernetes.pod.namespace"
	ciliumSpaces   = "io.cilium.k8s.namespace.labels."
	ciliumAccount  = "io.cilium.k8s.policy.serviceaccount"
	ciliumName     = "io.cilium.k8s.policy.cluster"
)

// ciliumRules are all rules that a cluster with Cilium follows.
type ciliumRules struct {
	kube   *netRules
	list   []ciliumRule
	always bool // an app that no rule is about may do nothing
	known  applied[ciliumRule]
	seen   map[*podNet]labels.Set // what labelsOf found, by app
	parsed map[uintptr]*ciliumSelector
}

// ciliumRule is one of Cilium's own. Without a namespace it's for the whole cluster.
type ciliumRule struct {
	ns   string
	spec map[string]any
}

// readCiliumRules reads Cilium's own rules.
func (c *Cluster) readCiliumRules(ctx context.Context, kube *netRules, x *cilium) (*ciliumRules, error) {
	r := &ciliumRules{kube: kube, always: x.always, known: applied[ciliumRule]{}, seen: map[*podNet]labels.Set{}}
	for _, gvr := range []schema.GroupVersionResource{ciliumGVR, ciliumWideGVR} {
		if _, err := c.each(ctx, gvr, func(o unstructured.Unstructured) { r.add(o) }); err != nil {
			return nil, err
		}
	}
	return r, nil
}

// add takes in one object. It can hold several rules.
func (r *ciliumRules) add(o unstructured.Unstructured) {
	for _, spec := range append(parts(o.Object, "specs"), part(o.Object, "spec")) {
		if spec != nil && spec["nodeSelector"] == nil {
			r.list = append(r.list, ciliumRule{o.GetNamespace(), spec})
		}
	}
}

// labelsOf is what Cilium's selectors see of an app.
func (r *ciliumRules) labelsOf(x *podNet) labels.Set {
	if l := r.seen[x]; l != nil {
		return l
	}
	l := labels.Set{ciliumOwnSpace: x.ns, ciliumAccount: x.account}
	r.seen[x] = l
	for k, v := range x.labels {
		l[k] = v
	}
	for k, v := range r.kube.ns[x.ns] {
		l[ciliumSpaces+k] = v
	}
	return l
}

// ciliumSelector is a selector, read once, because every pair of apps asks for it again.
type ciliumSelector struct {
	labels                   labels.Selector
	unknown, named, reserved bool // it has a label that we don't know, names a namespace, or means no ordinary pod
}

// selector reads one, and remembers it by where it is. The rules stay in memory, so that place stays its own.
func (r *ciliumRules) selector(m map[string]any) *ciliumSelector {
	at := reflect.ValueOf(m).Pointer()
	s := r.parsed[at]
	if s == nil {
		if r.parsed == nil {
			r.parsed = map[uintptr]*ciliumSelector{}
		}
		s = readCiliumSelector(m)
		r.parsed[at] = s
	}
	return s
}

// readCiliumSelector takes off the prefixes that Cilium allows before a label, and notes what we can't judge.
func readCiliumSelector(m map[string]any) *ciliumSelector {
	var s metav1.LabelSelector
	if runtime.DefaultUnstructuredConverter.FromUnstructured(m, &s) != nil {
		return &ciliumSelector{unknown: true}
	}
	out := &ciliumSelector{}
	key := func(k string) string {
		for _, p := range []string{"k8s:", "any:", "k8s."} {
			k = strings.TrimPrefix(k, p)
		}
		out.reserved = out.reserved || strings.HasPrefix(k, "reserved")
		out.unknown = out.unknown || out.reserved || strings.Contains(k, ":")
		out.named = out.named || k == ciliumOwnSpace || strings.HasPrefix(k, ciliumSpaces)
		return k
	}
	l := map[string]string{}
	for k, v := range s.MatchLabels {
		if k = key(k); k != ciliumName { // we only know this cluster
			l[k] = v
		}
	}
	var es []metav1.LabelSelectorRequirement
	for _, e := range s.MatchExpressions {
		if e.Key = key(e.Key); e.Key != ciliumName {
			es = append(es, e)
		}
	}
	var err error
	if out.labels, err = metav1.LabelSelectorAsSelector(&metav1.LabelSelector{MatchLabels: l, MatchExpressions: es}); err != nil {
		out.labels = labels.Nothing()
	}
	return out
}

// picks tells whether a selector fits an app. ns is the rule's own namespace, which counts unless the selector names one.
func (r *ciliumRules) picks(m map[string]any, ns string, x *podNet) verdict {
	s := r.selector(m)
	switch {
	case s.reserved && x.ns != "" && !x.host: // that's never an ordinary pod
		return no
	case s.unknown:
		return maybe
	case x.ns == "" || x.host || !s.named && ns != "" && ns != x.ns:
		return no
	}
	return says(s.labels.Matches(r.labelsOf(x)))
}

// of finds Cilium's own rules about an app.
func (r *ciliumRules) of(x *podNet, out bool) []ciliumRule {
	return r.known.about(x, out, r.list, func(c ciliumRule) bool {
		way := direction(out)
		if c.spec[way] == nil && c.spec[way+"Deny"] == nil || c.ns != "" && c.ns != x.ns {
			return false
		}
		return r.picks(part(c.spec, "endpointSelector"), c.ns, x) != no
	})
}

// direction is how Cilium's rules name it.
func direction(out bool) string {
	if out {
		return "egress"
	}
	return "ingress"
}

func (r *ciliumRules) out(from, to *podNet, w wire) verdict { return r.judge(from, to, w, true) }
func (r *ciliumRules) in(from, to *podNet, w wire) verdict  { return r.judge(to, from, w, false) }

// judge adds up the rules about one app's connection, in one direction. other is the other side.
func (r *ciliumRules) judge(x, other *podNet, w wire, out bool) verdict {
	if x.host || !out && other.host {
		return yes
	}
	way := direction(out)
	limited, ok := r.kube.limits(x, other, w, out)
	allowed, refused, closed := says(ok), no, says(limited || r.always)
	for _, c := range r.of(x, out) {
		sure := r.picks(part(c.spec, "endpointSelector"), c.ns, x)
		if open, set := part(c.spec, "enableDefaultDeny")[way].(bool); !set || open {
			closed = max(closed, sure)
		}
		fits := func(rule map[string]any) verdict { return min(sure, r.fits(c, rule, x, other, w, out)) }
		allowed, refused = max(allowed, anyOf(parts(c.spec, way), fits)), max(refused, anyOf(parts(c.spec, way+"Deny"), fits))
	}
	return min(refused.not(), max(allowed, closed.not()))
}

// fits tells whether a rule is about this connection.
func (r *ciliumRules) fits(c ciliumRule, rule map[string]any, x, other *podNet, w wire, out bool) verdict {
	to, start := x, "from"
	if out {
		to, start = other, "to"
	}
	ports := yes
	if l := parts(rule, "toPorts"); rule["toPorts"] != nil {
		ports = anyOf(l, func(p map[string]any) verdict { return ciliumHas(p, to, w) })
	} else if rule["icmps"] != nil {
		return no
	}
	if ports == no {
		return no
	}
	who, limited := no, false
	see := func(field string, f func(any) verdict) {
		if v, set := rule[start+field]; set {
			limited = true
			l, _ := v.([]any)
			who = max(who, anyOf(l, f))
		}
	}
	see("Endpoints", func(v any) verdict { m, _ := v.(map[string]any); return r.picks(m, c.ns, other) })
	see("Entities", func(v any) verdict { return entity(fmt.Sprint(v), other) })
	// Nodes and pods have an identity. A range only means those without one.
	outside := func(cidr string) verdict {
		return says((other.ns == "" || other.host && !r.kube.noNodes || !other.host && !r.kube.noPods) && other.inRange(cidr))
	}
	see("CIDR", func(v any) verdict { return outside(fmt.Sprint(v)) })
	see("CIDRSet", func(v any) verdict {
		m, _ := v.(map[string]any)
		if str(m, "cidr") == "" { // a group of ranges, kept elsewhere
			return map[bool]verdict{true: maybe, false: no}[other.ns == ""]
		}
		return min(outside(str(m, "cidr")), says(!slices.ContainsFunc(strs(m, "except"), other.inRange)))
	})
	unsure := map[bool]verdict{true: maybe, false: no}
	see("FQDNs", func(any) verdict { return unsure[other.ns == ""] })
	see("Groups", func(any) verdict { return unsure[other.ns == ""] })
	see("Services", func(any) verdict { return maybe })
	see("Nodes", func(any) verdict { return unsure[other.host] })
	if !limited { // a rule without anything is about nobody
		who = says(rule["toPorts"] != nil)
	}
	return min(ports, who)
}

// entity tells whether one of Cilium's words for a group means this app.
func entity(word string, x *podNet) verdict {
	switch word {
	case "all":
		return yes
	case "cluster":
		return says(x.ns != "")
	case "world", "world-ipv4":
		return says(x.ns == "")
	case "host", "remote-node":
		if x.host {
			return maybe // it depends on where both run
		}
	case "kube-apiserver", "ingress", "unmanaged", "cluster-mesh":
		if x.host || word == "cluster-mesh" {
			return maybe
		}
	}
	return no
}

// ciliumHas tells whether a list of ports has this one. What it says about single web requests can only take away.
func ciliumHas(p map[string]any, to *podNet, w wire) verdict {
	l := parts(p, "ports")
	return says(len(l) == 0 || slices.ContainsFunc(l, func(x map[string]any) bool {
		if proto := str(x, "protocol"); proto != "" && proto != "ANY" && protocolOf(proto) != w.protocol {
			return false
		}
		n, ok := number(x["port"])
		if !ok {
			return to.calls(str(x, "port"), w)
		}
		end, _ := number(x["endPort"])
		return int32(n) == w.port || n == 0 || int32(n) <= w.port && w.port <= int32(end)
	}))
}

// ports are the ones that rules about an app mention, Kubernetes' own included.
func (r *ciliumRules) ports(x *podNet, out bool) []wire {
	l := r.kube.ports(x, out)
	for _, c := range r.of(x, out) {
		for _, rule := range append(parts(c.spec, direction(out)), parts(c.spec, direction(out)+"Deny")...) {
			for _, p := range parts(rule, "toPorts") {
				for _, p := range parts(p, "ports") {
					if n, ok := number(p["port"]); ok && n > 0 {
						l = append(l, wire{protocolOf(str(p, "protocol")), int32(n)})
						if proto := str(p, "protocol"); proto == "" || proto == "ANY" {
							l = append(l, wire{corev1.ProtocolUDP, int32(n)})
						}
					}
				}
			}
		}
	}
	return l
}

// outside tells whether a rule lets an app connect to some addresses on the internet.
func (r *ciliumRules) outside(from *podNet) bool {
	return r.kube.outside(from) || slices.ContainsFunc(r.of(from, true), func(c ciliumRule) bool {
		return slices.ContainsFunc(parts(c.spec, "egress"), func(rule map[string]any) bool {
			sets := parts(rule, "toCIDRSet")
			return len(parts(rule, "toFQDNs"))+len(parts(rule, "toGroups")) > 0 || slices.ContainsFunc(strs(rule, "toCIDR"), isPublic) ||
				slices.ContainsFunc(sets, func(m map[string]any) bool { return str(m, "cidr") == "" || isPublic(str(m, "cidr")) }) ||
				slices.ContainsFunc(strs(rule, "toEntities"), func(s string) bool { return s == "all" || strings.HasPrefix(s, "world") })
		})
	})
}
