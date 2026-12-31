package guard

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// verdict is what a rule says. Some rules ask for things that the cluster doesn't show, such as a web address or the
// path of a request. Then the honest answer is maybe, and an attacker gets the benefit of that doubt.
type verdict int

const (
	no verdict = iota
	maybe
	yes
)

// says turns a fact into a verdict.
func says(ok bool) verdict {
	if ok {
		return yes
	}
	return no
}

// not turns it round. The opposite of maybe is maybe.
func (v verdict) not() verdict { return yes - v }

// decide gives then if a condition holds, and otherwise if it doesn't. If nobody knows, both have to agree.
func decide(condition, then, otherwise verdict) verdict {
	switch {
	case condition == yes || then == otherwise:
		return then
	case condition == no:
		return otherwise
	}
	return maybe
}

// anyOf is the best verdict over a list. It stops at the first yes.
func anyOf[T any](l []T, f func(T) verdict) (best verdict) {
	for _, x := range l {
		if best = max(best, f(x)); best == yes {
			break
		}
	}
	return best
}

// podNet is what network rules can see of an app, or of an address outside the cluster, which has no namespace.
type podNet struct {
	id      string // namespace/kind/name
	ns      string
	labels  labels.Set
	account string
	ips     []netip.Addr
	host    bool // it uses its node's network, so no rule applies to it
	ports   []corev1.ContainerPort

	mesh     string            // how it's in the service mesh: one of the kinds below
	notes    map[string]string // its pods' annotations
	fallback string            // what its Linkerd does with a port that no rule is about
}

const (
	sidecar = "sidecar" // Istio, with a proxy in each pod
	ambient = "ambient" // Istio, with one on each node
	linked  = "linkerd"
)

// wire is one kind of port that an app listens on.
type wire struct {
	protocol corev1.Protocol
	port     int32
}

// networkRules is a kind of rule that a cluster's network follows.
type networkRules interface {
	// out tells whether an app may open a connection, and in whether the other side takes it.
	out(from, to *podNet, w wire) verdict
	in(from, to *podNet, w wire) verdict
	// ports are the ones that rules about an app mention, for what it opens or for what it takes.
	ports(x *podNet, out bool) []wire
	// outside tells whether a rule lets an app out of the cluster, to some places.
	outside(from *podNet) bool
}

// applied remembers which rules are about an app, because that's asked again for each other app.
type applied[T any] map[side][]T

// side is an app, and one direction.
type side struct {
	x   *podNet
	out bool
}

// about returns the rules that are about an app, in one direction.
func (a applied[T]) about(x *podNet, out bool, all []T, is func(T) bool) []T {
	k := side{x, out}
	l, ok := a[k]
	if !ok {
		for _, t := range all {
			if is(t) {
				l = append(l, t)
			}
		}
		a[k] = l
	}
	return l
}

// at follows a path through maps. It gives nil if there's nothing.
func at(m map[string]any, path []string) (v any) {
	for _, k := range path {
		v = m[k]
		m, _ = v.(map[string]any)
	}
	return v
}

// parts returns the maps in a list, such as a policy's rules.
func parts(m map[string]any, path ...string) (out []map[string]any) {
	l := at(m, path)
	x, _ := l.([]any)
	for _, v := range x {
		if v, ok := v.(map[string]any); ok {
			out = append(out, v)
		}
	}
	return out
}

// strs returns the texts in a list.
func strs(m map[string]any, path ...string) (out []string) {
	l := at(m, path)
	x, _ := l.([]any)
	for _, v := range x {
		if v, ok := v.(string); ok {
			out = append(out, v)
		}
	}
	return out
}

// part returns a map inside another one, or nil.
func part(m map[string]any, path ...string) map[string]any {
	l := at(m, path)
	x, _ := l.(map[string]any)
	return x
}

// number reads a number however a file writes it.
func number(v any) (float64, bool) {
	switch v := v.(type) {
	case int64:
		return float64(v), true
	case float64:
		return v, true
	case string:
		f, err := strconv.ParseFloat(v, 64)
		return f, err == nil
	}
	return 0, false
}

// inRange tells whether one of an app's addresses is in a range, or is exactly that address.
func (x *podNet) inRange(cidr string) bool {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		a, err := netip.ParseAddr(cidr)
		if err != nil {
			return false
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	return slices.ContainsFunc(x.ips, p.Contains)
}

// calls tells whether an app gives a port this name.
func (x *podNet) calls(name string, w wire) bool {
	return slices.ContainsFunc(x.ports, func(c corev1.ContainerPort) bool {
		return c.Name == name && c.ContainerPort == w.port && (c.Protocol == w.protocol || c.Protocol == "" && w.protocol == corev1.ProtocolTCP)
	})
}

// isPublic tells whether a range of addresses has some outside of private networks.
func isPublic(cidr string) bool {
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		a, err := netip.ParseAddr(cidr)
		return err == nil && !a.IsPrivate() && !a.IsLinkLocalUnicast()
	}
	return !p.Addr().IsPrivate() && !p.Addr().IsLinkLocalUnicast()
}

// onList tells whether a port is in a setting such as "25,8000-8080".
func onList(list string, w wire) bool {
	return list != "" && inPorts(strings.TrimSpace(list), int(w.port))
}
