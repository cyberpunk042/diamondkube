package guard

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// A service mesh asks once more, at the app that takes the call. It knows who calls, if the caller is in the mesh too.
//
// An attacker inside an app has its proxy as well, and so its identity. With a proxy in the pod itself they can also
// go around it. Then they have no identity, and a rule that says "not this one" no longer means them. So both count.

// callVia is one way for a call to travel.
type callVia struct {
	port   int32 // what the network sees
	proven bool  // the caller shows who it is
}

// viaMesh lists the ways of a call from one app to another.
func viaMesh(from, to *podNet, port int32) (out []callVia) {
	plain := callVia{port, false}
	switch {
	case to.mesh == linked && from.mesh == linked:
		return []callVia{{linkerdPort, true}, plain}
	case to.mesh != linked && to.mesh != "" && from.mesh != linked && from.mesh != "":
		if to.mesh == ambient || from.mesh == ambient {
			out = append(out, callVia{tunnelPort, true})
		}
		if to.mesh == sidecar || from.mesh == sidecar {
			out = append(out, callVia{port, true})
		}
		if from.mesh == sidecar { // only a proxy in the pod itself can be avoided
			out = append(out, plain)
		}
		return out
	}
	return []callVia{plain}
}

// meshRules are the rules of Istio and Linkerd for who may call.
type meshRules struct {
	istio   map[string][]map[string]any        // Istio's AuthorizationPolicies by namespace. "" is the whole mesh
	strict  map[string][]map[string]any        // its PeerAuthentications
	servers map[string][]map[string]any        // Linkerd's Servers, the oldest first. Each has its name
	admits  map[string][]map[string]any        // and what lets callers in there
	who     map[string]map[string]any          // Linkerd's lists of callers, by kind/namespace/name
	known   map[string]applied[map[string]any] // the rules that are about an app
}

// newMesh makes one without rules.
func newMesh() *meshRules {
	return &meshRules{map[string][]map[string]any{}, map[string][]map[string]any{}, map[string][]map[string]any{}, map[string][]map[string]any{}, map[string]map[string]any{}, map[string]applied[map[string]any]{}}
}

// about returns the rules of one kind that are about an app: first the ones of the whole mesh, then its namespace's.
// It remembers them, because every other app asks again.
func (m *meshRules) about(kind string, by map[string][]map[string]any, to *podNet, is func(map[string]any) bool) []map[string]any {
	seen := m.known[kind]
	if seen == nil {
		seen = applied[map[string]any]{}
		m.known[kind] = seen
	}
	l, ok := seen[side{to, false}]
	if !ok {
		for _, ns := range slices.Compact([]string{"", to.ns}) {
			for _, spec := range by[ns] {
				if is(spec) {
					l = append(l, spec)
				}
			}
		}
		seen[side{to, false}] = l
	}
	return l
}

// readMesh reads those rules. root is the namespace whose rules Istio follows everywhere.
func (c *Cluster) readMesh(ctx context.Context, root string) (*meshRules, error) {
	m := newMesh()
	home := func(o unstructured.Unstructured) string {
		if o.GetNamespace() == root {
			return ""
		}
		return o.GetNamespace()
	}
	type aged struct {
		at metav1.Time
		ns string
		o  map[string]any
	}
	var servers []aged
	for gvr, f := range map[schema.GroupVersionResource]func(unstructured.Unstructured){
		accessGVR: func(o unstructured.Unstructured) {
			if o.GetAnnotations()["istio.io/dry-run"] != "true" {
				m.istio[home(o)] = append(m.istio[home(o)], part(o.Object, "spec"))
			}
		},
		encryptGVR: func(o unstructured.Unstructured) {
			m.strict[home(o)] = append(m.strict[home(o)], part(o.Object, "spec"))
		},
		serverGVR: func(o unstructured.Unstructured) {
			spec := part(o.Object, "spec")
			if spec == nil {
				return
			}
			spec["name"] = o.GetName()
			servers = append(servers, aged{o.GetCreationTimestamp(), o.GetNamespace(), spec})
		},
		admitGVR: func(o unstructured.Unstructured) {
			m.admits[o.GetNamespace()] = append(m.admits[o.GetNamespace()], part(o.Object, "spec"))
		},
		oldAdmitGVR: func(o unstructured.Unstructured) {
			m.admits[o.GetNamespace()] = append(m.admits[o.GetNamespace()], part(o.Object, "spec"))
		},
		identityGVR: func(o unstructured.Unstructured) {
			m.who["MeshTLSAuthentication/"+o.GetNamespace()+"/"+o.GetName()] = part(o.Object, "spec")
		},
		addressGVR: func(o unstructured.Unstructured) {
			m.who["NetworkAuthentication/"+o.GetNamespace()+"/"+o.GetName()] = part(o.Object, "spec")
		},
	} {
		if _, err := c.each(ctx, gvr, f); err != nil {
			return nil, err
		}
	}
	slices.SortStableFunc(servers, func(a, b aged) int {
		if !a.at.Equal(&b.at) {
			return a.at.Compare(b.at.Time)
		}
		return cmp.Compare(str(a.o, "name"), str(b.o, "name"))
	})
	for _, s := range servers {
		m.servers[s.ns] = append(m.servers[s.ns], s.o)
	}
	return m, nil
}

// takes tells whether the mesh lets a call through to an app.
func (m *meshRules) takes(from, to *podNet, w wire, proven bool) verdict {
	switch to.mesh {
	case "":
		return yes
	case linked:
		return m.linkerd(from, to, w, proven)
	}
	return m.access(from, to, w, proven)
}

// means tells whether one of Istio's rules is about an app. Without a selector it's about all.
func (x *podNet) means(spec map[string]any) bool {
	l, _, _ := unstructured.NestedStringMap(spec, "selector", "matchLabels")
	return labels.SelectorFromSet(l).Matches(x.labels)
}

// access follows Istio: one rule that denies is enough. Then, as soon as one allows something, nothing else gets in.
func (m *meshRules) access(from, to *podNet, w wire, proven bool) verdict {
	if w.protocol != corev1.ProtocolTCP || onList(to.notes["traffic.sidecar.istio.io/excludeInboundPorts"], w) {
		return yes // it doesn't go through the mesh
	}
	switch m.encryption(to, w) {
	case "STRICT":
		if !proven {
			return no
		}
	case "DISABLE":
		proven = false
	}
	refused, allowed, only, asked := no, no, false, no
	// A rule for a waypoint or a service only counts on the way through that. An attacker calls the pod itself.
	for _, spec := range m.about("access", m.istio, to, func(spec map[string]any) bool {
		return to.means(spec) && spec["targetRefs"] == nil && spec["targetRef"] == nil
	}) {
		fits := anyOf(parts(spec, "rules"), func(r map[string]any) verdict { return istioFits(r, from, to, w, proven) })
		switch str(spec, "action") {
		case "", "ALLOW":
			only, allowed = true, max(allowed, fits)
		case "DENY":
			refused = max(refused, fits)
		case "CUSTOM": // it asks another program
			asked = max(asked, min(fits, maybe))
		}
	}
	if !only {
		allowed = yes
	}
	return min(allowed, refused.not(), asked.not())
}

// encryption finds the mode that counts for a port of an app: its own, or that of its namespace, or of the mesh.
func (m *meshRules) encryption(to *podNet, w wire) string {
	mode := "PERMISSIVE"
	for _, own := range []bool{false, true} {
		for _, spec := range m.about("encryption", m.strict, to, to.means) {
			if (spec["selector"] != nil) != own {
				continue
			}
			if v := str(spec, "mtls", "mode"); v != "" && v != "UNSET" {
				mode = v
			}
			if v := str(spec, "portLevelMtls", fmt.Sprint(w.port), "mode"); own && v != "" && v != "UNSET" {
				return v
			}
		}
	}
	return mode
}

// lists checks the lists in a rule: something on each must fit, and nothing on one that starts with "not". tests says
// how to compare. We can't judge a list that isn't there, such as one of paths.
func lists(m map[string]any, tests map[string]func(string) verdict) verdict {
	v := yes
	for name := range m {
		l := strs(m, name)
		if len(l) == 0 {
			continue
		}
		plain, opposite := strings.CutPrefix(name, "not")
		if opposite {
			plain = strings.ToLower(plain[:min(1, len(plain))]) + plain[min(1, len(plain)):]
		}
		one := maybe
		if f := tests[plain]; f != nil {
			one = anyOf(l, f)
		}
		if opposite {
			one = one.not()
		}
		v = min(v, one)
	}
	return v
}

// istioFits tells whether one of Istio's rules is about this call. Empty means every call.
func istioFits(r map[string]any, from, to *podNet, w wire, proven bool) verdict {
	v := yes
	port := func(p string) verdict { return says(p == strconv.Itoa(int(w.port))) }
	if l := parts(r, "to"); len(l) > 0 {
		tests := map[string]func(string) verdict{"ports": port}
		if v = anyOf(l, func(m map[string]any) verdict { return lists(part(m, "operation"), tests) }); v == no {
			return no
		}
	}
	principal := func(p string) verdict { return says(proven && fitsPrincipal(p, from)) }
	space := func(p string) verdict { return says(proven && fitsText(p, from.ns)) }
	address := func(p string) verdict { return says(from.inRange(p)) }
	if l := parts(r, "from"); len(l) > 0 {
		tests := map[string]func(string) verdict{"principals": principal, "namespaces": space, "ipBlocks": address, "serviceAccounts": func(p string) verdict {
			ns, name, ok := strings.Cut(p, "/")
			if !ok {
				ns, name = to.ns, p
			}
			return says(proven && ns == from.ns && name == from.account)
		}}
		v = min(v, anyOf(l, func(m map[string]any) verdict { return lists(part(m, "source"), tests) }))
	}
	for _, x := range parts(r, "when") {
		f := map[string]func(string) verdict{"source.principal": principal, "source.namespace": space, "destination.port": port, "source.ip": address}[str(x, "key")]
		v = min(v, lists(map[string]any{"values": x["values"], "notValues": x["notValues"]}, map[string]func(string) verdict{"values": f}))
	}
	return v
}

// fitsText is how Istio compares: exactly, or with a star at the start or the end.
func fitsText(p, s string) bool {
	switch {
	case p == "*":
		return s != ""
	case strings.HasPrefix(p, "*"):
		return strings.HasSuffix(s, p[1:])
	case strings.HasSuffix(p, "*"):
		return strings.HasPrefix(s, p[:len(p)-1])
	}
	return p == s
}

// fitsPrincipal compares an account with a name such as cluster.local/ns/shop/sa/web. We don't know the mesh's own
// name, so we take the one that the rule has.
func fitsPrincipal(p string, x *podNet) bool {
	id := "/ns/" + x.ns + "/sa/" + x.account
	if domain, _, ok := strings.Cut(strings.TrimPrefix(p, "*"), "/ns/"); ok {
		return fitsText(p, domain+id)
	}
	return fitsText(p, "cluster.local"+id)
}

// linkerd follows Linkerd: the oldest Server about a port decides, or else what the app's own proxy started with.
func (m *meshRules) linkerd(from, to *podNet, w wire, proven bool) verdict {
	if w.protocol != corev1.ProtocolTCP || onList(to.notes[linkerdConfig+"skip-inbound-ports"], w) {
		return yes
	}
	byPolicy := func(p string) verdict { // the ones that say "cluster" only leave out callers from outside
		switch {
		case p == "audit" || strings.HasSuffix(p, "-unauthenticated"):
			return says(!strings.HasPrefix(p, "cluster-") || from.ns != "")
		case strings.HasSuffix(p, "-authenticated"):
			return says(proven)
		}
		return no
	}
	for _, s := range m.about("server", m.servers, to, func(s map[string]any) bool { return labelsFit(part(s, "podSelector"), to.labels) }) {
		n, ok := number(s["port"])
		if ok && int32(n) != w.port || !ok && !to.calls(str(s, "port"), w) {
			continue
		}
		name := str(s, "name")
		return max(byPolicy(cmp.Or(str(s, "accessPolicy"), "deny")), anyOf(m.admits[to.ns], func(a map[string]any) verdict {
			if a["server"] != nil { // the older kind
				return m.oldAdmits(a, name, s, from, to.ns, proven)
			}
			switch kind := str(a, "targetRef", "kind"); {
			case kind == "Namespace", kind == "Server" && str(a, "targetRef", "name") == name:
				return m.meets(parts(a, "requiredAuthenticationRefs"), from, to.ns, proven)
			case kind == "Server":
				return no
			}
			return min(maybe, m.meets(parts(a, "requiredAuthenticationRefs"), from, to.ns, proven)) // it's about some requests
		}))
	}
	return byPolicy(cmp.Or(to.fallback, "all-unauthenticated"))
}

// labelsFit reads a selector and tries it.
func labelsFit(m map[string]any, l labels.Set) bool {
	var s metav1.LabelSelector
	if runtime.DefaultUnstructuredConverter.FromUnstructured(m, &s) != nil {
		return false
	}
	x, err := metav1.LabelSelectorAsSelector(&s)
	return err == nil && x.Matches(l)
}

// meets tells whether a caller is on all of these lists.
func (m *meshRules) meets(refs []map[string]any, from *podNet, home string, proven bool) verdict {
	v := yes
	for _, x := range refs {
		kind, ns := str(x, "kind"), cmp.Or(str(x, "namespace"), home)
		if kind == "ServiceAccount" {
			v = min(v, says(proven && from.ns == ns && from.account == str(x, "name")))
			continue
		}
		who := m.who[kind+"/"+ns+"/"+str(x, "name")]
		switch kind {
		case "MeshTLSAuthentication":
			ok := slices.ContainsFunc(strs(who, "identities"), func(id string) bool { return fitsLinkerd(id, from) }) ||
				slices.ContainsFunc(parts(who, "identityRefs"), func(r map[string]any) bool {
					name, at := str(r, "name"), cmp.Or(str(r, "namespace"), ns)
					return str(r, "kind") == "Namespace" && cmp.Or(name, ns) == from.ns || str(r, "kind") == "ServiceAccount" && at == from.ns && name == from.account
				})
			v = min(v, says(proven && ok))
		case "NetworkAuthentication":
			v = min(v, says(fromNetworks(parts(who, "networks"), from)))
		default:
			v = min(v, maybe)
		}
	}
	return v
}

// fromNetworks tells whether a caller's address is in one of these ranges, and not in its holes.
func fromNetworks(l []map[string]any, from *podNet) bool {
	return slices.ContainsFunc(l, func(n map[string]any) bool {
		return from.inRange(str(n, "cidr")) && !slices.ContainsFunc(strs(n, "except"), from.inRange)
	})
}

// fitsLinkerd compares an account with a name such as web.shop.serviceaccount.identity.linkerd.cluster.local.
func fitsLinkerd(id string, x *podNet) bool {
	if id == "*" {
		return true
	}
	name, _, _ := strings.Cut(id, ".serviceaccount.identity.")
	return name == x.account+"."+x.ns || name == "*."+x.ns
}

// oldAdmits reads a ServerAuthorization, the older way to let callers in.
func (m *meshRules) oldAdmits(a map[string]any, name string, server map[string]any, from *podNet, home string, proven bool) verdict {
	if n := str(a, "server", "name"); n != name {
		if n != "" {
			return no
		}
		return maybe // it goes by the Server's labels, and we didn't keep those
	}
	client := part(a, "client")
	if l := parts(client, "networks"); len(l) > 0 && !fromNetworks(l, from) {
		return no
	}
	tls := part(client, "meshTLS")
	return says(client["unauthenticated"] == true || tls["unauthenticatedTLS"] == true || proven && (slices.ContainsFunc(strs(tls, "identities"), func(id string) bool { return fitsLinkerd(id, from) }) ||
		slices.ContainsFunc(parts(tls, "serviceAccounts"), func(s map[string]any) bool {
			return str(s, "name") == from.account && cmp.Or(str(s, "namespace"), home) == from.ns
		})))
}

// ports are the ones that the mesh's rules about an app mention.
func (m *meshRules) ports(x *podNet) (out []wire) {
	add := func(v any) {
		if n, ok := number(v); ok && n > 0 {
			out = append(out, wire{corev1.ProtocolTCP, int32(n)})
		}
	}
	if x.mesh == linked {
		for _, s := range m.servers[x.ns] {
			add(s["port"])
		}
	} else if x.mesh != "" {
		for _, ns := range []string{"", x.ns} {
			for _, spec := range m.strict[ns] {
				for p := range part(spec, "portLevelMtls") {
					add(p)
				}
			}
			for _, spec := range m.istio[ns] {
				for _, r := range parts(spec, "rules") {
					for _, t := range parts(r, "to") {
						for _, p := range strs(t, "operation", "ports") {
							add(p)
						}
					}
				}
			}
		}
	}
	return out
}
