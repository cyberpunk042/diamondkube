package guard

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Cilium follows ordinary network rules, with one difference: a range of addresses never includes
// the cluster's own nodes, and Kubernetes itself usually answers on one. So the ordinary rules
// stay, and Cilium's own kind adds what they can't say:
//
//   - Kubernetes, and apps on their node's network, by what they are instead of by address.
//   - Nobody asks for the cloud's credentials. This refuses one address and closes nothing else.
//   - Websites by name.
//   - One rule for the whole cluster, as with Calico. Cilium adds all rules up, so what another
//     rule allows stays allowed.

const (
	reachPolicy = policyPrefix + "reach"
	sitesPolicy = policyPrefix + "allow-sites"
	newReach    = policyPrefix + "new-namespaces-reach"

	ciliumSpace  = "k8s:io.kubernetes.pod.namespace"
	ciliumLabels = "k8s:io.cilium.k8s.namespace.labels."
)

var (
	ciliumGVR     = schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumnetworkpolicies"}
	ciliumWideGVR = schema.GroupVersionResource{Group: "cilium.io", Version: "v2", Resource: "ciliumclusterwidenetworkpolicies"}

	// Namespaces of the cluster's own parts that may appear later. Cilium's rules can't say "starts with".
	laterSpaces = []string{"calico-system", "cilium", "cilium-secrets", "cilium-spire", "cilium-test", "cilium-test-1", "linkerd", "linkerd-cni", "linkerd-jaeger", "linkerd-multicluster", "linkerd-viz", "openshift"}
	// These platforms make their own namespaces, with names that nobody can list in advance.
	platformPrefixes = []string{"gke-", "gmp-", "openshift-"}
)

// cilium is what matters to us about a cluster's Cilium. An empty reason means that it's fine.
type cilium struct {
	off     string // why it follows no rules at all
	old     string // why its own kind of rule can't do what we need
	wide    bool   // it takes rules for the whole cluster
	noNames string // why it can't allow websites by name
	pods    bool   // a range of addresses includes pods here
	nodes   bool   // and nodes
	always  bool   // an app that no rule is about may do nothing
}

// readCilium returns nil on a cluster without Cilium.
func (c *Cluster) readCilium(ctx context.Context) (*cilium, error) {
	x, rules := &cilium{wide: c.serves(ciliumWideGVR)}, c.serves(ciliumGVR)
	l, err := c.kube.CoreV1().ConfigMaps("").List(ctx, metav1.ListOptions{FieldSelector: "metadata.name=cilium-config"})
	if err != nil {
		return nil, fmt.Errorf("read Cilium's settings: %w", err)
	}
	if len(l.Items) == 0 && !rules {
		return nil, nil
	}
	if len(l.Items) == 0 {
		x.old = "This cluster has parts of Cilium, but we couldn't find its settings, so we can't tell how it treats network rules."
		return x, nil
	}
	x.settings(l.Items[0].Data)
	if !rules { // some providers run Cilium for you, and leave this out
		x.old = "This cluster runs on Cilium, but doesn't take Cilium's own rules, which this needs."
		return x, nil
	}
	crd, err := c.dyn.Resource(schema.GroupVersionResource{Group: "apiextensions.k8s.io", Version: "v1", Resource: "customresourcedefinitions"}).Get(ctx, ciliumGVR.Resource+"."+ciliumGVR.Group, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("read what Cilium's rules can say: %w", err)
	}
	if x.old == "" && !canRefuseOne(crd.Object) {
		x.old = "This version of Cilium can't refuse one address without closing everything else. That needs Cilium 1.16 or later."
	}
	return x, nil
}

// useCilium turns off what wouldn't work.
func (n *Network) useCilium(x *cilium) {
	if n.cilium = x; x == nil {
		return
	}
	n.cloud[""] = cmp.Or(x.off, x.old) // outgoing limits need this too
	if x.off != "" {
		n.shared[""] = x.off
	}
}

// settings finds the ones that make Cilium ignore rules, or that it lacks for ours.
func (x *cilium) settings(s map[string]string) {
	switch {
	case s["enable-policy"] == "never":
		x.off = "Cilium is set to ignore all network rules (enable-policy is \"never\")."
	case s["policy-audit-mode"] == "true":
		x.off = "Cilium is in audit mode, so it refuses nothing."
	case s["enable-k8s-networkpolicy"] == "false":
		x.off = "Cilium is set to ignore ordinary network rules (enable-k8s-networkpolicy is \"false\")."
	}
	if s["enable-non-default-deny-policies"] == "false" {
		x.old = "Cilium is set so that it can't refuse one address without closing everything else (enable-non-default-deny-policies is \"false\")."
	}
	if s["enable-l7-proxy"] == "false" {
		x.noNames = "Cilium could allow single websites by name, but the part that reads names is off here (enable-l7-proxy)."
	}
	x.pods, x.nodes = strings.Contains(s["policy-cidr-match-mode"], "pods"), strings.Contains(s["policy-cidr-match-mode"], "nodes")
	x.always = s["enable-policy"] == "always"
}

// canRefuseOne reads from the rule's own definition whether it has the setting for that.
func canRefuseOne(crd map[string]any) bool {
	versions, _, _ := unstructured.NestedSlice(crd, "spec", "versions")
	return slices.ContainsFunc(versions, func(v any) bool {
		m, _ := v.(map[string]any)
		_, ok, _ := unstructured.NestedMap(m, "schema", "openAPIV3Schema", "properties", "spec", "properties", "enableDefaultDeny")
		return ok && str(m, "name") == ciliumGVR.Version
	})
}

// ciliumPolicy makes a rule for every pod in a namespace.
func ciliumPolicy(ns, name string, spec map[string]any) *unstructured.Unstructured {
	spec["endpointSelector"] = map[string]any{}
	// Closing a namespace is the ordinary rules' work. These only add to them.
	spec["enableDefaultDeny"] = map[string]any{"ingress": false, "egress": false}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": ciliumGVR.GroupVersion().String(), "kind": "CiliumNetworkPolicy",
		"metadata": map[string]any{"name": name, "namespace": ns, "labels": map[string]any{managedByLabel: managedBy}},
		"spec":     spec,
	}}
}

// refuseCloud closes the address where clouds hand out credentials, whatever else is open. If the same address
// answers name lookups, only the port of the credentials closes.
func refuseCloud(ns string, names bool) *unstructured.Unstructured {
	r := map[string]any{"toCIDR": []any{cloudAddress + "/32", cloudAddress6 + "/128"}}
	if names {
		r["toPorts"] = ciliumPorts(ciliumPort(80, "TCP"))
	}
	return ciliumPolicy(ns, cloudPolicy, map[string]any{"egressDeny": []any{r}})
}

func ciliumPorts(ports ...any) []any {
	return []any{map[string]any{"ports": ports}}
}

func ciliumPort(number int32, protocol string) map[string]any {
	return map[string]any{"port": strconv.Itoa(int(number)), "protocol": protocol}
}

// numbers finds the ports of a service as numbers. Its pods can give them names, which mean
// nothing for a pod that uses its node's network.
func (n *Network) numbers(k string) (out []any) {
	for _, p := range n.services[k].Spec.Ports {
		at := p.TargetPort.IntVal
		if p.TargetPort.StrVal != "" {
			at = n.portNames[k][p.TargetPort.StrVal]
		}
		if at == 0 {
			at = p.Port
		}
		out = append(out, ciliumPort(at, string(p.Protocol)))
	}
	return out
}

// namedPorts reads the names that the pods behind a service give to their ports.
func namedPorts(s corev1.Service, pods []corev1.Pod) map[string]int32 {
	out := map[string]int32{}
	sel := labels.SelectorFromSet(s.Spec.Selector)
	for _, p := range pods {
		if len(s.Spec.Selector) == 0 || p.Namespace != s.Namespace || !sel.Matches(labels.Set(p.Labels)) {
			continue
		}
		for _, c := range slices.Concat(p.Spec.InitContainers, p.Spec.Containers) {
			for _, x := range c.Ports {
				if x.Name != "" {
					out[x.Name] = x.ContainerPort
				}
			}
		}
	}
	return out
}

func toNodes(ports []any) map[string]any {
	return map[string]any{"toEntities": []any{"host", "remote-node"}, "toPorts": ciliumPorts(ports...)}
}

// always are the exits that every app needs, and that only Cilium's own rules can name.
func (n *Network) always(api bool) (rules []any) {
	for _, k := range n.dns {
		if n.onNode[k] {
			rules = append(rules, toNodes(n.numbers(k)))
		}
	}
	if n.dnsCache {
		rules = append(rules, map[string]any{"toEntities": []any{"host"}, "toPorts": ciliumPorts(ciliumPort(53, "UDP"), ciliumPort(53, "TCP"))})
	}
	rules = append(rules, n.serversOnCilium(n.servers)...)
	if api {
		rules = append(rules, n.toKubernetes())
	}
	return rules
}

// toKubernetes opens the way to Kubernetes' API, wherever it runs.
func (n *Network) toKubernetes() map[string]any {
	var ports []any
	seen := map[int32]bool{}
	for _, a := range n.api {
		if !seen[a.port] {
			seen[a.port] = true
			ports = append(ports, ciliumPort(a.port, "TCP"))
		}
	}
	// On a small cluster Kubernetes shares its node with others, so the ports matter.
	return map[string]any{"toEntities": []any{"kube-apiserver"}, "toPorts": ciliumPorts(ports...)}
}

// reachOnCilium opens what the ordinary rules can't: Kubernetes and apps on their node's network.
func (n *Network) reachOnCilium(ns string, byApp bool) *unstructured.Unstructured {
	rules := n.always(!byApp && n.talks[ns] != "" && len(n.api) > 0)
	for _, k := range slices.Sorted(maps.Keys(n.uses)) {
		if !byApp && n.onNode[k] && n.services[k].Namespace != ns && slices.ContainsFunc(n.uses[k], func(u use) bool { return u.from == ns }) {
			rules = append(rules, toNodes(n.numbers(k)))
		}
	}
	rules = append(rules, n.serversOnCilium(n.serversFor(ns)[len(n.servers):])...)
	if n.podIdentity[ns] { // an address of the node itself
		rules = append(rules, map[string]any{"toEntities": []any{"host"}, "toPorts": ciliumPorts(ciliumPort(80, "TCP"))})
	}
	if n.tools[ns].nodes {
		rules = append(rules, map[string]any{"toEntities": []any{"host", "remote-node", "kube-apiserver"}})
	}
	if rules == nil {
		return nil
	}
	return ciliumPolicy(ns, reachPolicy, map[string]any{"egress": rules})
}

// noNames says why websites can't be allowed by name here.
// noNames says why websites can't be allowed by name in a namespace, or in any if it's "".
func (n *Network) noNames(ns string) string {
	switch {
	case n.cilium == nil:
		return n.noGateway(ns)
	case n.cilium.off+n.cilium.old != "":
		return cmp.Or(n.cilium.off, n.cilium.old)
	case n.cilium.noNames != "":
		return n.cilium.noNames
	case n.dnsCache || slices.ContainsFunc(n.dns, func(k string) bool { return n.onNode[k] }) || slices.ContainsFunc(n.serversFor(ns), n.byNode):
		return "Cilium could allow single websites by name, but name lookups go through your nodes here, where it can't read them."
	}
	return ""
}

var site = regexp.MustCompile(`^(\*\.)?([a-z0-9_]([a-z0-9_-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9](:[0-9]{1,5})?$`)

// siteAddress reads a site that's written as an address or a range, with a port: 203.0.113.7:5432,
// 203.0.113.0/24 or [2001:db8::/32]:443. Those work on every cluster.
func siteAddress(s string) (netip.Prefix, int32, bool) {
	at, number := s, "443"
	if i := strings.LastIndex(s, ":"); i > 0 && (strings.Count(s, ":") == 1 || strings.HasPrefix(s, "[") && s[i-1] == ']') {
		at, number = s[:i], s[i+1:]
	}
	at = strings.TrimSuffix(strings.TrimPrefix(at, "["), "]")
	p, err := netip.ParsePrefix(at)
	if err != nil {
		a, err := netip.ParseAddr(at)
		if err != nil || a.Zone() != "" {
			return p, 0, false
		}
		p = netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen())
	}
	n, err := strconv.ParseUint(number, 10, 16)
	return p.Masked(), int32(n), err == nil && n > 0
}

// validSite tells why something can't be opened: it isn't a website or an address, or it's far too much.
func validSite(s string) error {
	if p, number, ok := siteAddress(s); ok {
		switch {
		case p.String() == cloudAddress+"/32" && number == 53: // Google answers name lookups there
		case p.Bits() < 8 || (p.Addr().Is6() && p.Bits() < 16):
			return fmt.Errorf("%s is a large part of the whole internet. Pick a smaller range", s)
		case p.Contains(netip.MustParseAddr(cloudAddress)) || p.Contains(netip.MustParseAddr(cloudAddress6)):
			return fmt.Errorf("%s has the address where your cloud hands out credentials, so we don't open it", s)
		}
		return nil
	}
	host, at, ok := strings.Cut(s, ":")
	broad := strings.HasPrefix(host, "*.") && strings.Count(host, ".") < 2 // all of .com
	if p, err := strconv.Atoi(at); !site.MatchString(s) || broad || len(host) > 253 || (ok && (err != nil || p < 1 || p > 65535)) {
		return fmt.Errorf("%q isn't a website's name or an address, such as api.example.com, *.example.com, db.example.com:5432 or 203.0.113.7:5432", s)
	}
	return nil
}

// allowSites opens websites by name. Cilium learns their addresses from the pods' own lookups, so
// those have to pass through it.
func (n *Network) allowSites(ns string, sites []string) *unstructured.Unstructured {
	return ciliumPolicy(ns, sitesPolicy, map[string]any{"egress": n.toSites(ns, sites)})
}

// toSites opens websites by name. Cilium learns their addresses from the answers of the name servers, so it
// has to read those too. That's why the first rule is about names.
func (n *Network) toSites(ns string, sites []string) (rules []any) {
	for _, k := range n.dns {
		s := n.services[k]
		match := map[string]any{ciliumSpace: s.Namespace}
		for a, b := range s.Spec.Selector {
			match["k8s:"+a] = b
		}
		rules = append(rules, map[string]any{"toEndpoints": []any{map[string]any{"matchLabels": match}},
			"toPorts": []any{map[string]any{"ports": slices.DeleteFunc(n.numbers(k), func(p any) bool { return !n.asksNames(k, p.(map[string]any)) }),
				"rules": map[string]any{"dns": []any{map[string]any{"matchPattern": "*"}}}}}})
	}
	for _, a := range n.serversFor(ns) {
		rules = append(rules, map[string]any{"toCIDR": []any{a.cidr()}, "toPorts": []any{map[string]any{
			"ports": []any{ciliumPort(a.port, "UDP"), ciliumPort(a.port, "TCP")}, "rules": map[string]any{"dns": []any{map[string]any{"matchPattern": "*"}}}}}})
	}
	for _, x := range sites {
		host, at, ok := strings.Cut(x, ":")
		number := 443
		if ok {
			number, _ = strconv.Atoi(at)
		}
		to := map[string]any{"matchName": host}
		if strings.HasPrefix(host, "*") {
			to = map[string]any{"matchPattern": host}
		}
		rules = append(rules, map[string]any{"toFQDNs": []any{to}, "toPorts": ciliumPorts(ciliumPort(int32(number), "TCP"))})
	}
	return rules
}

// toAddresses opens single addresses, which ordinary rules can do.
func toAddresses(sites []string) (rules []any) {
	for _, s := range sites {
		p, number, _ := siteAddress(s)
		ports := []any{port(int64(number), "TCP")}
		if number == 53 { // a name server
			ports = askPorts(number)
		}
		rules = append(rules, map[string]any{"to": []any{block(p.String())}, "ports": ports})
	}
	return rules
}

// sitesOf splits what someone allowed into addresses and names. Names only count if they can work here.
func (n *Network) sitesOf(ns string, l []string) (addresses, names []string) {
	for _, s := range l {
		if _, _, ok := siteAddress(s); ok {
			addresses = append(addresses, s)
		} else if n.refusesSite(ns, s) == "" {
			names = append(names, s)
		}
	}
	return addresses, names
}

// onCilium says for one app what the ordinary rules can't, or returns nil.
func (n *Network) onCilium(w Workload, names []string) *unstructured.Unstructured {
	rules := []any{}
	if n.appTalks[w.id()] != "" && len(n.api) > 0 {
		rules = append(rules, n.toKubernetes())
	}
	for _, k := range slices.Sorted(maps.Keys(n.callers)) {
		if n.onNode[k] && n.callers[k][w.id()] != "" {
			rules = append(rules, toNodes(n.numbers(k)))
		}
	}
	if len(names) > 0 {
		rules = append(rules, n.toSites(w.Namespace, names)...)
	}
	if len(rules) == 0 {
		return nil
	}
	o := ciliumPolicy(w.Namespace, appPolicyName(w), map[string]any{"egress": rules})
	o.Object["spec"].(map[string]any)["endpointSelector"] = map[string]any{"matchLabels": ciliumPods(w)}
	return o
}

// ciliumPods finds an app's pods the way Cilium does, which writes where each label comes from.
func ciliumPods(w Workload) map[string]any {
	match := map[string]any{}
	for k, v := range w.Selector {
		match["k8s:"+k] = v
	}
	return match
}

// asksNames tells a DNS service's port for lookups from its others, such as the one for metrics.
func (n *Network) asksNames(k string, p map[string]any) bool {
	for i, x := range n.numbers(k) {
		if x := x.(map[string]any); n.services[k].Spec.Ports[i].Port == 53 && x["port"] == p["port"] && x["protocol"] == p["protocol"] {
			return true
		}
	}
	return false
}

// refuseRestOnCilium makes the rules for the whole cluster, or says why it can't.
func (n *Network) refuseRestOnCilium(spaces []NamespaceNetwork, future, byApp bool) ([]*unstructured.Unstructured, string) {
	if why := cmp.Or(n.cilium.off, n.cilium.old); why != "" {
		return nil, why
	}
	if !n.cilium.wide {
		return nil, "Cilium takes no rules for the whole cluster here."
	}
	for _, ns := range n.spaces {
		if slices.ContainsFunc(platformPrefixes, func(p string) bool { return strings.HasPrefix(ns, p) }) {
			return nil, "Cilium could also hold one rule for the whole cluster. But your platform makes namespaces of its own, such as " + ns + ", and Cilium's rules can't leave out future ones by the start of their name."
		}
	}
	rule := func(name, title, direction string, rules []any, skip []string) *unstructured.Unstructured {
		slices.Sort(skip)
		names := []any{}
		for _, s := range slices.Compact(skip) {
			names = append(names, s)
		}
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": ciliumWideGVR.GroupVersion().String(), "kind": "CiliumClusterwideNetworkPolicy",
			"metadata": map[string]any{"name": name, "labels": map[string]any{managedByLabel: managedBy},
				"annotations": map[string]any{"policies.kyverno.io/title": title}},
			"spec": map[string]any{
				// Without the first line, this would also close Cilium's own health checks and gateways.
				"endpointSelector": map[string]any{"matchExpressions": []any{
					map[string]any{"key": ciliumSpace, "operator": "Exists"},
					map[string]any{"key": ciliumSpace, "operator": "NotIn", "values": names},
					// Our own test namespaces. Whoever may label a namespace can already do far more.
					map[string]any{"key": ciliumLabels + managedByLabel, "operator": "NotIn", "values": []any{managedBy}},
				}},
				direction: rules,
			},
		}}
	}
	usual := slices.Concat(clusterSpaces, toolSpaces, laterSpaces)
	for _, ns := range n.spaces {
		if clusterSpace(ns) {
			usual = append(usual, ns)
		}
	}
	open := func(closed func(NamespaceNetwork) bool) []string {
		out := slices.Clone(usual)
		for _, x := range spaces {
			if closed(x) {
				out = slices.DeleteFunc(out, func(s string) bool { return s == x.Namespace })
			} else {
				out = append(out, x.Namespace)
			}
		}
		return out
	}
	// An empty rule allows nothing, and closes what it selects.
	none := []any{map[string]any{}}
	ps := []*unstructured.Unstructured{
		rule(refuseIn, "Incoming connections are refused in every app namespace", "ingress", none, open(func(x NamespaceNetwork) bool { return x.Separate })),
		rule(refuseOut, "Outgoing connections are refused in every app namespace", "egress", none, open(func(x NamespaceNetwork) bool { return x.Deny })),
	}
	if rules := n.always(!byApp && len(n.api) > 0); future && rules != nil {
		// Kyverno may only make ordinary rules, which can't name Kubernetes here.
		o := rule(newReach, "New namespaces can reach Kubernetes", "egress", rules, slices.Concat(usual, n.spaces))
		o.Object["spec"].(map[string]any)["enableDefaultDeny"] = map[string]any{"ingress": false, "egress": false}
		ps = append([]*unstructured.Unstructured{o}, ps...)
	}
	return ps, ""
}

// refusedByCilium returns what Cilium says about a rule of ours that it can't use, or "".
func refusedByCilium(o *unstructured.Unstructured) string {
	l, _, _ := unstructured.NestedSlice(o.Object, "status", "conditions")
	for _, x := range l {
		if m, _ := x.(map[string]any); str(m, "type") == "Valid" && str(m, "status") == "False" {
			return str(m, "message")
		}
	}
	return ""
}

// ciliumTook checks that Cilium understood all of our rules. It says so a moment after they arrive.
func (c *Cluster) ciliumTook(ctx context.Context, ps []*unstructured.Unstructured) error {
	for _, p := range ps {
		if !strings.HasPrefix(p.GetKind(), "Cilium") {
			continue
		}
		o, err := c.client(p).Get(ctx, p.GetName(), metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return fmt.Errorf("%s disappeared again", p.GetName())
		} else if err != nil {
			return err
		}
		if why := refusedByCilium(o); why != "" {
			return fmt.Errorf("cilium can't use the rule %s: %s", p.GetName(), why)
		}
	}
	return nil
}
