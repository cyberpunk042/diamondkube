package guard

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Istio changes two things for us.
//
// Our network rules have to fit it. In ambient mode, calls travel through port 15008 of the app's
// pod, whatever port they're for. A network rule can't look inside, so opening 15008 for a caller
// opens every port of that app to it.
//
// Istio's own rules close that gap. They know the port, and the caller has to prove who it is.

// Service identity levels. Limit includes Encrypt.
const (
	MeshOff     = "Off"
	MeshEncrypt = "Encrypt"
	MeshLimit   = "Limit"
	MeshApp     = "App" // like MeshLimit, and also between the apps of one namespace
)

const (
	tunnelPort  = 15008 // calls between pods in ambient mode
	controlPort = 15012 // where sidecars and gateways get their settings and certificates

	healthPolicy = policyPrefix + "allow-health-checks"
	// By name, a rule that closes comes after the ones that open. Undo goes the other way round.
	plainPrefix  = policyPrefix + "plain-"
	strictPolicy = policyPrefix + "strict"
	callsPrefix  = policyPrefix + "calls-to-"
	insideCalls  = policyPrefix + "calls-inside"
	metricsCalls = policyPrefix + "calls-for-metrics"
	solverCalls  = policyPrefix + "calls-for-certificates"
	noCalls      = policyPrefix + "no-other-calls"
)

var (
	accessGVR  = schema.GroupVersionResource{Group: "security.istio.io", Version: "v1", Resource: "authorizationpolicies"}
	encryptGVR = schema.GroupVersionResource{Group: "security.istio.io", Version: "v1", Resource: "peerauthentications"}

	gatewayGVR = schema.GroupVersionResource{Group: "networking.istio.io", Version: "v1", Resource: "gateways"}

	// In ambient mode, health checks from the node arrive from these addresses. They can't come from another machine.
	probeAddresses = []string{"169.254.7.127/32", "fd16:9254:7127:1337:ffff:ffff:ffff:ffff/128"}

	meshLabels = []string{"istio.io/dataplane-mode", "istio-injection", "istio.io/rev"}
)

// istio is what we know about a running Istio.
type istio struct {
	root       string            // the namespace whose rules apply to the whole mesh
	control    []string          // its control plane, as services
	ambient    bool              // calls may travel through port 15008
	sites      map[string]string // websites that someone else told Istio about, and where
	out        map[string]string // namespaces that aren't in the mesh, or only partly, and why
	waypoints  map[string]string // the waypoint in front of a service, both as services
	access     map[string]string // namespaces with access rules of their own. "" is the whole mesh
	accessBy   map[string]string // and the name of one
	encryption map[string]string // namespaces with encryption rules of their own that aren't strict
	strict     map[string]bool   // someone already requires encryption here. "" is the whole mesh
}

// NamespaceMesh is the preview of the mesh's rules in one namespace.
type NamespaceMesh struct {
	Namespace  string    `json:"namespace"`
	Encrypt    bool      `json:"encrypt"`
	EncryptWhy string    `json:"encryptWhy,omitempty"` // why it isn't required
	Already    bool      `json:"already,omitempty"`    // someone else requires it already
	Plain      []Opening `json:"plain"`                // what still accepts calls without encryption
	Limit      bool      `json:"limit"`
	LimitWhy   string    `json:"limitWhy,omitempty"`
	Open       []Opening `json:"open"`           // who may call
	Join       string    `json:"join,omitempty"` // how to add it to the mesh
	// Apps means that each app has its own list of callers. AppsWhy says why not.
	Apps    bool   `json:"apps,omitempty"`
	AppsWhy string `json:"appsWhy,omitempty"`
	// Shared are the callers that Istio can't tell from others, because they share an account.
	Shared []SharedAccount `json:"shared"`
	// Report means that calls are only reported, which only Linkerd can do. Rest is what our rules can't cover.
	Report  bool   `json:"report,omitempty"`
	Rest    string `json:"rest,omitempty"`
	RestFix string `json:"restFix,omitempty"`
}

// SharedAccount is an account that several apps use, or that any new app would use.
type SharedAccount struct {
	Account string   `json:"account"`
	Apps    []string `json:"apps"`
	Fix     string   `json:"fix"` // commands that give each app its own
}

// identity is how Istio names an app: by its account. The start is the mesh's own name, which can differ.
func identity(w Workload) string { return "*/ns/" + w.Namespace + "/sa/" + account(w) }

// fromAccounts is the part of Istio's rules that names callers by identity.
func fromAccounts(ids ...string) []any {
	var l []any
	for _, s := range slices.Compact(slices.Sorted(slices.Values(ids))) {
		l = append(l, s)
	}
	return []any{map[string]any{"source": map[string]any{"principals": l}}}
}

// sharedAccounts finds the apps of a namespace that Istio can't tell apart.
func sharedAccounts(ns string, ws []Workload) []SharedAccount {
	by := map[string][]Workload{}
	for _, w := range ws {
		if host, _, _ := unstructured.NestedBool(w.Pod, "spec", "hostNetwork"); w.Namespace == ns && !host && w.Operator == "" {
			by[account(w)] = append(by[account(w)], w)
		}
	}
	out := []SharedAccount{}
	for _, a := range slices.Sorted(maps.Keys(by)) {
		if a != "default" && len(by[a]) < 2 {
			continue
		}
		x := SharedAccount{Account: a}
		var fix []string
		for i, w := range by[a] {
			x.Apps = append(x.Apps, w.Name)
			if (a == "default" || i > 0) && w.Kind != "Pod" {
				fix = append(fix, fmt.Sprintf("kubectl create serviceaccount %s -n %s", w.Name, ns), fmt.Sprintf("kubectl set serviceaccount %s %s %s -n %s", strings.ToLower(w.Kind), w.Name, w.Name, ns))
			}
		}
		x.Fix = strings.Join(fix, "\n")
		out = append(out, x)
	}
	return out
}

// inMesh reports whether calls to and from a pod go through Istio.
func inMesh(p *corev1.Pod) bool {
	proxy := func(c corev1.Container) bool { return c.Name == "istio-proxy" }
	return p.Annotations["ambient.istio.io/redirection"] == "enabled" || p.Labels["gateway.istio.io/managed"] != "" ||
		slices.ContainsFunc(p.Spec.Containers, proxy) || slices.ContainsFunc(p.Spec.InitContainers, proxy)
}

// wantsMesh reports whether new pods of a namespace join the mesh, and whether that takes a restart.
func wantsMesh(l map[string]string) (in, sidecar bool) {
	if l["istio-injection"] == "enabled" || (l["istio.io/rev"] != "" && l["istio-injection"] != "disabled" && l["istio.io/dataplane-mode"] != "ambient") {
		return true, true
	}
	return l["istio.io/dataplane-mode"] == "ambient", false
}

// outOfMesh finds the namespaces whose calls aren't all protected by Istio.
func outOfMesh(nss []corev1.Namespace, pods []corev1.Pod) map[string]string {
	out := map[string]string{}
	for _, ns := range nss {
		wants, sidecar := wantsMesh(ns.Labels)
		if !wants {
			out[ns.Name] = "It isn't in the mesh."
		}
		some, in, missing := false, true, ""
		for i, p := range pods {
			if p.Namespace != ns.Name || p.Spec.HostNetwork || p.DeletionTimestamp != nil || strings.HasPrefix(p.Name, testPrefix) ||
				p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			if some = true; !inMesh(&pods[i]) {
				in, missing = false, p.Name
			}
		}
		switch {
		case some && in: // for example, because its pods ask for it themselves
			delete(out, ns.Name)
		case wants && !in && sidecar:
			out[ns.Name] = missing + " isn't in the mesh yet. Restart it, so that Istio can add its sidecar."
		case wants && !in:
			out[ns.Name] = missing + " isn't in the mesh, although its namespace is."
		}
	}
	return out
}

// istioNow reads how Istio is set up, without the rest of the network.
func (c *Cluster) istioNow(ctx context.Context) (*istio, error) {
	n := newNetwork()
	svcs, err := c.kube.CoreV1().Services("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list services: %w", err)
	}
	for _, s := range svcs.Items {
		n.services[s.Namespace+"/"+s.Name] = s
	}
	pods, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	return c.readIstio(ctx, n, pods.Items)
}

// readIstio reads how Istio is set up. It returns nil if there's no Istio here that we can work with.
func (c *Cluster) readIstio(ctx context.Context, n *Network, pods []corev1.Pod) (*istio, error) {
	m := &istio{root: "istio-system", waypoints: map[string]string{}, access: map[string]string{}, accessBy: map[string]string{}, encryption: map[string]string{}, strict: map[string]bool{}}
	for _, k := range slices.Sorted(maps.Keys(n.services)) {
		if s := n.services[k]; s.Spec.Selector["app"] == "istiod" && slices.ContainsFunc(s.Spec.Ports, func(p corev1.ServicePort) bool { return p.Port == controlPort }) {
			m.control = append(m.control, k)
		}
	}
	if len(m.control) == 0 || !c.serves(accessGVR) || !c.serves(encryptGVR) {
		return nil, nil
	}
	home := n.services[m.control[0]].Namespace
	cms, err := c.kube.CoreV1().ConfigMaps(home).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("read Istio's settings: %w", err)
	}
	for _, x := range cms.Items {
		for _, line := range strings.Split(x.Data["mesh"], "\n") {
			if v, ok := strings.CutPrefix(line, "rootNamespace:"); ok && strings.Trim(v, ` "'`) != "" {
				m.root = strings.Trim(v, ` "'`)
			}
		}
	}
	m.ambient = slices.ContainsFunc(pods, func(p corev1.Pod) bool {
		return p.Labels["app"] == "ztunnel" || p.Annotations["ambient.istio.io/redirection"] == "enabled"
	})
	nss, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list namespaces: %w", err)
	}
	m.out = outOfMesh(nss.Items, pods)

	// A waypoint is a second proxy, which stands in front of a service.
	byName := map[string]map[string]string{}
	for _, x := range nss.Items {
		byName[x.Name] = x.Labels
	}
	for k, s := range n.services {
		name, ns := "", s.Namespace
		for _, l := range []map[string]string{byName[s.Namespace], s.Labels} { // the service's own label counts most
			if v := l["istio.io/use-waypoint"]; v != "" {
				if name, ns = v, s.Namespace; l["istio.io/use-waypoint-namespace"] != "" {
					ns = l["istio.io/use-waypoint-namespace"]
				}
			}
		}
		if _, ok := n.services[ns+"/"+name]; ok && name != "none" && ns+"/"+name != k {
			m.waypoints[k] = ns + "/" + name
		}
	}

	if _, err := c.each(ctx, encryptGVR, func(o unstructured.Unstructured) { m.encrypts(o) }); err != nil {
		return nil, err
	}
	_, err = c.each(ctx, accessGVR, func(o unstructured.Unstructured) { m.limits(o) })
	return m, err
}

// encrypts notes someone else's rule for encryption.
func (m *istio) encrypts(o unstructured.Unstructured) {
	if ours(&o) {
		return
	}
	_, some := o.Object["spec"].(map[string]any)["selector"]
	ns := o.GetNamespace()
	if ns == m.root {
		if some { // Istio ignores those
			return
		}
		ns = ""
	}
	if str(o.Object, "spec", "mtls", "mode") == "STRICT" && !some {
		m.strict[ns] = true
	} else if ns != "" {
		m.encryption[ns] = "It already has a rule for encryption, " + o.GetName() + "."
	}
}

// limits notes someone else's rule for who may call. Rules that allow add up, so ours could loosen
// theirs. A rule that denies always wins, so those can stay next to ours.
func (m *istio) limits(o unstructured.Unstructured) {
	spec, _ := o.Object["spec"].(map[string]any)
	if a := str(spec, "action"); ours(&o) || (a != "" && a != "ALLOW") || o.GetAnnotations()["istio.io/dry-run"] == "true" {
		return
	}
	ns, where := o.GetNamespace(), "It already has rules for who may call"
	if ns == m.root {
		ns, where = "", "The mesh already has rules for who may call"
	}
	m.accessBy[ns] = o.GetName()
	m.access[ns] = where + ", such as " + o.GetName() + ". Adding ours could loosen them."
}

// throughIstio follows calls through Istio's own parts: whoever calls a service behind a waypoint
// connects to that waypoint, and the waypoint connects to the service.
func (n *Network) throughIstio() {
	for _, k := range slices.Sorted(maps.Keys(n.istio.waypoints)) {
		w, s := n.services[n.istio.waypoints[k]], n.services[k]
		for _, u := range slices.Clone(n.uses[k]) {
			if u.from != "" {
				n.use(w.Namespace, w.Name, u.from, "It's the waypoint in front of "+s.Name+". "+u.why)
			}
		}
		n.useProxy(s.Namespace, s.Name, w.Namespace, "The waypoint "+w.Name+" passes calls on to it.")
	}
}

// useProxy notes a connection from one of Istio's own proxies, which can always prove who it is.
func (n *Network) useProxy(ns, name, from, why string) {
	n.use(ns, name, from, why)
	for i, u := range n.uses[ns+"/"+name] {
		if u.from == from && u.why == why {
			n.uses[ns+"/"+name][i].proxy = true
		}
	}
}

// route is one object that sends calls on to services.
type route struct {
	namespace, name string
	hosts           []string
	targets         []string
	gateways        []string // as namespace/name, or "mesh" for calls between apps
}

// virtualService reads Istio's own kind of route.
func virtualService(o unstructured.Unstructured) route {
	r := route{namespace: o.GetNamespace(), name: o.GetName()}
	spec, _ := o.Object["spec"].(map[string]any)
	r.hosts, _, _ = unstructured.NestedStringSlice(spec, "hosts")
	gateways, _, _ := unstructured.NestedStringSlice(spec, "gateways")
	for _, g := range gateways {
		if g != "mesh" && !strings.Contains(g, "/") {
			g = r.namespace + "/" + g
		}
		r.gateways = append(r.gateways, g)
	}
	if len(gateways) == 0 {
		r.gateways = []string{"mesh"}
	}
	target := func(x any) {
		m, _ := x.(map[string]any)
		if h := str(m, "destination", "host"); h != "" {
			r.targets = append(r.targets, h)
		} else if h := str(m, "host"); h != "" {
			r.targets = append(r.targets, h)
		}
	}
	for _, kind := range []string{"http", "tls", "tcp"} {
		rules, _, _ := unstructured.NestedSlice(spec, kind)
		for _, x := range rules {
			rule, _ := x.(map[string]any)
			for _, list := range []string{"route", "mirrors"} {
				l, _, _ := unstructured.NestedSlice(rule, list)
				for _, y := range l {
					target(y)
				}
			}
			target(rule["mirror"])
		}
	}
	return r
}

// named finds the service behind a host name, as seen from a namespace.
func (n *Network) named(host, ns string) (corev1.Service, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 1 {
		ns = parts[1]
	}
	s, ok := n.services[ns+"/"+parts[0]]
	return s, ok
}

// routes notes who calls each service through a route. at finds the namespaces of a gateway's pods, and
// tells whether they are Istio's, which can prove who they are.
func (n *Network) routes(rs []route, at func(gateway string) (homes []string, istio bool)) {
	for _, r := range rs {
		for _, h := range r.targets {
			s, ok := n.named(h, r.namespace)
			if !ok {
				continue
			}
			for _, g := range r.gateways {
				if g == "mesh" { // whoever calls one of its names reaches the target
					for _, from := range r.hosts {
						if f, ok := n.named(from, r.namespace); ok && f.Namespace+"/"+f.Name != s.Namespace+"/"+s.Name {
							for _, u := range slices.Clone(n.uses[f.Namespace+"/"+f.Name]) {
								n.use(s.Namespace, s.Name, u.from, u.why)
							}
							n.use(s.Namespace, s.Name, f.Namespace, "A route in Istio sends calls for "+f.Name+" to it.")
						}
					}
					continue
				}
				homes, istio := at(g)
				if len(homes) == 0 {
					n.use(s.Namespace, s.Name, "", "A web route sends visitors to it.")
				}
				for _, ns := range homes {
					if why := "The gateway " + g + " sends visitors to it."; istio {
						n.useProxy(s.Namespace, s.Name, ns, why)
					} else {
						n.use(s.Namespace, s.Name, ns, why)
					}
				}
			}
		}
	}
}

// followRoutes reads who calls each service through a gateway. If we find the gateway's pods, only those
// need to connect. Otherwise we can't tell where visitors come from.
func (c *Cluster) followRoutes(ctx context.Context, n *Network, web, own []route, pods []corev1.Pod) error {
	gateways := map[string]map[string]string{}
	if _, err := c.each(ctx, gatewayGVR, func(o unstructured.Unstructured) {
		gateways[o.GetNamespace()+"/"+o.GetName()], _, _ = unstructured.NestedStringMap(o.Object, "spec", "selector")
	}); err != nil {
		return err
	}
	find := func(match func(corev1.Pod) bool) (out []string) {
		for i, p := range pods {
			if inMesh(&pods[i]) && !p.Spec.HostNetwork && match(p) && !slices.Contains(out, p.Namespace) {
				out = append(out, p.Namespace)
				n.letIn(p)
			}
		}
		return out
	}
	n.routes(web, func(g string) ([]string, bool) {
		if l := find(func(p corev1.Pod) bool { return gatewayOf(p) == g }); len(l) > 0 {
			return l, true
		}
		who := cmp.Or(n.gates[g], "none")
		if n.fronts[who] != nil {
			n.letIn(n.frontPods[who]...)
		}
		return n.fronts[who], false
	})
	n.routes(own, func(g string) ([]string, bool) {
		l := gateways[g]
		return find(func(p corev1.Pod) bool { return len(l) > 0 && labels.SelectorFromSet(l).Matches(labels.Set(p.Labels)) }), true
	})
	if n.istio != nil {
		n.throughIstio()
	}
	return nil
}

// overMesh makes our network rules fit a mesh that carries every call through a port of its own.
func (n *Network) overMesh(ps []*unstructured.Unstructured) {
	tunnel := n.tunnel()
	if tunnel == 0 {
		return
	}
	for _, o := range ps {
		for direction, peers := range map[string]string{"ingress": "from", "egress": "to"} {
			spec, _ := o.Object["spec"].(map[string]any)
			rules, _ := spec[direction].([]any)
			for _, x := range rules {
				r := x.(map[string]any)
				ports, _ := r["ports"].([]any)
				who, _ := r[peers].([]any)
				tcp := slices.ContainsFunc(ports, func(p any) bool { return p.(map[string]any)["protocol"] == "TCP" })
				address := slices.ContainsFunc(who, func(p any) bool { return p.(map[string]any)["ipBlock"] != nil })
				has := slices.ContainsFunc(ports, func(p any) bool { return p.(map[string]any)["port"] == int64(tunnel) })
				if tcp && !address && !has { // with a bare address, the other end isn't in the mesh
					r["ports"] = append(slices.Clone(ports), port(int64(tunnel), "TCP"))
				}
			}
		}
	}
}

// allowHealthChecks lets the node see whether an app is healthy, also in ambient mode.
func allowHealthChecks(ns string) *unstructured.Unstructured {
	var from []any
	for _, a := range probeAddresses {
		from = append(from, block(a))
	}
	return networkPolicy(ns, healthPolicy, map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Ingress"}, "ingress": []any{map[string]any{"from": from}}})
}

// reachControl lets sidecars and gateways get their settings and certificates.
func (n *Network) reachControl() (rules []any) {
	if n.linkerd != nil {
		return n.reachLinkerd()
	}
	if n.istio == nil {
		return nil
	}
	for _, k := range n.istio.control {
		r := n.reach(k)
		r["ports"] = []any{port(int64(controlPort), "TCP")}
		rules = append(rules, r)
	}
	return rules
}

// meshPolicy makes one of Istio's objects, with our label.
func meshPolicy(gvr schema.GroupVersionResource, kind, ns, name string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": gvr.GroupVersion().String(), "kind": kind,
		"metadata": map[string]any{"name": name, "namespace": ns, "labels": map[string]any{managedByLabel: managedBy}},
		"spec":     spec,
	}}
}

// access is one of Istio's rules about who may call.
func access(ns, name string, spec map[string]any) *unstructured.Unstructured {
	return meshPolicy(accessGVR, "AuthorizationPolicy", ns, name, spec)
}

// encryption is one of Istio's rules about whether calls must be encrypted.
func encryption(ns, name string, spec map[string]any) *unstructured.Unstructured {
	return meshPolicy(encryptGVR, "PeerAuthentication", ns, name, spec)
}

// fromMesh is the part of Istio's rules that names callers by namespace. Only callers with an identity match.
func fromMesh(spaces ...string) []any {
	var l []any
	for _, s := range spaces {
		l = append(l, s)
	}
	return []any{map[string]any{"source": map[string]any{"namespaces": l}}}
}

// selects is the part of a rule that says which pods it's for.
func selects(l map[string]string) map[string]any {
	m := map[string]any{}
	for k, v := range l {
		m[k] = v
	}
	return map[string]any{"matchLabels": m}
}

// pauseCalls allows every call in a namespace while other rules come or go.
func pauseCalls(ns string) *unstructured.Unstructured {
	return access(ns, pausePolicy, map[string]any{"action": "ALLOW", "rules": []any{map[string]any{}}})
}

// tcpPorts returns the ports of a service as numbers of its pods. sure is false if a name can't be found.
func tcpPorts(s corev1.Service, ws []Workload) (out []int, sure bool) {
	sure = true
	for _, p := range s.Spec.Ports {
		if p.Protocol != corev1.ProtocolTCP && p.Protocol != "" {
			continue
		}
		found := []int{int(p.TargetPort.IntVal)}
		if name := p.TargetPort.StrVal; name != "" {
			found = nil
			for _, w := range ws {
				if w.Namespace != s.Namespace || !labels.SelectorFromSet(s.Spec.Selector).Matches(labels.Set(w.Labels)) {
					continue
				}
				cs, _, _ := unstructured.NestedSlice(w.Pod, "spec", "containers")
				for _, c := range cs {
					ports, _, _ := unstructured.NestedSlice(c.(map[string]any), "ports")
					for _, x := range ports {
						if x := x.(map[string]any); x["name"] == name {
							v, _ := x["containerPort"].(int64)
							found = append(found, int(v))
						}
					}
				}
			}
		} else if found[0] == 0 {
			found = []int{int(p.Port)}
		}
		sure = sure && len(found) > 0
		out = append(out, found...)
	}
	slices.Sort(out)
	return slices.Compact(out), sure
}

// callers says who may call one service, whichever mesh enforces it.
type callers struct {
	service corev1.Service
	ports   []int // of its pods
	sure    bool  // false if a port has a name that we can't find
	words   Opening
	apps    []Workload // callers with an identity of their own
	spaces  []string   // namespaces from which every app may call
	open    bool       // someone outside the mesh calls it, and can't prove who they are
	anyone  bool       // everyone may call it, also from outside the cluster
}

// reaches tells whether the service sends calls to an app.
func (x callers) reaches(w Workload) bool {
	return w.Namespace == x.service.Namespace && len(w.Selector) > 0 && labels.SelectorFromSet(x.service.Spec.Selector).Matches(labels.Set(w.Labels))
}

// callersOf finds who calls each service of a namespace. byApp names the callers one app at a time, where we
// know the app. out has the namespaces that aren't in the mesh.
func (n *Network) callersOf(ns string, ws []Workload, byApp bool, out map[string]string) (l []callers) {
	var waypoints []string
	if n.istio != nil {
		waypoints = slices.Collect(maps.Values(n.istio.waypoints))
	}
	for _, k := range slices.Sorted(maps.Keys(n.services)) {
		s := n.services[k]
		if s.Namespace != ns || len(s.Spec.Selector) == 0 || len(n.uses[k])+len(n.callers[k]) == 0 || (len(n.uses[k]) == 0 && !byApp) || slices.Contains(waypoints, k) {
			continue
		}
		x := callers{service: s, words: Opening{Service: s.Name, From: []string{}}}
		if x.ports, x.sure = tcpPorts(s, ws); len(x.ports) == 0 && x.sure {
			continue // a mesh only looks after TCP
		}
		if len(n.uses[k]) > 0 {
			x.words.Why = n.uses[k][0].why
		}
		for _, u := range n.uses[k] {
			if u.from != "" && (out[u.from] == "" || u.proxy) {
				x.spaces = append(x.spaces, u.from)
				continue
			}
			if !x.open {
				x.words.Why = u.why
				if u.from != "" {
					x.words.Why += " But " + u.from + " isn't in the mesh, so it can't prove who it is."
				}
			}
			x.open, x.anyone = true, x.anyone || u.from == ""
		}
		// Callers that are apps, by their own identity. The rest, such as Istio's own gateways, by their namespace.
		if byApp && !x.anyone {
			for _, w := range ws {
				why := n.callers[k][w.id()]
				if why == "" {
					continue
				}
				x.apps, x.words.From, x.words.Why = append(x.apps, w), append(x.words.From, w.Name+" in "+w.Namespace), why
				x.spaces = slices.DeleteFunc(x.spaces, func(s string) bool { return s == w.Namespace && !n.proxied(k, s) })
			}
			if len(x.apps)+len(x.spaces) == 0 && !x.open {
				continue
			}
		}
		slices.Sort(x.spaces)
		x.spaces = slices.Compact(x.spaces)
		x.words.From = append(x.words.From, x.spaces...)
		slices.Sort(x.words.From)
		if x.anyone {
			x.words.From = []string{}
		} else if x.open { // still nobody else who is in the mesh
			x.words.From = append(x.words.From, "callers outside the mesh")
		}
		l = append(l, x)
	}
	return l
}

// meshFor works out the mesh's rules for every namespace that has apps. This is Istio's part.
func meshFor(ws []Workload, c Choices, n *Network) ([]NamespaceMesh, []*unstructured.Unstructured, error) {
	out := []NamespaceMesh{}
	if c.Mesh == MeshOff {
		return out, nil, nil
	}
	if n.meshName() == "" {
		return nil, nil, errors.New("there's no Istio or Linkerd here that we can work with. Turn service identity off in step 3")
	}
	if n.linkerd != nil {
		out, ps := linkerdFor(ws, c, n)
		return out, ps, nil
	}
	m := n.istio
	var spaces []string
	for _, w := range ws {
		spaces = append(spaces, w.Namespace)
	}
	slices.Sort(spaces)
	byID := map[string]Workload{}
	for _, w := range ws {
		byID[w.id()] = w
	}
	var ps []*unstructured.Unstructured
	for _, ns := range slices.Compact(spaces) {
		if clusterSpace(ns) {
			continue
		}
		r := NamespaceMesh{Namespace: ns, Plain: []Opening{}, Open: []Opening{}, Shared: []SharedAccount{}}
		metrics, _ := n.allowMetrics(ns)
		switch {
		case slices.Contains(c.AuditNamespaces, ns):
			r.EncryptWhy = "You chose to only report in " + ns + ". Istio's rules can't only report, so these are off."
		case m.out[ns] != "":
			r.EncryptWhy = m.out[ns]
			if m.ambient && r.EncryptWhy == outOfMesh([]corev1.Namespace{{}}, nil)[""] {
				r.Join = "kubectl label namespace " + ns + " istio.io/dataplane-mode=ambient"
			}
		case m.strict[""] || m.strict[ns]:
			r.Already = true
		case m.encryption[ns] != "":
			r.EncryptWhy = m.encryption[ns]
		case n.shared[""] != "" || n.shared[ns] != "" || n.run[ns] != "":
			r.EncryptWhy = n.shared[""] + cmp.Or(n.shared[ns], n.run[ns]) + " We can't tell whether that's in the mesh."
		case metrics != nil && slices.ContainsFunc(metrics.From, func(s string) bool { return m.out[s] != "" }):
			r.EncryptWhy = metrics.Why + " What collects them isn't in the mesh, so it would be refused."
		}
		r.Encrypt = r.EncryptWhy == ""
		if !r.Encrypt {
			r.LimitWhy = "Without encryption, a caller can't prove who it is."
			out = append(out, r)
			continue
		}

		// Who may call what.
		var allow []*unstructured.Unstructured
		plain := map[string][]int{}
		waypoint := slices.ContainsFunc(slices.Collect(maps.Keys(m.waypoints)), func(k string) bool { return strings.HasPrefix(k, ns+"/") })
		each := map[string][]any{} // by app, who may call it
		if c.Mesh == MeshApp {
			r.AppsWhy = n.notByApp(ns, ws)
			r.Apps = r.AppsWhy == ""
		}
		for _, x := range n.callersOf(ns, ws, r.Apps, m.out) {
			rule := map[string]any{}
			if len(x.ports) > 0 && x.sure {
				var l []any
				for _, p := range x.ports {
					l = append(l, fmt.Sprint(p))
				}
				rule["to"] = []any{map[string]any{"operation": map[string]any{"ports": l}}}
			}
			if x.open && !r.Already { // someone else's rule is stricter, and ours would loosen it
				r.Plain = append(r.Plain, Opening{Service: x.service.Name, From: []string{}, Why: x.words.Why})
				for i, w := range ws {
					if x.reaches(w) {
						plain[fmt.Sprint(i)] = append(plain[fmt.Sprint(i)], x.ports...)
					}
				}
			}
			if !x.anyone {
				var who []any
				if len(x.apps) > 0 {
					var ids []string
					for _, w := range x.apps {
						ids = append(ids, identity(w))
					}
					who = fromAccounts(ids...)
				}
				if len(x.spaces) > 0 {
					who = append(who, fromMesh(x.spaces...)...)
				}
				if x.open {
					who = append(who, fromStrangers()...)
				}
				rule["from"] = who
			}
			r.Open = append(r.Open, x.words)
			if r.Apps {
				for _, w := range ws {
					if x.reaches(w) {
						each[w.id()] = append(each[w.id()], rule)
					}
				}
				continue
			}
			allow = append(allow, access(ns, callsPrefix+x.service.Name, map[string]any{"action": "ALLOW", "selector": selects(x.service.Spec.Selector), "rules": []any{rule}}))
		}

		// A connection that you opened also gets in where someone else requires encryption: you asked for it.
		mine := linksInto(ns, n.opened(c.Links), byID)
		for _, l := range mine {
			if !m.proves(l, byID) {
				i := slices.IndexFunc(ws, func(w Workload) bool { return w.id() == l.To })
				plain[fmt.Sprint(i)] = append(plain[fmt.Sprint(i)], int(l.Port))
				r.Plain = append(r.Plain, m.opening(l, byID))
			}
		}
		for i, w := range ws {
			if ports := plain[fmt.Sprint(i)]; len(ports) > 0 {
				by := map[string]any{}
				for _, p := range ports {
					by[fmt.Sprint(p)] = map[string]any{"mode": "PERMISSIVE"}
				}
				ps = append(ps, encryption(ns, plainPrefix+w.Name, map[string]any{"selector": selects(w.Selector), "portLevelMtls": by}))
			}
		}
		if !r.Already {
			if n.solver {
				ps = append(ps, encryption(ns, plainPrefix+"certificate-checks", map[string]any{"selector": selects(map[string]string{solverLabel: "true"}),
					"portLevelMtls": map[string]any{"8089": map[string]any{"mode": "PERMISSIVE"}}}))
			}
			ps = append(ps, encryption(ns, strictPolicy, map[string]any{"mtls": map[string]any{"mode": "STRICT"}}))
		}

		if c.Mesh == MeshLimit || c.Mesh == MeshApp {
			switch {
			case m.access[""] != "" || m.access[ns] != "":
				r.LimitWhy = m.access[""] + m.access[ns]
			case waypoint:
				r.LimitWhy = "It uses a waypoint, which hides who the caller is from the app. DiamondKube has no rules for that yet."
			default:
				r.Limit = true
				ps = append(ps, allow...)
				if metrics != nil {
					r.Open = append(r.Open, *metrics)
					ps = append(ps, access(ns, metricsCalls, map[string]any{"action": "ALLOW", "rules": []any{map[string]any{"from": fromMesh(metrics.From...)}}}))
				}
				if n.solver {
					ps = append(ps, access(ns, solverCalls, map[string]any{"action": "ALLOW", "selector": selects(map[string]string{solverLabel: "true"}),
						"rules": []any{map[string]any{"to": []any{map[string]any{"operation": map[string]any{"ports": []any{"8089"}}}}}}}))
				}
				if r.Apps {
					r.Shared = sharedAccounts(ns, ws)
					ps = append(ps, n.callsToEach(ns, ws, each)...)
				} else {
					ps = append(ps, access(ns, insideCalls, map[string]any{"action": "ALLOW", "rules": []any{map[string]any{"from": fromMesh(ns)}}}))
				}
				for _, l := range mine {
					r.Open = append(r.Open, m.opening(l, byID))
					o := access(ns, l.ruleName(linkPrefix+"calls-"), map[string]any{"action": "ALLOW", "selector": selects(byID[l.To].Selector), "rules": []any{m.admit(l, byID)}})
					o.SetAnnotations(map[string]string{linkNote: l.words()})
					ps = append(ps, o)
				}
				ps = append(ps, access(ns, noCalls, map[string]any{"action": "ALLOW"}))
			}
		}
		if !r.Limit {
			r.Open, r.Apps = []Opening{}, false
		}
		out = append(out, r)
	}
	return out, ps, nil
}

// fromStrangers matches the callers that can't prove who they are. Every caller in the mesh can.
func fromStrangers() []any {
	return []any{map[string]any{"source": map[string]any{"notPrincipals": []any{"*"}}}}
}

// proxied tells whether one of Istio's own proxies in a namespace calls a service.
func (n *Network) proxied(k, ns string) bool {
	return slices.ContainsFunc(n.uses[k], func(u use) bool { return u.from == ns && u.proxy })
}

// callsToEach writes one rule for each app: its callers on their ports, and its own copies.
func (n *Network) callsToEach(ns string, ws []Workload, each map[string][]any) (ps []*unstructured.Unstructured) {
	for _, w := range ws {
		if w.Namespace != ns || len(w.Selector) == 0 {
			continue
		}
		rules := append([]any{map[string]any{"from": fromAccounts(identity(w))}}, each[w.id()]...)
		ps = append(ps, access(ns, callsPrefix+strings.TrimPrefix(appPolicyName(w), policyPrefix), map[string]any{"action": "ALLOW", "selector": selects(w.Selector), "rules": rules}))
	}
	return ps
}

// meshNow names the mesh that we can work with, or returns "".
func (c *Cluster) meshNow(ctx context.Context) (string, error) {
	n, err := newNetwork(), error(nil)
	if n.istio, err = c.istioNow(ctx); err == nil && n.istio == nil {
		n.linkerd, err = c.linkerdNow(ctx)
	}
	return n.meshName(), err
}

// Containers that Istio adds to a pod as it starts. The app's own definition doesn't show them.
var istioContainers = []string{"istio-init", "istio-proxy", "istio-validation"}

// addedBy returns the containers that a mesh added to a pod, by the list they're in.
func addedBy(p corev1.Pod) map[string][]any {
	out := map[string][]any{}
	for list, cs := range map[string][]corev1.Container{"containers": p.Spec.Containers, "initContainers": p.Spec.InitContainers} {
		for _, c := range cs {
			if slices.Contains(istioContainers, c.Name) || slices.Contains(linkerdContainers, c.Name) {
				if m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&c); err == nil {
					out[list] = append(out[list], m)
				}
			}
		}
	}
	return out
}

// addSidecars notes what a mesh adds to each app, so that the preview judges the pods that really start.
func addSidecars(ws []Workload, nss []corev1.Namespace, pods []corev1.Pod) {
	wants := map[string]bool{}
	for _, ns := range nss {
		in, sidecar := wantsMesh(ns.Labels)
		wants[ns.Name] = in && sidecar || injects(ns.Annotations[linkerdInject])
	}
	var example map[string][]any
	type sidecar struct {
		pod   labels.Set
		added map[string][]any
	}
	in := map[string][]sidecar{}
	for _, p := range pods {
		if x := addedBy(p); len(x) > 0 {
			in[p.Namespace] = append(in[p.Namespace], sidecar{p.Labels, x})
			if example == nil && p.Labels["gateway.istio.io/managed"] == "" {
				example = x
			}
		}
	}
	if len(in) == 0 {
		return
	}
	for i, w := range ws {
		own, _ := json.Marshal(w.Pod)
		if strings.Contains(string(own), `"name":"istio-proxy"`) || strings.Contains(string(own), `"name":"linkerd-proxy"`) || w.Kind == "Pod" { // a gateway, or a pod that already shows everything
			continue
		}
		mine := labels.SelectorFromSet(w.Selector)
		for _, p := range in[w.Namespace] {
			if len(w.Selector) > 0 && mine.Matches(p.pod) {
				ws[i].Added = p.added
				break
			}
		}
		if host, _, _ := unstructured.NestedBool(w.Pod, "spec", "hostNetwork"); ws[i].Added == nil && wants[w.Namespace] && !host &&
			w.Annotations[linkerdInject] != "disabled" && w.Annotations["sidecar.istio.io/inject"] != "false" && w.Labels["sidecar.istio.io/inject"] != "false" {
			ws[i].Added = example // it hasn't restarted yet
		}
	}
}

// Full is the pod as it will start, with what Istio adds.
func (w Workload) Full() map[string]any {
	out := maps.Clone(withAdded(w.Pod, w.Added))
	out["metadata"] = map[string]any{"labels": anyMap(w.Labels)}
	return out
}

// withAdded is a pod as it will really start, with the containers that a mesh adds. The app's own definition
// stays as it is.
func withAdded(pod map[string]any, added map[string][]any) map[string]any {
	if len(added) == 0 {
		return pod
	}
	spec := maps.Clone(pod["spec"].(map[string]any))
	for list, cs := range added {
		own, _ := spec[list].([]any)
		spec[list] = append(slices.Clone(own), cs...)
	}
	out := maps.Clone(pod)
	out["spec"] = spec
	return out
}

// follows reports whether a pod keeps to a rule.
func (r Rule) follows(pod map[string]any) (bool, error) {
	if r.check != nil {
		return r.check(pod) == "", nil
	}
	return r.Passes(pod)
}

// sidecarBreaks says whose container breaks a rule, and what avoids that.
func sidecarBreaks(w Workload) string {
	if b, _ := json.Marshal(w.Added); strings.Contains(string(b), `"name":"linkerd-`) {
		return "Linkerd adds a container to it that breaks this rule. Linkerd's CNI plugin avoids that."
	}
	return "Istio adds a container to it that breaks this rule. Istio's CNI plugin or its ambient mode avoid that."
}
