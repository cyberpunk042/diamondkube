package guard

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"
)

// Linkerd puts a proxy into each pod, like Istio's sidecars. Its rules look different, though.
//
// A Server is one port of an app, and refuses every call that no other rule allows. An
// AuthorizationPolicy allows some callers, and a MeshTLSAuthentication lists them. So we write one
// Server for each port that we know of. Three things about them aren't obvious:
//
// If two Servers name the same port, the older one counts. So ours do nothing where a team already
// has its own, and we leave such a namespace alone.
//
// A Server also says how to read the port. Some programs, such as MySQL, wait for the server to speak
// first, and Linkerd must know that. It has a list of such ports, which a Server overrides. So ours
// repeat what the list says.
//
// A port without a Server keeps the setting that its pod started with. No rule can change that later,
// only an annotation and a restart. The preview shows both.

const (
	linkerdPort   = 4143 // where calls between pods in the mesh arrive, whatever port they're for
	linkerdAdmin  = "linkerd-admin"
	linkerdInject = "linkerd.io/inject"
	linkerdConfig = "config.linkerd.io/"

	defaultPolicy = linkerdConfig + "default-inbound-policy"
	closedNote    = "diamondkube.io/linkerd-default-before" // on a namespace: what that was before our commands closed the rest

	anyonePolicy = policyPrefix + "anyone"        // whoever can't prove who they are
	proxyPolicy  = policyPrefix + "proxy-metrics" // the port where each proxy shows its own numbers
	anyoneEnding = "-anyone"
)

var (
	serverGVR   = schema.GroupVersionResource{Group: "policy.linkerd.io", Version: "v1beta3", Resource: "servers"}
	admitGVR    = schema.GroupVersionResource{Group: "policy.linkerd.io", Version: "v1alpha1", Resource: "authorizationpolicies"}
	identityGVR = schema.GroupVersionResource{Group: "policy.linkerd.io", Version: "v1alpha1", Resource: "meshtlsauthentications"}
	addressGVR  = schema.GroupVersionResource{Group: "policy.linkerd.io", Version: "v1alpha1", Resource: "networkauthentications"}

	// The older way to allow callers. We don't write these, but someone else's count too.
	oldAdmitGVR = schema.GroupVersionResource{Group: "policy.linkerd.io", Version: "v1beta1", Resource: "serverauthorizations"}

	// In the order in which they have to arrive: who, what they may do, and then the Server that refuses the rest.
	linkerdGVRs = []schema.GroupVersionResource{identityGVR, addressGVR, admitGVR, serverGVR}

	linkerdContainers = []string{"linkerd-init", "linkerd-network-validator", "linkerd-proxy"}
)

// linkerd is what we know about a running Linkerd.
type linkerd struct {
	home     string            // where its control plane runs
	control  []string          // and its services
	fallback string            // what applies to a port without a Server, if nobody says otherwise
	opaque   string            // ports where the server may speak first
	out      map[string]string // namespaces that aren't in the mesh, or only partly, and why
	rules    map[string]string // namespaces with rules of their own, and why ours can't be next to them
	rulesBy  map[string]string // and the name of one
	viz      string            // the namespace of its dashboard, which reads every proxy's numbers
	spaces   map[string]map[string]string
	doors    map[string]bool // ports where one of our rules already lets in callers without an identity
}

// inLinkerd reports whether calls to and from a pod go through Linkerd.
func inLinkerd(p *corev1.Pod) bool {
	proxy := func(c corev1.Container) bool { return c.Name == "linkerd-proxy" }
	return slices.ContainsFunc(p.Spec.Containers, proxy) || slices.ContainsFunc(p.Spec.InitContainers, proxy)
}

// injects tells whether an annotation asks for a proxy.
func injects(v string) bool { return v == "enabled" || v == "ingress" }

// outOfLinkerd finds the namespaces whose calls aren't all protected by Linkerd.
func outOfLinkerd(nss []corev1.Namespace, pods []corev1.Pod) map[string]string {
	out := map[string]string{}
	for _, ns := range nss {
		wants := injects(ns.Annotations[linkerdInject])
		if !wants {
			out[ns.Name] = "It isn't in the mesh."
		}
		some, missing := false, ""
		for i, p := range pods {
			if p.Namespace != ns.Name || p.Spec.HostNetwork || p.DeletionTimestamp != nil || strings.HasPrefix(p.Name, testPrefix) ||
				p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
				continue
			}
			if some = true; !inLinkerd(&pods[i]) {
				missing = p.Name
			}
		}
		switch {
		case some && missing == "": // for example, because its pods ask for it themselves
			delete(out, ns.Name)
		case wants && missing != "":
			out[ns.Name] = missing + " isn't in the mesh yet. Restart it, so that Linkerd can add its proxy."
		}
	}
	return out
}

// linkerdNow reads how Linkerd is set up, without the rest of the network.
func (c *Cluster) linkerdNow(ctx context.Context) (*linkerd, error) {
	if !c.serves(serverGVR) {
		return nil, nil
	}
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
	return c.readLinkerd(ctx, n, pods.Items)
}

// readLinkerd reads how Linkerd is set up. It returns nil if there's no Linkerd here that we can work with.
func (c *Cluster) readLinkerd(ctx context.Context, n *Network, pods []corev1.Pod) (*linkerd, error) {
	for _, gvr := range linkerdGVRs {
		if !c.serves(gvr) {
			return nil, nil
		}
	}
	m := &linkerd{rules: map[string]string{}, rulesBy: map[string]string{}, spaces: map[string]map[string]string{}, doors: map[string]bool{}}
	for _, k := range slices.Sorted(maps.Keys(n.services)) {
		s := n.services[k]
		switch part := s.Spec.Selector["linkerd.io/control-plane-component"]; {
		case part == "identity" || part == "destination":
			if m.home = cmp.Or(m.home, s.Namespace); s.Namespace == m.home && s.Name != "linkerd-policy-validator" && s.Name != "linkerd-sp-validator" {
				m.control = append(m.control, k)
			}
		case s.Spec.Selector["linkerd.io/extension"] == "viz":
			m.viz = s.Namespace
		}
	}
	if m.home == "" {
		return nil, nil
	}
	cm, err := c.kube.CoreV1().ConfigMaps(m.home).Get(ctx, "linkerd-config", metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("read Linkerd's settings: %w", err)
	}
	var values struct {
		Proxy struct{ DefaultInboundPolicy, OpaquePorts string }
	}
	if err := yaml.Unmarshal([]byte(cm.Data["values"]), &values); err != nil {
		return nil, fmt.Errorf("read Linkerd's settings: %w", err)
	}
	m.fallback, m.opaque = cmp.Or(values.Proxy.DefaultInboundPolicy, "all-unauthenticated"), values.Proxy.OpaquePorts

	nss, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list namespaces: %w", err)
	}
	for _, x := range nss.Items {
		m.spaces[x.Name] = x.Annotations
	}
	m.out = outOfLinkerd(nss.Items, pods)
	for _, gvr := range []schema.GroupVersionResource{serverGVR, admitGVR, oldAdmitGVR} {
		if _, err := c.each(ctx, gvr, func(o unstructured.Unstructured) { m.limits(o) }); err != nil {
			return nil, err
		}
	}
	return m, nil
}

// limits notes someone else's rule about who may call.
func (m *linkerd) limits(o unstructured.Unstructured) {
	ns := o.GetNamespace()
	if ours(&o) && strings.HasSuffix(o.GetName(), anyoneEnding) {
		m.doors[ns+"/"+strings.TrimSuffix(o.GetName(), anyoneEnding)] = true
	}
	if ours(&o) || m.rules[ns] != "" {
		return
	}
	switch o.GetKind() {
	case "Server":
		m.rules[ns] = "It already has a Server of its own, " + o.GetName() + ". Where two name the same port, Linkerd uses the older one."
	case "ServerAuthorization", "AuthorizationPolicy":
		if o.GetKind() == "AuthorizationPolicy" && str(o.Object, "spec", "targetRef", "kind") != "Namespace" {
			return // it's about one Server or route of theirs
		}
		m.rules[ns] = "It already has a rule for who may call, " + o.GetName() + ". That would also count for our Servers, and loosen them."
	}
	if m.rules[ns] != "" {
		m.rulesBy[ns] = o.GetName()
	}
}

// meshOut returns the namespaces that aren't in the mesh, whichever mesh this is.
func (n *Network) meshOut() map[string]string {
	switch {
	case n.istio != nil:
		return n.istio.out
	case n.linkerd != nil:
		return n.linkerd.out
	}
	return nil
}

// meshName is the mesh that we can work with, or "".
func (n *Network) meshName() string {
	switch {
	case n == nil:
	case n.istio != nil:
		return "Istio"
	case n.linkerd != nil:
		return "Linkerd"
	}
	return ""
}

// tunnel is the port that carries calls between apps in the mesh, or 0 if they use their own ports.
func (n *Network) tunnel() int {
	switch {
	case n.istio != nil && n.istio.ambient:
		return tunnelPort
	case n.linkerd != nil:
		return linkerdPort
	}
	return 0
}

// setting reads one of Linkerd's annotations for an app. What its pods say counts more than its namespace.
func (m *linkerd) setting(w Workload, name string) string {
	return cmp.Or(w.Annotations[linkerdConfig+name], m.spaces[w.Namespace][linkerdConfig+name])
}

// inPorts tells whether a port is in a list such as "25,3306,8000-8080".
func inPorts(list string, p int) bool {
	for _, x := range strings.Split(list, ",") {
		from, to, isRange := strings.Cut(strings.TrimSpace(x), "-")
		a, err := strconv.Atoi(from)
		if err != nil {
			continue
		}
		b := a
		if isRange {
			if b, err = strconv.Atoi(to); err != nil {
				continue
			}
		}
		if a <= p && p <= b {
			return true
		}
	}
	return false
}

// protocol says how Linkerd must read a port, so that our Server doesn't change what was set up before.
func (m *linkerd) protocol(w Workload, p int, services []corev1.Service) string {
	list := m.setting(w, "opaque-ports")
	for _, s := range services {
		if x := s.Annotations[linkerdConfig+"opaque-ports"]; x != "" && len(w.Selector) > 0 {
			list += "," + x
		}
	}
	if strings.Trim(list, ",") == "" {
		list = m.opaque
	}
	if inPorts(list, p) {
		return "opaque"
	}
	return "unknown"
}

// proves tells whether an app can show Linkerd who it is when it calls a port.
func (m *linkerd) proves(w Workload, port int) bool {
	return m.out[w.Namespace] == "" && !onItsNode(w) && !inPorts(m.setting(w, "skip-outbound-ports"), port)
}

// linkerdObject makes one of Linkerd's objects, with our label.
func linkerdObject(gvr schema.GroupVersionResource, kind, ns, name string, spec map[string]any) *unstructured.Unstructured {
	return meshPolicy(gvr, kind, ns, name, spec)
}

// server is the rule for one port of an app. policy says what happens to a call that nothing allows.
func server(ns, name string, pods map[string]any, port any, protocol, policy string) *unstructured.Unstructured {
	return linkerdObject(serverGVR, "Server", ns, name, map[string]any{"podSelector": pods, "port": port, "proxyProtocol": protocol, "accessPolicy": policy})
}

// admits allows what an authentication describes to call a Server.
func admits(ns, name, server, kind, who string) *unstructured.Unstructured {
	return linkerdObject(admitGVR, "AuthorizationPolicy", ns, name, map[string]any{
		"targetRef":                  map[string]any{"group": admitGVR.Group, "kind": "Server", "name": server},
		"requiredAuthenticationRefs": []any{map[string]any{"group": admitGVR.Group, "kind": kind, "name": who}},
	})
}

// callerSet is a set of callers in the mesh: whole namespaces, and single accounts.
type callerSet struct {
	all      bool // everyone in the mesh
	spaces   []string
	accounts []string // as namespace/account
}

// spec is the same for Linkerd. It names accounts instead of identities, so it doesn't matter what the mesh is called.
func (k callerSet) spec() map[string]any {
	if k.all {
		return map[string]any{"identities": []any{"*"}}
	}
	var l []any
	for _, s := range slices.Compact(slices.Sorted(slices.Values(k.spaces))) {
		l = append(l, map[string]any{"kind": "Namespace", "name": s})
	}
	for _, s := range slices.Compact(slices.Sorted(slices.Values(k.accounts))) {
		ns, name, _ := strings.Cut(s, "/")
		if !slices.Contains(k.spaces, ns) {
			l = append(l, map[string]any{"kind": "ServiceAccount", "name": name, "namespace": ns})
		}
	}
	return map[string]any{"identityRefs": l}
}

// everywhere matches every address, so also callers without an identity.
func everywhere(ns string) *unstructured.Unstructured {
	return linkerdObject(addressGVR, "NetworkAuthentication", ns, anyonePolicy, map[string]any{"networks": []any{map[string]any{"cidr": "0.0.0.0/0"}, map[string]any{"cidr": "::/0"}}})
}

// gate is one port of an app: who may call it.
type gate struct {
	callerSet
	anyone bool
}

// joinLinkerd are the commands that put a namespace into the mesh.
func joinLinkerd(ns string) string {
	return "kubectl annotate namespace " + ns + " " + linkerdInject + "=enabled --overwrite\n" + restartAll(ns)
}

// restartAll restarts every app of a namespace.
func restartAll(ns string) string {
	return "kubectl rollout restart deployment,statefulset,daemonset -n " + ns
}

// strictDefault tells whether a pod's own setting already refuses callers that can't prove who they are.
func strictDefault(p string) bool {
	return p == "deny" || p == "all-authenticated" || p == "cluster-authenticated"
}

// CanRestore says whether the cluster's apps can live without our rules, before anything is taken away.
//
// If someone followed our commands and closed the ports that nobody mentions, Linkerd refuses each call that no
// rule allows, and ours are those rules. Without them, the whole namespace would stop answering.
func (c *Cluster) CanRestore(ctx context.Context, to Snapshot) error {
	now, err := c.managed(ctx)
	if err != nil {
		return err
	}
	return c.stillAnswer(ctx, now, to)
}

// stillAnswer returns an error if a namespace would stop answering when our rules go from now to another state.
func (c *Cluster) stillAnswer(ctx context.Context, now, to Snapshot) error {
	loses := map[string]bool{}
	for _, o := range now {
		if o.GetKind() == "Server" {
			loses[o.GetNamespace()] = true
		}
	}
	for _, o := range to {
		if o.GetKind() == "Server" {
			delete(loses, o.GetNamespace())
		}
	}
	for _, name := range slices.Sorted(maps.Keys(loses)) {
		ns, err := c.kube.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read namespace %s: %w", name, err)
		}
		was, ours := ns.Annotations[closedNote]
		if !ours { // it was like that before us, or it isn't closed
			continue
		}
		pods, err := c.kube.CoreV1().Pods(name).List(ctx, metav1.ListOptions{})
		if err != nil {
			return fmt.Errorf("list pods in %s: %w", name, err)
		}
		if !slices.ContainsFunc(pods.Items, func(p corev1.Pod) bool { return p.DeletionTimestamp == nil && strictDefault(startedWith(&p)) }) {
			continue
		}
		back := defaultPolicy + "-"
		if was != "" {
			back = defaultPolicy + "=" + was + " --overwrite"
		}
		return fmt.Errorf("nothing was changed, because %s would stop answering. You closed the ports there that nobody mentions, so Linkerd refuses every call without a rule, and these are its rules. Open them again first, wait until the apps have restarted, and then try again:\nkubectl annotate namespace %s %s\n%s", name, name, back, restartAll(name))
	}
	return nil
}

// startedWith is what a pod's proxy does on a port without a rule. It learns that once, when it starts.
func startedWith(p *corev1.Pod) string {
	for _, x := range slices.Concat(p.Spec.Containers, p.Spec.InitContainers) {
		for _, e := range x.Env {
			if x.Name == "linkerd-proxy" && e.Name == "LINKERD2_PROXY_INBOUND_DEFAULT_POLICY" {
				return e.Value
			}
		}
	}
	return ""
}

// linkerdFor works out Linkerd's rules for every namespace that has apps.
func linkerdFor(ws []Workload, c Choices, n *Network) ([]NamespaceMesh, []*unstructured.Unstructured) {
	m, out := n.linkerd, []NamespaceMesh{}
	var ps []*unstructured.Unstructured
	byID, spaces := map[string]Workload{}, []string{}
	for _, w := range ws {
		byID[w.id()], spaces = w, append(spaces, w.Namespace)
	}
	slices.Sort(spaces)
	for _, ns := range slices.Compact(spaces) {
		if clusterSpace(ns) {
			continue
		}
		r := NamespaceMesh{Namespace: ns, Plain: []Opening{}, Open: []Opening{}, Shared: []SharedAccount{}}
		metrics, _ := n.allowMetrics(ns)
		switch {
		case m.out[ns] != "":
			r.EncryptWhy, r.Join = m.out[ns], joinLinkerd(ns)
		case m.rules[ns] != "":
			r.EncryptWhy = m.rules[ns]
		case n.shared[""] != "" || n.shared[ns] != "" || n.run[ns] != "":
			r.EncryptWhy = n.shared[""] + cmp.Or(n.shared[ns], n.run[ns]) + " We can't tell whether that's in the mesh."
		case metrics != nil && slices.ContainsFunc(metrics.From, func(s string) bool { return m.out[s] != "" }):
			r.EncryptWhy = metrics.Why + " What collects them isn't in the mesh, so it would be refused."
		}
		if r.Encrypt = r.EncryptWhy == ""; !r.Encrypt {
			r.LimitWhy = "Without encryption, a caller can't prove who it is."
			out = append(out, r)
			continue
		}
		r.Report = slices.Contains(c.AuditNamespaces, ns)
		r.Limit = c.Mesh == MeshLimit || c.Mesh == MeshApp
		if c.Mesh == MeshApp {
			r.AppsWhy = n.notByApp(ns, ws)
			r.Apps = r.AppsWhy == ""
		}
		gates := m.gatesOf(ns, ws, c, n, &r, metrics, byID)
		if r.Apps {
			r.Shared = sharedAccounts(ns, ws)
		}
		ps = append(ps, m.write(ns, ws, n, r, gates, metrics)...)
		r.Rest, r.RestFix = m.rest(ns, ws, r, gates)
		out = append(out, r)
	}
	return out, ps
}

// portName is what our rules for one port of an app are called.
func portName(w Workload, p int) string { return fmt.Sprintf("%s-%d", appPolicyName(w), p) }

// gatesOf finds who may call each port of each app in a namespace, and says it in words.
func (m *linkerd) gatesOf(ns string, ws []Workload, c Choices, n *Network, r *NamespaceMesh, metrics *Opening, byID map[string]Workload) map[string]map[int]*gate {
	gates := map[string]map[int]*gate{}
	at := func(w Workload, p int) *gate {
		if gates[w.id()] == nil {
			gates[w.id()] = map[int]*gate{}
		}
		g := gates[w.id()][p]
		if g == nil {
			g = &gate{}
			if r.Apps {
				g.accounts = []string{ns + "/" + account(w)} // its own copies
			} else {
				g.spaces = []string{ns}
			}
			if metrics != nil {
				g.spaces = append(g.spaces, metrics.From...)
			}
			gates[w.id()][p] = g
		}
		return g
	}
	mine := func(w Workload) bool { return w.Namespace == ns && len(w.Selector) > 0 && !onItsNode(w) }
	for _, w := range ws {
		if mine(w) {
			for _, p := range listens(w) {
				at(w, int(p))
			}
		}
	}
	for _, k := range slices.Sorted(maps.Keys(n.services)) { // also those that only the namespace itself uses
		x := callers{service: n.services[k]}
		if x.service.Namespace != ns || len(x.service.Spec.Selector) == 0 {
			continue
		}
		ports, _ := tcpPorts(x.service, ws)
		for _, w := range ws {
			for _, p := range ports {
				if mine(w) && x.reaches(w) {
					at(w, p)
				}
			}
		}
	}
	for _, x := range n.callersOf(ns, ws, r.Apps, m.out) {
		r.Open = append(r.Open, x.words)
		told := false
		for _, w := range ws {
			if !mine(w) || !x.reaches(w) {
				continue
			}
			ports := x.ports
			if !x.sure || len(ports) == 0 { // a name that we can't find: then these callers may use every port we know
				ports = slices.Collect(maps.Keys(gates[w.id()]))
			}
			for _, p := range ports {
				g, open := at(w, p), x.open
				g.spaces = append(g.spaces, x.spaces...)
				for _, a := range x.apps {
					if g.accounts = append(g.accounts, a.Namespace+"/"+account(a)); !m.proves(a, p) {
						open = true
					}
				}
				for _, a := range ws { // one of the namespace's apps may go around Linkerd
					open = open || (slices.Contains(x.spaces, a.Namespace) && inPorts(m.setting(a, "skip-outbound-ports"), p))
				}
				// Where the pods only accept encrypted calls by themselves, ours would loosen that. Unless we did
				// so before: then that caller works today, and still has to.
				strict := strings.HasSuffix(m.usual(w), "-authenticated") && !m.doors[ns+"/"+portName(w, p)]
				if open && !strict {
					if g.anyone = true; !told {
						told = true
						r.Plain = append(r.Plain, Opening{Service: x.service.Name, From: []string{}, Why: x.words.Why})
					}
				}
			}
		}
	}
	// A connection that you opened also gets in where the pods require encryption: you asked for it.
	for _, l := range linksInto(ns, n.opened(c.Links), byID) {
		to := byID[l.To]
		if !mine(to) {
			continue
		}
		g, o := at(to, int(l.Port)), Opening{Service: fmt.Sprintf("%s, port %d", to.Name, l.Port), From: []string{}, Why: l.because()}
		switch from, app := byID[l.From]; {
		case l.From == Anyone:
			g.anyone = true
		case app && m.proves(from, int(l.Port)):
			g.accounts, o.From = append(g.accounts, from.Namespace+"/"+account(from)), append(o.From, l.caller())
		case !app && m.out[l.From] == "":
			g.spaces, o.From = append(g.spaces, l.From), append(o.From, l.caller())
		default:
			g.anyone = true
			o.Why += " " + l.atStart() + " can't prove who it is, because it isn't in the mesh."
		}
		if g.anyone {
			r.Plain = append(r.Plain, o)
		}
		r.Open = append(r.Open, o)
	}
	for _, w := range ws {
		if skip := m.setting(w, "skip-inbound-ports"); mine(w) && skip != "" {
			r.Plain = append(r.Plain, Opening{Service: w.Name + ", port " + skip, From: []string{}, Why: "An annotation tells Linkerd to leave this port alone, so no rule of ours counts there."})
		}
	}
	if metrics != nil {
		r.Open = append(r.Open, *metrics)
	}
	if !r.Limit {
		r.Open = []Opening{}
	}
	return gates
}

// write turns the ports of a namespace into Linkerd's rules. Those that refuse come last, so that nobody is cut
// off in between.
func (m *linkerd) write(ns string, ws []Workload, n *Network, r NamespaceMesh, gates map[string]map[int]*gate, metrics *Opening) []*unstructured.Unstructured {
	var who, allow, servers []*unstructured.Unstructured
	refuse := "deny"
	if r.Report {
		refuse = "audit"
	}
	anyone := false
	add := func(name string, pods map[string]any, port any, protocol string, g gate) {
		if g.anyone {
			anyone = true
			allow = append(allow, admits(ns, name+anyoneEnding, name, "NetworkAuthentication", anyonePolicy))
		} else {
			who = append(who, linkerdObject(identityGVR, "MeshTLSAuthentication", ns, name, g.spec()))
			allow = append(allow, admits(ns, name, name, "MeshTLSAuthentication", name))
		}
		servers = append(servers, server(ns, name, pods, port, protocol, refuse))
	}
	for _, w := range ws {
		var services []corev1.Service
		for _, k := range slices.Sorted(maps.Keys(n.services)) {
			if x := (callers{service: n.services[k]}); len(x.service.Spec.Selector) > 0 && x.reaches(w) {
				services = append(services, x.service)
			}
		}
		for _, p := range slices.Sorted(maps.Keys(gates[w.id()])) {
			if inPorts(m.setting(w, "skip-inbound-ports"), p) {
				continue
			}
			g := *gates[w.id()][p]
			if !r.Limit {
				g.callerSet = callerSet{all: true}
			}
			add(portName(w, p), selects(w.Selector), int64(p), m.protocol(w, p, services), g)
		}
	}
	if n.solver { // it answers Let's Encrypt, which has no identity
		add(solverCalls, selects(map[string]string{solverLabel: "true"}), int64(8089), "unknown", gate{anyone: true})
	}
	// Each proxy also has a port that shows its own numbers, such as who calls whom.
	if numbers := (callerSet{spaces: m.readers(metrics)}); r.Limit && len(gates) > 0 {
		if len(numbers.spaces) == 0 {
			servers = append(servers, server(ns, proxyPolicy, map[string]any{}, linkerdAdmin, "HTTP/1", refuse))
		} else {
			add(proxyPolicy, map[string]any{}, linkerdAdmin, "HTTP/1", gate{callerSet: numbers})
		}
	}
	if anyone {
		who = append(who, everywhere(ns))
	}
	return slices.Concat(who, allow, servers)
}

// readers are the namespaces that may read the numbers of each proxy.
func (m *linkerd) readers(metrics *Opening) (out []string) {
	if m.viz != "" {
		out = append(out, m.viz)
	}
	if metrics != nil {
		out = append(out, metrics.From...)
	}
	return out
}

// usual is what applies to an app's ports without a Server.
func (m *linkerd) usual(w Workload) string {
	return cmp.Or(m.setting(w, "default-inbound-policy"), m.fallback)
}

// rest says what happens to ports that nobody told us about, and how to close them.
//
// Linkerd only keeps the rules at hand for the ports that a pod's definition names. For any other port, it asks
// for them when a call comes in, and until then does what the pod started with. If that's "refuse", each call
// after a short pause is lost. So the definition has to name every port in use before the rest is closed.
func (m *linkerd) rest(ns string, ws []Workload, r NamespaceMesh, gates map[string]map[int]*gate) (why, fix string) {
	if r.Report {
		return "", ""
	}
	want := "all-authenticated"
	if r.Limit {
		want = "deny"
	}
	var open, unnamed, lost, steps []string
	for _, w := range ws {
		if w.Namespace != ns || onItsNode(w) {
			continue
		}
		usual := m.usual(w)
		if usual != "deny" && (r.Limit || !strictDefault(usual)) {
			open = append(open, w.Name)
		}
		var ports []int
		for _, p := range slices.Sorted(maps.Keys(gates[w.id()])) {
			if !slices.Contains(listens(w), int32(p)) && !inPorts(m.setting(w, "skip-inbound-ports"), p) {
				ports = append(ports, p)
			}
		}
		if len(ports) == 0 {
			continue
		}
		if unnamed = append(unnamed, w.Name); strictDefault(usual) {
			lost = append(lost, w.Name)
		}
		if x := namePorts(w, ports); x != "" {
			steps = append(steps, x)
		}
	}
	if len(open) > 0 {
		why = "Our rules cover every port that an app or a service names. If one of these apps also listens on a port that nobody mentions, that one stays open: " + few3(open) + "."
		steps = append(steps, m.closeRest(ns, want))
	} else if len(lost) == 0 {
		return "", ""
	}
	if len(lost) > 0 {
		why = strings.TrimSpace(why + " Linkerd refuses calls to these apps now and then, because their own definition doesn't name the port that others use: " + few3(lost) + ".")
	} else if len(unnamed) > 0 {
		why += " First, the definition of " + few3(unnamed) + " has to name the port that others use, or Linkerd would refuse some of those calls too."
	}
	return why, strings.Join(steps, "\n")
}

// closeRest are the commands that change what happens to ports without a rule. They note what it was before, so
// that CanRestore can tell our doing from a team's own.
func (m *linkerd) closeRest(ns, want string) string {
	was, ok := m.spaces[ns][closedNote]
	if !ok {
		was = m.spaces[ns][defaultPolicy]
	}
	return "kubectl annotate namespace " + ns + " " + defaultPolicy + "=" + want + " " + closedNote + "=" + was + " --overwrite\n" + restartAll(ns)
}

// namePorts is the command that adds ports to an app's own definition. It's empty if nobody can patch that.
func namePorts(w Workload, ports []int) string {
	cs, _, _ := unstructured.NestedSlice(w.Pod, "spec", "containers")
	if len(cs) == 0 || w.Operator != "" || !slices.Contains([]string{"Deployment", "StatefulSet", "DaemonSet"}, w.Kind) {
		return ""
	}
	c, _ := cs[0].(map[string]any)
	var l []string
	for _, p := range ports {
		l = append(l, fmt.Sprintf(`{"containerPort":%d}`, p))
	}
	return fmt.Sprintf(`kubectl patch %s %s -n %s -p '{"spec":{"template":{"spec":{"containers":[{"name":"%s","ports":[%s]}]}}}}'`, strings.ToLower(w.Kind), w.Name, w.Namespace, str(c, "name"), strings.Join(l, ","))
}

// reachLinkerd lets proxies get their settings and certificates.
func (n *Network) reachLinkerd() (rules []any) {
	for _, k := range n.linkerd.control {
		r := n.reach(k)
		r["ports"] = append(podPorts(n.services[k]), port(int64(linkerdPort), "TCP"))
		if !slices.ContainsFunc(rules, func(x any) bool { return same(x, r) }) {
			rules = append(rules, r)
		}
	}
	return rules
}

// allowDashboard lets Linkerd's dashboard read the proxies of a namespace, and watch calls live.
func (n *Network) allowDashboard(ns string) *unstructured.Unstructured {
	return networkPolicy(ns, vizPolicy, map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Ingress"},
		"ingress": []any{map[string]any{"from": []any{fromSpaces([]string{n.linkerd.viz})}, "ports": []any{port(4190, "TCP"), port(4191, "TCP"), port(int64(linkerdPort), "TCP")}}}})
}

const vizPolicy = policyPrefix + "allow-linkerd-dashboard"
