package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
)

// "Deny by default": every app namespace refuses all connections, in and out, and then a second
// set of rules opens what the apps need. The cluster's own namespaces get no network rules,
// because cutting off name lookups or metrics there would break every app at once.

const (
	denyPolicy  = policyPrefix + "deny-all"
	outPolicy   = policyPrefix + "allow-out"
	newSpaces   = policyPrefix + "new-namespaces"
	pausePolicy = policyPrefix + "while-applying"

	// Kyverno puts its own mark on what it generates, and the generating policy's name here.
	generatedBy = "generate.kyverno.io/policy-name"

	localDNS = "169.254.20.10" // the usual address of a DNS cache on each node
)

// Exit is somewhere that a namespace may connect to.
type Exit struct {
	To  string `json:"to"`
	Why string `json:"why"`
}

// Namespaces of the cluster's own parts: its network, its disks, and what guards it.
var (
	clusterSpaces = append(slices.Clone(systemNamespaces), "gatekeeper-system", "istio-system", "longhorn-system", "metallb-system", "nirmata", "rook-ceph", "tigera-operator")
	// The usual homes of tools. They get limits, but only once we can see what they need. Closing
	// one the moment it's created would break the installation.
	toolSpaces = []string{"argocd", "cert-manager", "diamondkube", "envoy-gateway-system", "external-dns", "external-secrets", "flux-system", "haproxy-controller",
		"hashicorp-vault", "ingress-nginx", "keda", "kong", "monitoring", "nginx-gateway", "nginx-ingress", "projectcontour", "sealed-secrets", "traefik", "trivy-system", "vault", "vault-secrets-operator-system", "velero"}
	clusterPrefixes = []string{"calico-", "cilium", "gke-", "gmp-", "kube-", "linkerd", "openshift-"}
)

// clusterSpace tells whether a namespace belongs to the cluster itself. Closing one of those can stop everything.
func clusterSpace(ns string) bool {
	return slices.Contains(clusterSpaces, ns) || ns == "openshift" || slices.ContainsFunc(clusterPrefixes, func(p string) bool { return strings.HasPrefix(ns, p) })
}

// ours tells whether we made an object, or Kyverno did for us. Its name proves nothing: anyone can use that.
func ours(o interface{ GetLabels() map[string]string }) bool {
	l := o.GetLabels()
	return l[managedByLabel] == managedBy || l[generatedBy] == newSpaces
}

var (
	website = regexp.MustCompile(`https?://([a-zA-Z0-9][a-zA-Z0-9.-]*)(:[0-9]{1,5}\b)?`)
	ending  = regexp.MustCompile(`^[a-z]{2,}$`)
)

// sites finds addresses outside the cluster in some text: of websites, and of databases that someone else runs.
// It leaves out the usual port, 443.
func (n *Network) sites(text, ns string) {
	var found []string
	for _, m := range website.FindAllStringSubmatch(text, -1) {
		host := strings.ToLower(strings.TrimRight(m[1], ".-"))
		if !n.isOutside(host, false) {
			continue
		}
		if at := m[2]; at != "" && at != ":443" {
			host += at
		} else if at == "" && strings.HasPrefix(m[0], "http:") {
			host += ":80"
		}
		found = append(found, host)
	}
	for _, a := range n.awayIn(text) {
		found = append(found, a.site)
	}
	for _, s := range found {
		if !slices.Contains(n.outside[ns], s) {
			n.outside[ns] = append(n.outside[ns], s)
		}
	}
}

// isOutside tells whether a name or address is one outside the cluster. A database can also be at a plain
// address, or at a name that only a company's own network knows.
func (n *Network) isOutside(host string, data bool) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return data && !ip.IsLoopback() && !ip.IsUnspecified() && !slices.ContainsFunc(slices.Collect(maps.Values(n.services)), func(s corev1.Service) bool { return s.Spec.ClusterIP == host })
	}
	parts := strings.Split(host, ".")
	last := parts[len(parts)-1]
	if len(parts) < 2 || !ending.MatchString(last) { // a name in the cluster
		return false
	}
	_, inside := n.services[parts[1]+"/"+parts[0]]
	return !inside && !slices.Contains([]string{"local", "svc", "localhost", "test", "example"}, last) && (last != "internal" || data && !strings.HasSuffix(host, "docker.internal"))
}

// denyFacts reads what only "deny by default" needs.
func (c *Cluster) denyFacts(ctx context.Context, n *Network, ws []Workload, pods []corev1.Pod, ch Choices) error {
	all := metav1.ListOptions{}
	nss, err := c.kube.CoreV1().Namespaces().List(ctx, all)
	if err != nil {
		return fmt.Errorf("list namespaces: %w", err)
	}
	for _, x := range nss.Items {
		if x.DeletionTimestamp == nil && !strings.HasPrefix(x.Name, testPrefix) {
			n.spaces = append(n.spaces, x.Name)
		}
	}

	for _, k := range slices.Sorted(maps.Keys(n.services)) {
		s := n.services[k]
		if len(s.Spec.Selector) > 0 && slices.ContainsFunc(s.Spec.Ports, func(p corev1.ServicePort) bool { return p.Port == 53 && p.Protocol == corev1.ProtocolUDP }) {
			n.dns = append(n.dns, k)
		}
		if n.cilium != nil {
			n.portNames[k] = namedPorts(s, pods)
		}
		sel := labels.SelectorFromSet(s.Spec.Selector)
		n.onNode[k] = len(s.Spec.Selector) > 0 && slices.ContainsFunc(pods, func(p corev1.Pod) bool {
			return p.Namespace == s.Namespace && p.Spec.HostNetwork && sel.Matches(labels.Set(p.Labels))
		})
	}
	n.dnsCache = slices.ContainsFunc(pods, func(p corev1.Pod) bool { return p.Labels["k8s-app"] == "node-local-dns" })

	if n.api, err = c.kubernetesAt(ctx); err != nil {
		return err
	}
	for _, r := range ch.KubernetesRanges { // it may move there
		for _, a := range slices.Clone(n.api) {
			if x := (address{r, a.port}); !slices.Contains(n.api, x) {
				n.api = append(n.api, x)
			}
		}
	}

	crbs, err := c.kube.RbacV1().ClusterRoleBindings().List(ctx, all)
	if err != nil {
		return fmt.Errorf("list cluster role bindings: %w", err)
	}
	rbs, err := c.kube.RbacV1().RoleBindings("").List(ctx, all)
	if err != nil {
		return fmt.Errorf("list role bindings: %w", err)
	}
	account := func(s rbacv1.Subject, ns string) string {
		if s.Kind == rbacv1.ServiceAccountKind {
			if s.Namespace != "" {
				ns = s.Namespace
			}
			return ns + "/" + s.Name
		}
		if s.Kind == rbacv1.GroupKind {
			if g, ok := strings.CutPrefix(s.Name, "system:serviceaccounts:"); ok {
				return g + "/*"
			}
		}
		return ""
	}
	some, everywhere := map[string]bool{}, map[string]bool{}
	for _, b := range crbs.Items {
		where := everywhere
		if b.RoleRef.Name == "system:auth-delegator" { // it may only ask who someone is
			where = some
		}
		for _, s := range b.Subjects {
			where[account(s, "")] = true
		}
	}
	for _, b := range rbs.Items {
		for _, s := range b.Subjects {
			some[account(s, b.Namespace)] = true
		}
	}
	for _, w := range ws {
		if isScan(w) { // it works for the scanner, which is judged by itself
			continue
		}
		name := str(w.Pod, "spec", "serviceAccountName")
		if name == "" {
			name = "default"
		}
		me, group := w.Namespace+"/"+name, w.Namespace+"/*"
		if everywhere[me] || everywhere[group] || some[me] || some[group] {
			n.appTalks[w.id()] = "It has permission to use Kubernetes."
		}
		if t := toolOf(w); t != nil && (everywhere[me] || everywhere[group]) {
			n.talks[w.Namespace] = t.name + " works through Kubernetes."
		} else if r := runnerItself(w); r != nil && (everywhere[me] || everywhere[group]) {
			n.talks[w.Namespace] = w.Name + " works through Kubernetes, and connects to the databases that it runs."
		} else if everywhere[me] || everywhere[group] {
			n.wide[w.Namespace] = w.Name + " has permissions in the whole cluster, so it may connect to anything in it."
		} else if some[me] || some[group] {
			n.talks[w.Namespace] = w.Name + " has permission to use Kubernetes."
		}
	}
	return nil
}

// address is where something outside the network rules' names answers: an IP address, or a range of them, and
// a port.
type address struct {
	ip   string
	port int32
}

// cidr writes a single address as a range that holds only itself.
func (a address) cidr() string {
	if strings.Contains(a.ip, "/") { // it can be a range too
		return a.ip
	}
	if strings.Contains(a.ip, ":") {
		return a.ip + "/128"
	}
	return a.ip + "/32"
}

// block is a range of addresses in a network rule, with holes in it if you like.
func block(cidr string, except ...any) map[string]any {
	b := map[string]any{"cidr": cidr}
	if len(except) > 0 {
		b["except"] = except
	}
	return map[string]any{"ipBlock": b}
}

func port(p any, protocol string) map[string]any {
	return map[string]any{"port": p, "protocol": protocol}
}

// podPorts returns the ports of a service as its pods see them.
func podPorts(s corev1.Service) []any {
	var out []any
	for _, p := range s.Spec.Ports {
		var target any = int64(p.TargetPort.IntVal)
		if p.TargetPort.StrVal != "" {
			target = p.TargetPort.StrVal
		}
		out = append(out, port(target, string(p.Protocol)))
	}
	return out
}

// reach allows connections to the pods behind a service.
func (n *Network) reach(k string) map[string]any {
	s := n.services[k]
	labels := map[string]any{}
	for k, v := range s.Spec.Selector {
		labels[k] = v
	}
	to := []any{map[string]any{
		"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": s.Namespace}},
		"podSelector":       map[string]any{"matchLabels": labels}}}
	if n.onNode[k] && n.cilium == nil { // no rule can name a pod that uses its node's network
		to = append(to, block("0.0.0.0/0"), block("::/0"))
	}
	r := map[string]any{"to": to}
	if ports := podPorts(s); ports != nil {
		r["ports"] = ports
	}
	return r
}

// basics are what every app needs: name lookups, and its own namespace and Kubernetes if those are set.
func (n *Network) basics(own, api bool) []any {
	rules := []any{}
	if own {
		rules = append(rules, map[string]any{"to": []any{map[string]any{"podSelector": map[string]any{}}}})
	}
	var direct []any
	for _, k := range n.dns {
		rules = append(rules, n.reach(k))
		if ip := n.services[k].Spec.ClusterIP; ip != "" && ip != corev1.ClusterIPNone {
			direct = append(direct, block(address{ip: ip}.cidr()))
		}
	}
	if n.dnsCache {
		direct = append(direct, block(localDNS+"/32"))
	}
	if direct != nil {
		rules = append(rules, map[string]any{"to": direct, "ports": askPorts(53)})
	}
	rules = append(rules, toServers(n.servers)...)
	if api {
		for _, a := range n.api {
			rules = append(rules, map[string]any{"to": []any{block(a.cidr())}, "ports": []any{port(int64(a.port), "TCP")}})
		}
	}
	return append(rules, n.reachControl()...)
}

// Kubernetes leaves open whether a range of addresses also means the pods in it. On many networks it does.
const alsoPods = "On your network, this can include pods inside the cluster. Namespaces that are closed still refuse them."

// exits returns the rules for what a namespace may connect to, and the same in words.
func (n *Network) exits(ns string, open, byApp bool) ([]Exit, *unstructured.Unstructured) {
	out := append([]Exit{{"Its own namespace", "Apps in one namespace usually belong together."}}, n.nameExits(ns)...)
	if byApp { // each app has its own rule for the rest
		out = out[1:]
	}
	api := n.talks[ns] != "" && len(n.api) > 0 && !byApp
	if api {
		out = append(out, Exit{"Kubernetes", n.talks[ns]})
	}
	if mesh := n.meshName(); mesh != "" {
		out = append(out, Exit{mesh, "Its proxies get their settings and certificates there."})
	}
	rules := append(n.basics(!byApp, api), toServers(n.serversFor(ns)[len(n.servers):])...)
	for _, k := range slices.Sorted(maps.Keys(n.uses)) {
		s, ok := n.services[k]
		if !ok || len(s.Spec.Selector) == 0 || s.Namespace == ns {
			continue
		}
		for _, u := range n.uses[k] {
			if u.from == ns && !byApp {
				out = append(out, Exit{s.Name + " in " + s.Namespace, u.why})
				rules = append(rules, n.reach(k))
			}
		}
	}
	t := n.tools[ns]
	if t.everyApp != "" {
		out = append(out, Exit{"Every app in the cluster", t.everyApp})
		rules = append(rules, map[string]any{"to": []any{map[string]any{"namespaceSelector": map[string]any{}}}})
	}
	if why := n.cloud[ns]; why != "" {
		out = append(out, Exit{"The cloud's credentials", why})
		rules = append(rules, map[string]any{"to": []any{block(cloudAddress + "/32"), block("169.254.169.252/32")}})
	}
	if n.podIdentity[ns] {
		out = append(out, Exit{"EKS Pod Identity", "Apps here get their own AWS credentials from Amazon's agent on the node. That's not the node's own access."})
		rules = append(rules, map[string]any{"to": []any{block(podIdentityAddress + "/32"), block(podIdentityAddress6 + "/128")}, "ports": []any{port(int64(80), "TCP")}})
	}
	also := " " + alsoPods
	if n.cilium != nil { // it never takes a pod for an address
		also = ""
	}
	if open {
		out = append(out, Exit{"Everything outside the cluster", "You allowed it. Only the cloud's credentials stay out of reach." + also})
		rules = append(rules, outside(nil))
	} else {
		for _, x := range t.needs {
			out = append(out, Exit{x.to, x.why + also})
			rules = append(rules, outside(x.ports))
		}
	}
	return out, n.noteServers(networkPolicy(ns, outPolicy, map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Egress"}, "egress": rules}))
}

// pause allows everything in a namespace, in these directions, while other rules come or go.
func pause(ns string, in, out bool) *unstructured.Unstructured {
	types, spec := []any{}, map[string]any{"podSelector": map[string]any{}}
	if in {
		types, spec["ingress"] = append(types, "Ingress"), []any{map[string]any{}}
	}
	if out {
		types, spec["egress"] = append(types, "Egress"), []any{map[string]any{}}
	}
	spec["policyTypes"] = types
	return networkPolicy(ns, pausePolicy, spec)
}

// outside allows everything but the cloud's credentials.
func outside(ports []any) map[string]any {
	r := map[string]any{"to": []any{block("0.0.0.0/0", cloudAddress+"/32"), block("::/0", cloudAddress6+"/128")}}
	if ports != nil {
		r["ports"] = ports
	}
	return r
}

// denyAll closes a namespace. in says whether that's for both ways, or only for what goes out.
func denyAll(ns string, in bool) *unstructured.Unstructured {
	types := []any{"Ingress", "Egress"}
	if !in {
		types = types[1:]
	}
	return networkPolicy(ns, denyPolicy, map[string]any{"podSelector": map[string]any{}, "policyTypes": types})
}

func sameNamespace(ns string) *unstructured.Unstructured {
	return networkPolicy(ns, separatePolicy, map[string]any{
		"podSelector": map[string]any{}, "policyTypes": []any{"Ingress"},
		"ingress": []any{map[string]any{"from": []any{map[string]any{"podSelector": map[string]any{}}}}},
	})
}

// forNewNamespaces has Kyverno give each namespace created from now on the same start.
func (n *Network) forNewNamespaces(byApp bool) (*unstructured.Unstructured, error) {
	var rules []string
	start := []*unstructured.Unstructured{
		sameNamespace(""),
		networkPolicy("", outPolicy, map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Egress"}, "egress": n.basics(!byApp, !byApp)}),
		denyAll("", true),
	}
	if byApp {
		start = start[1:]
	}
	if n.solver {
		start = append(start, allowSolver(""))
	}
	if n.istio != nil && n.istio.ambient {
		start = append(start, allowHealthChecks(""))
	}
	if n.linkerd != nil && n.linkerd.viz != "" {
		start = append(start, n.allowDashboard(""))
	}
	n.overMesh(start)
	for _, o := range start {
		name, spec := o.GetName(), o.Object["spec"]
		b, err := json.Marshal(spec)
		if err != nil {
			return nil, err
		}
		// JSON is also how CEL writes maps and lists. Values of different types need dyn.
		rules = append(rules, fmt.Sprintf(`{"apiVersion": dyn("networking.k8s.io/v1"), "kind": dyn("NetworkPolicy"), "metadata": dyn({"name": %q, "namespace": string(object.metadata.name)}), "spec": dyn(json.unmarshal(%s))}`, name, celString(string(b))))
	}
	names, err := json.Marshal(slices.Concat(clusterSpaces, toolSpaces))
	if err != nil {
		return nil, err
	}
	skip := []string{"object.metadata.name in " + string(names), "object.metadata.name == 'openshift'",
		fmt.Sprintf("(object.metadata.name.startsWith('%s') && has(object.metadata.labels) && '%s' in object.metadata.labels && object.metadata.labels['%s'] == '%s')", testPrefix, managedByLabel, managedByLabel, managedBy)}
	for _, p := range clusterPrefixes {
		skip = append(skip, "object.metadata.name.startsWith('"+p+"')")
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": generatingGVR.GroupVersion().String(), "kind": "GeneratingPolicy",
		"metadata": map[string]any{"name": newSpaces, "labels": map[string]any{managedByLabel: managedBy},
			"annotations": map[string]any{"policies.kyverno.io/title": "New namespaces deny connections by default"}},
		"spec": map[string]any{
			"matchConstraints": map[string]any{"resourceRules": []any{map[string]any{
				"apiGroups": []any{""}, "apiVersions": []any{"v1"}, "operations": []any{"CREATE"}, "resources": []any{"namespaces"}}}},
			"matchConditions": []any{map[string]any{"name": "app-namespace", "expression": "!(" + strings.Join(skip, " || ") + ")"}},
			"variables":       []any{map[string]any{"name": "rules", "expression": "[" + strings.Join(rules, ", ") + "]"}},
			"generate":        []any{map[string]any{"expression": "generator.apply(object.metadata.name, variables.rules)"}},
		},
	}}, nil
}

// celString puts text into an expression of Kubernetes' rule language, so that it can't end the string.
func celString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// copies says how many copies of an app exist, how many of them work, and whether someone is replacing
// them with newer ones.
type copies struct {
	ready, all int32
	updating   bool
}

// work says whether every copy works, and there is one.
func (c copies) work() bool { return c.ready > 0 && c.ready >= c.all }

// compare finds the first app that worked before and lost a copy since. Or else the first one that isn't
// complete yet because someone updates it or makes it bigger. That's no sign that our rules broke it.
func compare(before, now map[string]copies) (broken, starting string) {
	for _, k := range slices.Sorted(maps.Keys(before)) {
		is, exists := now[k]
		switch {
		case !before[k].work() || !exists || is.work():
		case !is.updating && (is.ready == 0 || is.ready < before[k].ready):
			return k, ""
		case starting == "":
			starting = k
		}
	}
	return "", starting
}

// running lists the apps, and how often each of their pods restarted.
func (c *Cluster) running(ctx context.Context) (apps map[string]copies, restarts map[string]int32, err error) {
	apps, restarts = map[string]copies{}, map[string]int32{}
	o := metav1.ListOptions{}
	// An app that someone is deleting stops by itself. That's not because of our rules.
	nss, err := c.kube.CoreV1().Namespaces().List(ctx, o)
	if err != nil {
		return nil, nil, err
	}
	leaving := map[string]bool{}
	for _, n := range nss.Items {
		leaving[n.Name] = n.DeletionTimestamp != nil
	}
	deps, err := c.kube.AppsV1().Deployments("").List(ctx, o)
	if err != nil {
		return nil, nil, err
	}
	for _, d := range deps.Items {
		if leaving[d.Namespace] || d.DeletionTimestamp != nil {
			continue
		}
		apps[d.Namespace+"/"+d.Name] = copies{d.Status.ReadyReplicas, d.Status.Replicas, d.Status.UpdatedReplicas < d.Status.Replicas}
	}
	sets, err := c.kube.AppsV1().StatefulSets("").List(ctx, o)
	if err != nil {
		return nil, nil, err
	}
	for _, s := range sets.Items {
		if leaving[s.Namespace] || s.DeletionTimestamp != nil {
			continue
		}
		apps[s.Namespace+"/"+s.Name] = copies{s.Status.ReadyReplicas, s.Status.Replicas, s.Status.UpdatedReplicas < s.Status.Replicas}
	}
	pods, err := c.kube.CoreV1().Pods("").List(ctx, o)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range pods.Items {
		if !ready(&p) {
			continue
		}
		for _, s := range p.Status.ContainerStatuses {
			restarts[p.Namespace+"/"+p.Name] += s.RestartCount
		}
	}
	return apps, restarts, nil
}

// outOfMemory says so if an app or a pod was stopped because it needed more memory than it may use.
// That can follow from new rules, when a tool has to look at every app again. But the rules didn't cut it off.
func (c *Cluster) outOfMemory(ctx context.Context, app string) string {
	ns, name, _ := strings.Cut(app, "/")
	l, err := c.kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return ""
	}
	for _, p := range l.Items {
		if p.Name != name && !strings.HasPrefix(p.Name, name+"-") {
			continue
		}
		if most, yes := starved(p); yes {
			return fmt.Sprintf("%s ran out of memory after the change%s. Our rules didn't cut it off, but it may have had more to do. Give it more memory, and try again", app, most)
		}
	}
	return ""
}

// starved tells whether a container of a pod was last stopped for using too much memory.
func starved(p corev1.Pod) (limit string, yes bool) {
	for _, s := range slices.Concat(p.Status.ContainerStatuses, p.Status.InitContainerStatuses) {
		for _, x := range []corev1.ContainerState{s.State, s.LastTerminationState} {
			if x.Terminated == nil || x.Terminated.Reason != "OOMKilled" {
				continue
			}
			for _, c := range slices.Concat(p.Spec.Containers, p.Spec.InitContainers) {
				if m := c.Resources.Limits.Memory(); c.Name == s.Name && !m.IsZero() {
					limit = ". It may use " + m.String()
				}
			}
			return limit, true
		}
	}
	return "", false
}

// watchFor is long enough for three failed health checks at Kubernetes' usual pace.
const watchFor = 40 * time.Second

// startWithin is how much longer new copies may take, if an app gets some while we watch.
const startWithin = 80 * time.Second

// stillWorks watches the apps after a change, and names the first one that breaks.
func (c *Cluster) stillWorks(ctx context.Context, before map[string]copies, restarts map[string]int32) error {
	end, starting := time.Now().Add(watchFor), ""
	for late := end.Add(startWithin); time.Now().Before(end) || starting != ""; {
		if starting != "" && time.Now().After(late) {
			return fmt.Errorf("%s got new copies while we watched, and they don't start. Our rules may be why", starting)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(4 * time.Second):
		}
		now, again, err := c.running(ctx)
		if err != nil {
			return fmt.Errorf("we couldn't see whether your apps still work: %w", err)
		}
		var k string
		if k, starting = compare(before, now); k != "" {
			if m := c.outOfMemory(ctx, k); m != "" {
				return errors.New(m)
			}
			return fmt.Errorf("%s stopped working after the change", k)
		}
		for _, k := range slices.Sorted(maps.Keys(again)) {
			if was, known := restarts[k]; known && again[k] > was {
				if m := c.outOfMemory(ctx, k); m != "" {
					return errors.New(m)
				}
				return fmt.Errorf("%s restarted after the change", k)
			}
		}
	}
	return nil
}
