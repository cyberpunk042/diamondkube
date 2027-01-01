package guard

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// The cluster's own namespaces stay open, unless you close one on purpose. A mistake there can stop
// every app at once. So it only offers this where it knows every part, and what each one connects to.

const systemPrefix = policyPrefix + "system-"

// What a part of the cluster connects to, besides name lookups and its own namespace.
const (
	needAPI   = "Kubernetes"
	needNodes = "nodes" // on some ports
	needWorld = "outside"
	needNames = "name servers"
)

// systemPart is a part of the cluster itself that we know well enough to close its namespace: what it needs,
// by its label.
type systemPart struct {
	name  string
	label [2]string
	needs []string
	ports []int32 // for needNodes and needWorld
}

// Read in each project's own manifests and code, December 2026.
var systemParts = []systemPart{
	{"CoreDNS", [2]string{"k8s-app", "kube-dns"}, []string{needAPI, needNames}, nil},
	{"metrics-server", [2]string{"k8s-app", "metrics-server"}, []string{needAPI, needNodes}, []int32{10250}},
	{"metrics-server", [2]string{"app.kubernetes.io/name", "metrics-server"}, []string{needAPI, needNodes}, []int32{10250}},
	{"local-path-provisioner", [2]string{"app", "local-path-provisioner"}, []string{needAPI}, nil},
	{"Helm in K3s", [2]string{"helmcharts.helm.cattle.io/chart", ""}, []string{needAPI, needWorld}, []int32{443}},
	{"Kyverno", [2]string{"app.kubernetes.io/part-of", "kyverno"}, []string{needAPI}, nil},
	{"Hubble Relay", [2]string{"k8s-app", "hubble-relay"}, []string{needNodes}, []int32{4244}}, // it asks Cilium on each node
	{"KubeArmor's operator", [2]string{"kubearmor-app", "kubearmor-operator"}, []string{needAPI}, nil},
	{"KubeArmor's controller", [2]string{"kubearmor-app", "kubearmor-controller"}, []string{needAPI}, nil},
	{"KubeArmor's relay", [2]string{"kubearmor-app", "kubearmor-relay"}, []string{needAPI, needNodes}, []int32{32767}},
	{"KubeArmor's node check", [2]string{"kubearmor-app", "kubearmor-snitch"}, []string{needAPI}, nil},
	{"Tetragon's operator", [2]string{"app.kubernetes.io/name", "tetragon-operator"}, []string{needAPI}, nil},
	{"Istio's control plane", [2]string{"app", "istiod"}, []string{needAPI}, nil},
	{"Istio's node agent", [2]string{"k8s-app", "istio-cni-node"}, []string{needAPI}, nil},
	{"Istio's ztunnel", [2]string{"app", "ztunnel"}, []string{}, nil},
}

// partOf finds the known part of a cluster that has these labels. It's nil for all others.
func partOf(l map[string]string) *systemPart {
	for i, p := range systemParts {
		if v, ok := l[p.label[0]]; ok && (v == p.label[1] || p.label[1] == "") {
			return &systemParts[i]
		}
	}
	return nil
}

// makerOf names the tool that an app belongs to, or "" for one of your own. What a tool may do, and how
// its image is made, is its makers' choice.
func makerOf(w Workload) string {
	if t := toolOf(w); t != nil {
		return t.name
	}
	if t := nodeToolOf(w); t != nil {
		return t.name
	}
	if isScan(w) {
		return trivyOperator
	}
	if w.Labels["gateway.networking.k8s.io/gateway-name"] != "" && len(images(w)) > 0 && fromImage(images(w)[0], []string{"istio/proxyv2"}) {
		return "Istio's gateway"
	}
	if p := partOf(w.Labels); p != nil && clusterSpace(w.Namespace) {
		return p.name
	}
	return ""
}

// SystemPart is one part of the cluster, in the preview.
type SystemPart struct {
	Name  string   `json:"name"`
	Needs []string `json:"needs"`
}

// SystemSpace is the preview for one of the cluster's own namespaces.
type SystemSpace struct {
	Namespace string       `json:"namespace"`
	On        bool         `json:"on"`            // you chose it, and it can be closed
	Why       string       `json:"why,omitempty"` // why it can't be closed
	Parts     []SystemPart `json:"parts"`
	Open      []Opening    `json:"open"`
	OnNode    []string     `json:"onNode,omitempty"`
}

// systemPod is a running pod in one of the cluster's own namespaces.
type systemPod struct {
	name   string
	labels map[string]string
	host   bool
}

// systemPods sorts the running pods of the cluster's own namespaces.
func systemPods(pods []corev1.Pod) map[string][]systemPod {
	out := map[string][]systemPod{}
	for _, p := range pods {
		if !clusterSpace(p.Namespace) || p.Namespace == egressSpace || strings.HasPrefix(p.Name, testPrefix) || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		x := systemPod{podName(p), p.Labels, p.Spec.HostNetwork}
		if !slices.ContainsFunc(out[p.Namespace], func(o systemPod) bool { return o.name == x.name && o.host == x.host }) {
			out[p.Namespace] = append(out[p.Namespace], x)
		}
	}
	for _, l := range out {
		slices.SortFunc(l, func(a, b systemPod) int { return strings.Compare(a.name, b.name) })
	}
	return out
}

// podName is the name that a pod's owner gave it, without the random end.
func podName(p corev1.Pod) string {
	if len(p.OwnerReferences) == 0 {
		return p.Name
	}
	o := p.OwnerReferences[0]
	if h := p.Labels["pod-template-hash"]; o.Kind == "ReplicaSet" && h != "" {
		return strings.TrimSuffix(o.Name, "-"+h)
	}
	if o.Kind == "Node" {
		return strings.TrimSuffix(p.Name, "-"+p.Spec.NodeName)
	}
	return o.Name
}

var forwards = regexp.MustCompile(`(?m)^\s*forward\s+\S+\s+([^{\n]+)`)

// nameServerPorts reads where CoreDNS sends the questions that it can't answer.
func nameServerPorts(corefile string) []int32 {
	out := []int32{53}
	for _, m := range forwards.FindAllStringSubmatch(corefile, -1) {
		for _, to := range strings.Fields(m[1]) {
			to, tls := strings.CutPrefix(to, "tls://")
			usual := int32(53)
			if tls {
				usual = 853
			}
			if _, p, err := net.SplitHostPort(to); err == nil {
				if v, err := strconv.ParseInt(p, 10, 32); err == nil {
					usual = int32(v)
				}
			}
			out = append(out, usual)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// systemFor previews every namespace of the cluster's own, and writes the rules of those you chose.
func (n *Network) systemFor(c Choices) ([]SystemSpace, []*unstructured.Unstructured) {
	out := []SystemSpace{}
	if n == nil || !c.denies() || c.Trial {
		return out, nil
	}
	var ps []*unstructured.Unstructured
	for _, ns := range slices.Sorted(maps.Keys(n.system)) {
		s := SystemSpace{Namespace: ns, Parts: []SystemPart{}, Open: []Opening{}}
		parts := map[string]*systemPart{}
		var unknown []string
		for _, p := range n.system[ns] {
			x := partOf(p.labels)
			switch {
			case p.host:
				s.OnNode = append(s.OnNode, p.name)
			case x == nil:
				unknown = append(unknown, p.name)
			default:
				parts[x.name] = x
			}
		}
		switch {
		case len(parts)+len(unknown) == 0:
			s.Why = "Everything here uses its node's network, where no network rule applies."
		case len(unknown) > 0:
			s.Why = "We don't know what this needs to connect to: " + few3(unknown) + ". Closing it could stop your cluster."
		case n.foreign[ns] != "" || n.foreign[""] != "":
			s.Why = n.foreign[""] + n.foreign[ns]
		case n.shared[ns] != "" || n.shared[""] != "":
			s.Why = n.shared[""] + n.shared[ns]
		case n.mesh != "":
			s.Why = n.mesh
		case !n.findsNames() || len(n.api) == 0:
			s.Why = "We couldn't find where names are looked up, or where Kubernetes answers."
		}
		for _, name := range slices.Sorted(maps.Keys(parts)) {
			s.Parts = append(s.Parts, SystemPart{name, n.inWords(ns, parts[name])})
		}
		if s.Why != "" {
			out = append(out, s)
			continue
		}

		for _, k := range n.dns {
			if x := n.services[k]; x.Namespace == ns {
				n.use(ns, x.Name, "", "Every app looks up names here.")
			}
		}
		open, rules := n.openings(ns, nil)
		s.Open = open
		if o, p := n.allowMetrics(ns); o != nil {
			s.Open, rules = append(s.Open, *o), append(rules, p)
		}
		if n.istio != nil && n.istio.ambient {
			rules = append(rules, allowHealthChecks(ns))
		}
		if n.linkerd != nil && n.linkerd.viz != "" {
			rules = append(rules, n.allowDashboard(ns))
		}
		_, base := n.exits(ns, false, false)
		rules = append(rules, base)
		if x := n.always(false); n.cilium != nil && x != nil {
			rules = append(rules, ciliumPolicy(ns, reachPolicy, map[string]any{"egress": x}))
		}
		for _, name := range slices.Sorted(maps.Keys(parts)) {
			rules = append(rules, n.partRules(ns, parts[name])...)
		}
		n.overMesh(rules)
		if s.On = slices.Contains(c.System, ns); s.On {
			ps = append(append(ps, rules...), sameNamespace(ns), denyAll(ns, true))
		}
		out = append(out, s)
	}
	return out, ps
}

// worldPorts are the ports outside the cluster that a part uses. Kyverno reads signatures there.
func (n *Network) worldPorts(ns string, p *systemPart) []int32 {
	out := slices.Clone(p.ports)
	if !slices.Contains(p.needs, needWorld) {
		out = nil
	}
	if p.name == "Kyverno" {
		out = append(out, n.fetches[ns]...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// numbered writes ports for people: port 53, or ports 53 and 9153.
func numbered(ports []int32) string {
	var l []string
	for _, p := range ports {
		l = append(l, fmt.Sprint(p))
	}
	if len(l) == 1 {
		return "port " + l[0]
	}
	return "ports " + strings.Join(l, " and ")
}

// inWords says where a part of the cluster may still connect to.
func (n *Network) inWords(ns string, p *systemPart) []string {
	out := []string{}
	for _, need := range p.needs {
		switch need {
		case needAPI:
			out = append(out, "Kubernetes")
		case needNodes:
			out = append(out, "your nodes, "+numbered(p.ports))
		case needNames:
			out = append(out, "the name servers it asks, "+numbered(n.nameServers()))
		}
	}
	if l := n.worldPorts(ns, p); len(l) > 0 {
		out = append(out, "anything outside the cluster, "+numbered(l))
	}
	return out
}

// nameServers are the ports that the cluster's name servers ask others on. It's 53 if we don't know better.
func (n *Network) nameServers() []int32 {
	if len(n.dnsPorts) == 0 {
		return []int32{53}
	}
	return n.dnsPorts
}

// partRules is what one part may connect to.
func (n *Network) partRules(ns string, p *systemPart) (ps []*unstructured.Unstructured) {
	tcp := func(l []int32) (out []any) {
		for _, x := range l {
			out = append(out, port(int64(x), "TCP"))
		}
		return out
	}
	var rules, onCilium []any
	for _, need := range p.needs {
		switch need {
		case needAPI:
			if n.cilium != nil {
				onCilium = append(onCilium, n.toKubernetes())
			}
			for _, a := range n.api {
				rules = append(rules, map[string]any{"to": []any{block(a.cidr())}, "ports": tcp([]int32{a.port})})
			}
		case needNodes: // a node's address can change, so only the port says something
			if n.cilium == nil {
				rules = append(rules, outside(tcp(p.ports)))
				break
			}
			var l []any
			for _, x := range p.ports {
				l = append(l, ciliumPort(x, "TCP"))
			}
			r := toNodes(l)
			r["toEntities"] = append(r["toEntities"].([]any), "kube-apiserver") // the nodes that Kubernetes runs on
			onCilium = append(onCilium, r)
		case needNames: // some clouds answer names at the address of their credentials
			var l, m []any
			for _, x := range n.nameServers() {
				l = append(l, port(int64(x), "UDP"), port(int64(x), "TCP"))
				m = append(m, ciliumPort(x, "UDP"), ciliumPort(x, "TCP"))
			}
			rules = append(rules, map[string]any{"to": []any{block("0.0.0.0/0"), block("::/0")}, "ports": l})
			if n.cilium != nil {
				onCilium = append(onCilium, toNodes(m))
			}
		}
	}
	if l := n.worldPorts(ns, p); len(l) > 0 {
		rules = append(rules, outside(tcp(l)))
	}
	if len(rules)+len(onCilium) == 0 {
		return nil
	}
	pick := map[string]any{"matchLabels": map[string]any{p.label[0]: p.label[1]}}
	if p.label[1] == "" {
		pick = map[string]any{"matchExpressions": []any{map[string]any{"key": p.label[0], "operator": "Exists"}}}
	}
	name := systemPrefix + strings.Trim(notInNames.ReplaceAllString(strings.ToLower(p.name), "-"), "-")
	if p.label[0] == "app.kubernetes.io/name" { // two ways to install the same part
		name += "-chart"
	}
	if len(rules) > 0 {
		ps = append(ps, networkPolicy(ns, name, map[string]any{"podSelector": pick, "policyTypes": []any{"Egress"}, "egress": rules}))
	}
	if len(onCilium) > 0 {
		o := ciliumPolicy(ns, name, map[string]any{"egress": onCilium})
		o.Object["spec"].(map[string]any)["endpointSelector"] = pick
		ps = append(ps, o)
	}
	return ps
}

var notInNames = regexp.MustCompile(`[^a-z0-9]+`)

// extensions asks every part that adds to the Kubernetes API, such as metrics-server, whether it answers.
func (c *Cluster) extensions(ctx context.Context) (map[string]bool, error) {
	out := map[string]bool{}
	gvr := schema.GroupVersionResource{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}
	l, err := c.dyn.Resource(gvr).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	for _, o := range l.Items {
		if str(o.Object, "spec", "service", "name") == "" {
			continue
		}
		at := "/apis/" + str(o.Object, "spec", "group") + "/" + str(o.Object, "spec", "version")
		ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		_, err := c.kube.Discovery().RESTClient().Get().AbsPath(at).DoRaw(ctx)
		cancel()
		out[at] = err == nil
	}
	return out, nil
}

// systemWorks starts a new pod, which goes through everything that judges pods, and looks up a name in it.
func (c *Cluster) systemWorks(ctx context.Context, before map[string]bool) error {
	now, err := c.extensions(ctx)
	if err != nil {
		return err
	}
	for _, k := range slices.Sorted(maps.Keys(before)) {
		if ok, exists := now[k]; before[k] && exists && !ok {
			return fmt.Errorf("kubernetes no longer gets an answer from the part behind %s", k)
		}
	}
	return c.namesWork(ctx)
}

// namesWork checks that a new pod starts and can look up names. If closing a system namespace broke
// something, this is the first that fails.
func (c *Cluster) namesWork(ctx context.Context) (retErr error) {
	ns, err := c.kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: testPrefix, Labels: map[string]string{managedByLabel: managedBy}}}, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("create a test namespace: %w", err)
	}
	defer func() {
		delCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		if delErr := c.kube.CoreV1().Namespaces().Delete(delCtx, ns.Name, metav1.DeleteOptions{}); delErr != nil && !apierrors.IsNotFound(delErr) {
			retErr = errors.Join(retErr, fmt.Errorf("remove test namespace %s: %w", ns.Name, delErr))
		}
	}()
	pod, err := c.prober(ctx, ns.Name)
	if err != nil {
		return fmt.Errorf("a new pod no longer starts: %w", err)
	}
	var last string
	for try := range 5 {
		if try > 0 {
			time.Sleep(2 * time.Second)
		}
		r := c.exec(ctx, pod, "nslookup", "kubernetes.default.svc.cluster.local")
		if r.err == nil {
			return nil
		}
		// A cluster can have another name than cluster.local. An answer that says no is still an answer.
		if last = strings.TrimSpace(r.out + " " + r.stderr); strings.Contains(last, "NXDOMAIN") {
			return nil
		}
	}
	return fmt.Errorf("a new pod can no longer look up names: %s", shorten(last))
}
