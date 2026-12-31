package guard

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Reach is what someone who breaks into one app could do next. It follows from the cluster's own
// rules, and nothing is tried out.
type Reach struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	// Outside says how people outside the cluster reach it, if they do.
	Outside string `json:"outside,omitempty"`
	// Node is why the whole node would be theirs too.
	Node string `json:"node,omitempty"`
	// Helps and Stops are what makes an attacker's work easier and harder.
	Helps   []string `json:"helps"`
	Stops   []string `json:"stops"`
	Secrets int      `json:"secrets"` // how many it gets
	Apps    []Target `json:"apps"`    // the first of the apps that it can connect to
	Count   int      `json:"count"`   // how many those are in all
	AnyPort bool     `json:"anyPort"` // on every port of each of them
	Of      int      `json:"of"`      // out of this many others
	From    int      `json:"from"`    // how many others can connect to it
	// Internet is "all", "some" or "none".
	Internet string `json:"internet"`
	// Cloud means that it can ask for the cloud's credentials.
	Cloud bool `json:"cloud"`
	// Kubernetes is what its Kubernetes credentials allow. It's empty if they allow nothing special.
	Kubernetes []string `json:"kubernetes"`
	Token      bool     `json:"token"` // it has those credentials
	Unsure     []string `json:"unsure"`
}

// Target is an app that another one can connect to.
type Target struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Ports     string `json:"ports"` // such as "8080", or "any port"
}

// podNet is what a network rule can see of an app.
type podNet struct {
	ns     string
	labels labels.Set
	ips    []netip.Addr
	host   bool // it uses its node's network, so no rule applies to it
	ports  []corev1.ContainerPort
}

// netRules are the cluster's ordinary network rules.
type netRules struct {
	by map[string][]networkingv1.NetworkPolicy
	ns map[string]labels.Set
	// cloudShut has the namespaces where Cilium refuses the cloud's credentials for us.
	cloudShut map[string]bool
}

// matches tells whether a selector picks these labels. One that can't be read picks nothing.
func matches(s *metav1.LabelSelector, l labels.Set) bool {
	x, err := metav1.LabelSelectorAsSelector(s)
	return err == nil && x.Matches(l)
}

// inBlock tells whether an address is in a rule's range, and not in one of its holes.
func inBlock(b *networkingv1.IPBlock, ip netip.Addr) bool {
	p, err := netip.ParsePrefix(b.CIDR)
	if err != nil || !p.Contains(ip) {
		return false
	}
	return !slices.ContainsFunc(b.Except, func(s string) bool { e, err := netip.ParsePrefix(s); return err == nil && e.Contains(ip) })
}

// peer tells whether a rule means this app. A range of addresses counts for apps too. Some network
// plugins leave them out, but then an attacker reaches less than we say, not more.
func (r *netRules) peer(ps []networkingv1.NetworkPolicyPeer, home string, x podNet) bool {
	return len(ps) == 0 || slices.ContainsFunc(ps, func(p networkingv1.NetworkPolicyPeer) bool {
		if p.IPBlock != nil {
			return slices.ContainsFunc(x.ips, func(ip netip.Addr) bool { return inBlock(p.IPBlock, ip) })
		}
		if x.host || x.ns == "" { // an address outside, or an app that goes by its node's address
			return false
		}
		if p.NamespaceSelector == nil {
			if x.ns != home {
				return false
			}
		} else if !matches(p.NamespaceSelector, r.ns[x.ns]) {
			return false
		}
		return p.PodSelector == nil || matches(p.PodSelector, x.labels)
	})
}

// portIn tells whether a rule's list of ports has this one. No list means every port, and a name means
// whatever the pod calls that.
func portIn(ps []networkingv1.NetworkPolicyPort, x podNet, protocol corev1.Protocol, port int32) bool {
	return len(ps) == 0 || slices.ContainsFunc(ps, func(p networkingv1.NetworkPolicyPort) bool {
		if p.Protocol != nil && *p.Protocol != protocol || p.Protocol == nil && protocol != corev1.ProtocolTCP {
			return false
		}
		switch {
		case p.Port == nil:
			return true
		case p.Port.Type == intstr.String:
			return slices.ContainsFunc(x.ports, func(c corev1.ContainerPort) bool {
				return c.Name == p.Port.StrVal && c.ContainerPort == port && (c.Protocol == protocol || c.Protocol == "" && protocol == corev1.ProtocolTCP)
			})
		case p.EndPort != nil:
			return port >= p.Port.IntVal && port <= *p.EndPort
		}
		return port == p.Port.IntVal
	})
}

// out tells whether an app may open this connection, and in whether the other side takes it.
// With no rule about an app, everything is allowed.
func (r *netRules) out(from, to podNet, protocol corev1.Protocol, port int32) bool {
	if from.host {
		return true
	}
	limited := false
	for _, p := range r.by[from.ns] {
		if !slices.Contains(p.Spec.PolicyTypes, networkingv1.PolicyTypeEgress) || !matches(&p.Spec.PodSelector, from.labels) {
			continue
		}
		limited = true
		if slices.ContainsFunc(p.Spec.Egress, func(e networkingv1.NetworkPolicyEgressRule) bool {
			return r.peer(e.To, p.Namespace, to) && portIn(e.Ports, to, protocol, port)
		}) {
			return true
		}
	}
	return !limited
}

// in tells whether the receiving side lets a connection in. Without any rule for a pod, everything may.
// Once there is one, only what some rule allows.
func (r *netRules) in(from, to podNet, protocol corev1.Protocol, port int32) bool {
	if to.host || from.host {
		return true // a node may always connect to its own pods
	}
	limited := false
	for _, p := range r.by[to.ns] {
		if !slices.Contains(p.Spec.PolicyTypes, networkingv1.PolicyTypeIngress) || !matches(&p.Spec.PodSelector, to.labels) {
			continue
		}
		limited = true
		if slices.ContainsFunc(p.Spec.Ingress, func(e networkingv1.NetworkPolicyIngressRule) bool {
			return r.peer(e.From, p.Namespace, from) && portIn(e.Ports, to, protocol, port)
		}) {
			return true
		}
	}
	return !limited
}

// anyPort stands for all the ports that no app or rule mentions.
const anyPort = 47123

// ports says on which ports one app can connect to another, or returns "".
func (r *netRules) ports(from, to podNet) string {
	open := func(protocol corev1.Protocol, port int32) bool {
		return r.out(from, to, protocol, port) && r.in(from, to, protocol, port)
	}
	if open(corev1.ProtocolTCP, anyPort) {
		return "any port"
	}
	type one struct {
		protocol corev1.Protocol
		port     int32
	}
	var try []one
	for _, c := range to.ports {
		p := c.Protocol
		if p == "" {
			p = corev1.ProtocolTCP
		}
		try = append(try, one{p, c.ContainerPort})
	}
	// Apps don't have to name their ports, so also try the ones that rules mention.
	for _, l := range [][]networkingv1.NetworkPolicy{r.by[from.ns], r.by[to.ns]} {
		for _, p := range l {
			var all []networkingv1.NetworkPolicyPort
			for _, e := range p.Spec.Egress {
				all = append(all, e.Ports...)
			}
			for _, e := range p.Spec.Ingress {
				all = append(all, e.Ports...)
			}
			for _, x := range all {
				if x.Port != nil && x.Port.Type == intstr.Int {
					protocol := corev1.ProtocolTCP
					if x.Protocol != nil {
						protocol = *x.Protocol
					}
					try = append(try, one{protocol, x.Port.IntVal})
				}
			}
		}
	}
	slices.SortFunc(try, func(a, b one) int { return int(a.port) - int(b.port) })
	var out []string
	for _, x := range try {
		if !open(x.protocol, x.port) {
			continue
		}
		s := strconv.Itoa(int(x.port))
		if x.protocol != corev1.ProtocolTCP {
			s += " (" + string(x.protocol) + ")"
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return strings.Join(out, ", ")
}

// internet says how much outside the cluster an app may connect to.
func (r *netRules) internet(from podNet) string {
	public := podNet{ips: []netip.Addr{netip.MustParseAddr("1.1.1.1")}}
	if r.out(from, public, corev1.ProtocolTCP, anyPort) || r.out(from, public, corev1.ProtocolTCP, 443) && r.out(from, public, corev1.ProtocolTCP, 80) {
		return "all"
	}
	some := r.out(from, public, corev1.ProtocolTCP, 443)
	for _, p := range r.by[from.ns] {
		if !matches(&p.Spec.PodSelector, from.labels) {
			continue
		}
		for _, e := range p.Spec.Egress {
			some = some || slices.ContainsFunc(e.To, func(x networkingv1.NetworkPolicyPeer) bool {
				if x.IPBlock == nil {
					return false
				}
				c, err := netip.ParsePrefix(x.IPBlock.CIDR)
				return err == nil && !c.Addr().IsPrivate() && !c.Addr().IsLinkLocalUnicast()
			})
		}
	}
	if some {
		return "some"
	}
	return "none"
}

// power is a permission in Kubernetes that gives an attacker more than the app itself.
type power struct {
	text      string // %s is where
	verbs     []string
	resources []string // as group/resource
}

var powers = []power{
	{"Read the secrets %s", []string{"get", "list", "watch"}, []string{"/secrets"}},
	{"Run commands inside other apps %s", []string{"create", "get"}, []string{"/pods/exec", "/pods/attach"}},
	{"Add a container to other apps %s", []string{"update", "patch"}, []string{"/pods/ephemeralcontainers", "/pods/dynamic"}},
	{"Start or change apps %s", []string{"create", "update", "patch"}, []string{"/pods", "apps/deployments", "apps/daemonsets", "apps/statefulsets", "apps/replicasets", "batch/jobs", "batch/cronjobs", "/replicationcontrollers"}},
	{"Act as another app %s", []string{"create"}, []string{"/serviceaccounts/token"}},
	{"Act as another person or app %s", []string{"impersonate"}, []string{"/users", "/groups", "/serviceaccounts"}},
	// Without one of these two, Kubernetes lets nobody hand out more than they have.
	{"Give itself more permissions %s", []string{"bind", "escalate"}, []string{"rbac.authorization.k8s.io/clusterroles", "rbac.authorization.k8s.io/roles"}},
	{"Switch off protection %s", []string{"delete", "deletecollection", "update", "patch"}, []string{"networking.k8s.io/networkpolicies", "policies.kyverno.io/validatingpolicies", "kyverno.io/clusterpolicies", "security.kubearmor.com/kubearmorpolicies", "cilium.io/tracingpoliciesnamespaced",
		"admissionregistration.k8s.io/validatingwebhookconfigurations", "admissionregistration.k8s.io/validatingadmissionpolicies"}},
	{"Control the nodes %s", []string{"get", "create", "update", "patch", "delete"}, []string{"/nodes/proxy"}},
}

// has knows that a star means everything.
func has(l []string, want string) bool { return slices.Contains(l, want) || slices.Contains(l, "*") }

// in tells whether a permission holds this power.
func (p power) in(x rbacv1.PolicyRule) bool {
	return slices.ContainsFunc(p.verbs, func(v string) bool { return has(x.Verbs, v) }) &&
		slices.ContainsFunc(p.resources, func(k string) bool {
			group, resource, _ := strings.Cut(k, "/")
			_, part, _ := strings.Cut(resource, "/")
			return has(x.APIGroups, group) && (has(x.Resources, resource) || part != "" && slices.Contains(x.Resources, "*/"+part))
		})
}

func everything(x rbacv1.PolicyRule) bool {
	return slices.Contains(x.APIGroups, "*") && slices.Contains(x.Resources, "*") && slices.Contains(x.Verbs, "*")
}

// grants reads who may do what.
type grants struct {
	roles map[string][]rbacv1.PolicyRule // by name, or namespace/name
	wide  []rbacv1.ClusterRoleBinding
	local []rbacv1.RoleBinding
	notes map[string]map[string]string // the roles' annotations, by the same names
	off   map[string]bool              // accounts that don't hand out credentials
}

// grants reads who may do what in the cluster: roles, and who has them.
func (c *Cluster) grants(ctx context.Context) (*grants, error) {
	g, rbac, all := &grants{roles: map[string][]rbacv1.PolicyRule{}, notes: map[string]map[string]string{}, off: map[string]bool{}}, c.kube.RbacV1(), metav1.ListOptions{}
	crs, err := rbac.ClusterRoles().List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list cluster roles: %w", err)
	}
	for _, x := range crs.Items {
		g.roles[x.Name], g.notes[x.Name] = x.Rules, x.Annotations
	}
	rs, err := rbac.Roles("").List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list roles: %w", err)
	}
	for _, x := range rs.Items {
		g.roles[x.Namespace+"/"+x.Name], g.notes[x.Namespace+"/"+x.Name] = x.Rules, x.Annotations
	}
	crbs, err := rbac.ClusterRoleBindings().List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list cluster role bindings: %w", err)
	}
	rbs, err := rbac.RoleBindings("").List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list role bindings: %w", err)
	}
	g.wide, g.local = crbs.Items, rbs.Items
	sas, err := c.kube.CoreV1().ServiceAccounts("").List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list service accounts: %w", err)
	}
	for _, s := range sas.Items {
		g.off[s.Namespace+"/"+s.Name] = s.AutomountServiceAccountToken != nil && !*s.AutomountServiceAccountToken
	}
	return g, nil
}

// token tells whether an app gets Kubernetes credentials.
func (g *grants) token(w Workload) bool {
	spec, _ := w.Pod["spec"].(map[string]any)
	if mounts, set := spec["automountServiceAccountToken"].(bool); set {
		return mounts
	}
	return !g.off[w.Namespace+"/"+account(w)]
}

// of lists what an app's account may do that helps an attacker.
func (g *grants) of(w Workload) []string {
	ns, name := w.Namespace, account(w)
	me := func(l []rbacv1.Subject, home string) bool {
		return slices.ContainsFunc(l, func(s rbacv1.Subject) bool {
			if s.Kind == rbacv1.GroupKind {
				return slices.Contains([]string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"}, s.Name)
			}
			at := s.Namespace
			if at == "" {
				at = home
			}
			return s.Kind == rbacv1.ServiceAccountKind && s.Name == name && at == ns ||
				s.Kind == rbacv1.UserKind && s.Name == "system:serviceaccount:"+ns+":"+name
		})
	}
	where := map[string][]string{} // by power
	add := func(rules []rbacv1.PolicyRule, place string) (all bool) {
		for _, x := range rules {
			if everything(x) {
				return true
			}
			for _, p := range powers {
				if !p.in(x) {
					continue
				}
				at := place
				if len(x.ResourceNames) > 0 {
					at = "(only named ones) " + place
				}
				if !slices.Contains(where[p.text], at) {
					where[p.text] = append(where[p.text], at)
				}
			}
		}
		return false
	}
	for _, b := range g.wide {
		if me(b.Subjects, "") && add(g.roles[b.RoleRef.Name], "in the whole cluster") {
			return []string{"Do anything at all, because it's cluster admin"}
		}
	}
	var owns []string
	for _, b := range g.local {
		if !me(b.Subjects, b.Namespace) {
			continue
		}
		role := b.RoleRef.Name
		if b.RoleRef.Kind == "Role" {
			role = b.Namespace + "/" + role
		}
		if add(g.roles[role], "in "+b.Namespace) {
			owns = append(owns, b.Namespace)
		}
	}
	out := []string{}
	if len(owns) > 0 {
		slices.Sort(owns)
		out = append(out, "Do anything in "+few3(slices.Compact(owns)))
	}
	for _, p := range powers {
		if l := where[p.text]; slices.Contains(l, "in the whole cluster") {
			out = append(out, fmt.Sprintf(p.text, "in the whole cluster"))
		} else if len(l) > 0 {
			slices.Sort(l)
			out = append(out, fmt.Sprintf(p.text, few3(l)))
		}
	}
	return out
}

// toNode explains how breaking a rule gives an attacker the node.
var toNode = map[string]string{
	"no-privileged": "It's privileged, so whoever takes it over also has its node, and everything that runs there.",
	"no-host-files": "It can use its node's files, so whoever takes it over may get the node too, and everything that runs there.",
}

var helping = map[string]string{
	"no-host-access":    "It shares its node's network or processes",
	"no-root":           "It may run as root",
	"no-privilege-gain": "A process in it can gain extra privileges",
	"read-only-files":   "It can change its own files, so an attacker can add tools",
}

// In an open cluster every app reaches every other one. Listing all of that is too much for a large one.
const firstTargets = 15

// Reaches works that out for every app. It only reads.
func (c *Cluster) Reaches(ctx context.Context) ([]Reach, error) { return c.reaches(ctx, "") }

// ReachOf returns every app that one app can connect to.
func (c *Cluster) ReachOf(ctx context.Context, app string) ([]Target, error) {
	l, err := c.reaches(ctx, app)
	if err != nil || len(l) == 0 {
		return []Target{}, err
	}
	return l[0].Apps, nil
}

// reaches works it out for one app completely, or for all of them in short.
func (c *Cluster) reaches(ctx context.Context, only string) ([]Reach, error) {
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	ws = scannable(ws)
	n, err := c.network(ctx, ws, false, nil)
	if err != nil {
		return nil, err
	}
	stops, err := c.stops(ctx, ws)
	if err != nil {
		return nil, err
	}
	g, err := c.grants(ctx)
	if err != nil {
		return nil, err
	}
	r, unsure, err := c.netRules(ctx)
	if err != nil {
		return nil, err
	}
	pods, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	nets, in := make([]podNet, len(ws)), bySpace(pods.Items)
	for i, w := range ws {
		if nets[i], err = netOf(w, in[w.Namespace]); err != nil {
			return nil, err
		}
	}
	out, from := []Reach{}, make([]int, len(ws))
	for i, w := range ws {
		if only != "" && only != w.id() {
			continue
		}
		x := Reach{Namespace: w.Namespace, Kind: w.Kind, Name: w.Name, Outside: n.outsideOf(w), Helps: []string{}, Stops: append([]string{}, stops[i]...),
			Secrets: secretsOf(w), Apps: []Target{}, Of: len(ws) - 1, AnyPort: true, Kubernetes: []string{}, Token: g.token(w), Unsure: append([]string{}, unsure(w.Namespace)...)}
		bad, err := breaks(w)
		if err != nil {
			return nil, err
		}
		for _, b := range bad {
			if t := toNode[b.ID]; t != "" && x.Node == "" {
				x.Node = t
			} else if t := helping[b.ID]; t != "" {
				x.Helps = append(x.Helps, t)
			}
		}
		if x.Token {
			x.Kubernetes = g.of(w)
		}
		for j := range ws {
			if i == j {
				continue
			}
			if p := r.ports(nets[i], nets[j]); p != "" {
				x.Count++
				from[j]++
				x.AnyPort = x.AnyPort && p == "any port"
				if only != "" || x.Count <= firstTargets {
					x.Apps = append(x.Apps, Target{ws[j].Namespace, ws[j].Kind, ws[j].Name, p})
				}
			}
		}
		x.Internet = r.internet(nets[i])
		cloud := podNet{ips: []netip.Addr{netip.MustParseAddr(cloudAddress)}}
		x.Cloud = r.out(nets[i], cloud, corev1.ProtocolTCP, 80) && (nets[i].host || !r.cloudShut[w.Namespace])
		out = append(out, x)
	}
	if only == "" {
		for i := range out {
			out[i].From = from[i]
		}
	}
	return out, nil
}

// bySpace sorts pods by their namespace, so that nobody has to look through all of them for each app.
func bySpace(pods []corev1.Pod) map[string][]corev1.Pod {
	out := map[string][]corev1.Pod{}
	for _, p := range pods {
		out[p.Namespace] = append(out[p.Namespace], p)
	}
	return out
}

// netOf collects what network rules look at: an app's labels, ports, and the addresses of its pods.
func netOf(w Workload, pods []corev1.Pod) (podNet, error) {
	var spec corev1.PodSpec
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(w.Full()["spec"].(map[string]any), &spec); err != nil {
		return podNet{}, fmt.Errorf("read %s: %w", w.Name, err)
	}
	x := podNet{ns: w.Namespace, labels: w.Labels, host: spec.HostNetwork}
	for _, c := range spec.Containers {
		x.ports = append(x.ports, c.Ports...)
	}
	if len(w.Selector) == 0 {
		return x, nil
	}
	mine := labels.SelectorFromSet(w.Selector)
	for _, p := range pods {
		if p.Namespace != w.Namespace || !mine.Matches(labels.Set(p.Labels)) {
			continue
		}
		for _, a := range p.Status.PodIPs {
			if ip, err := netip.ParseAddr(a.IP); err == nil {
				x.ips = append(x.ips, ip)
			}
		}
	}
	return x, nil
}

// netRules reads the network rules, and says for each namespace what it couldn't take into account.
func (c *Cluster) netRules(ctx context.Context) (*netRules, func(ns string) []string, error) {
	r := &netRules{by: map[string][]networkingv1.NetworkPolicy{}, ns: map[string]labels.Set{}, cloudShut: map[string]bool{}}
	nss, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, fmt.Errorf("list namespaces: %w", err)
	}
	for _, x := range nss.Items {
		r.ns[x.Name] = x.Labels
	}
	all := []string{"This is worked out from the rules. Only the wizard's test of real connections shows whether this cluster's network follows them."}
	if x, err := c.readCilium(ctx); err != nil {
		return nil, nil, err
	} else if x != nil && x.off != "" { // then everything is open
		all = []string{x.off + " So we counted no network rules."}
		return r, func(string) []string { return all }, nil
	}
	l, err := c.kube.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, fmt.Errorf("list network policies: %w", err)
	}
	for _, p := range l.Items {
		r.by[p.Namespace] = append(r.by[p.Namespace], p)
	}
	by, once := map[string][]string{}, map[string]bool{}
	note := func(ns, text string) {
		if !once[ns+text] {
			once[ns+text] = true
			by[ns] = append(by[ns], text)
		}
	}
	const (
		calico = "Calico's own rules also apply, and aren't counted here. It may reach more or less than this."
		cilium = "Cilium's own rules also apply, and aren't counted here. It may reach more or less than this."
	)
	if _, err := c.each(ctx, ciliumGVR, func(o unstructured.Unstructured) {
		switch {
		case !ours(&o):
			note(o.GetNamespace(), cilium)
		case o.GetName() == cloudPolicy:
			r.cloudShut[o.GetNamespace()] = true
		case o.GetName() == sitesPolicy:
			note(o.GetNamespace(), "It may also connect to the websites that you allowed by name.")
		case strings.HasPrefix(o.GetName(), appPrefix):
			note(o.GetNamespace(), "Some apps here may also connect to Kubernetes itself, or to websites that you allowed for them.")
		case o.GetName() == reachPolicy:
			note(o.GetNamespace(), "It may also connect to Kubernetes itself, and to apps on their node's network that it needs.")
		}
	}); err != nil {
		return nil, nil, err
	}
	kinds := map[schema.GroupVersionResource]string{ciliumWideGVR: cilium}
	for _, k := range []string{calicoGVR.Resource, networkGVR.Resource} { // for the whole cluster, and for a namespace
		if gvr, ok := c.calicoReads(k); ok {
			kinds[gvr] = calico
		}
	}
	for gvr, text := range kinds {
		if _, err := c.each(ctx, gvr, func(o unstructured.Unstructured) {
			if _, forNodes, _ := unstructured.NestedMap(o.Object, "spec", "nodeSelector"); !ours(&o) && !calicoOwn(o) && !forNodes {
				note(o.GetNamespace(), text)
			}
		}); err != nil {
			return nil, nil, err
		}
	}
	for _, gvr := range []schema.GroupVersionResource{accessGVR, serverGVR} {
		if _, err := c.each(ctx, gvr, func(o unstructured.Unstructured) {
			note("", "The service mesh also limits who may call. That isn't counted here, so it may reach less than this.")
		}); err != nil {
			return nil, nil, err
		}
	}
	return r, func(ns string) []string { return slices.Concat(by[""], by[ns], all) }, nil
}
