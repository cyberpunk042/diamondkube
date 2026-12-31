package guard

import (
	"cmp"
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
	Ports     string `json:"ports"` // such as "8080", "any port", or "any port except 9000"
}

// netRules are the rules that say who may connect. The ordinary ones of Kubernetes are here. Calico and Cilium have
// more, and follow these too.
type netRules struct {
	by map[string][]netPolicy
	ns map[string]labels.Set
	// own is set if the cluster's network has rules of its own.
	own networkRules
	// mesh has the rules of a service mesh.
	mesh *meshRules
	// In Cilium, a range of addresses doesn't mean pods or nodes.
	noPods, noNodes bool
	// guessed has the apps where a rule couldn't be worked out completely.
	guessed map[string]bool
	// What doesn't change between two questions is only worked out once.
	parsed map[*metav1.LabelSelector]labels.Selector
	named  applied[wire] // the ports that rules mention, by app
}

// netPolicy is an ordinary network rule, with its selector read once.
type netPolicy struct {
	networkingv1.NetworkPolicy
	pods    labels.Selector
	in, out bool
}

// newPolicy reads one.
func newPolicy(p networkingv1.NetworkPolicy) netPolicy {
	pods, err := metav1.LabelSelectorAsSelector(&p.Spec.PodSelector)
	if err != nil {
		pods = labels.Nothing()
	}
	return netPolicy{p, pods, slices.Contains(p.Spec.PolicyTypes, networkingv1.PolicyTypeIngress), slices.Contains(p.Spec.PolicyTypes, networkingv1.PolicyTypeEgress)}
}

// about tells whether it limits an app in one direction.
func (p netPolicy) about(x *podNet, out bool) bool {
	return (out && p.out || !out && p.in) && p.pods.Matches(x.labels)
}

// matches tells whether a selector picks these labels. One that can't be read picks nothing.
func (r *netRules) matches(s *metav1.LabelSelector, l labels.Set) bool {
	x := r.parsed[s]
	if x == nil {
		var err error
		if x, err = metav1.LabelSelectorAsSelector(s); err != nil {
			x = labels.Nothing()
		}
		if r.parsed == nil {
			r.parsed = map[*metav1.LabelSelector]labels.Selector{}
		}
		r.parsed[s] = x
	}
	return x.Matches(l)
}

// mentioned are the ports that the rules about an app mention.
func (r *netRules) mentioned(x *podNet, out bool) []wire {
	k := side{x, out}
	l, ok := r.named[k]
	if !ok {
		if r.named == nil {
			r.named = applied[wire]{}
		}
		l = r.rules().ports(x, out)
		if r.mesh != nil && !out {
			l = append(l, r.mesh.ports(x)...)
		}
		r.named[k] = l
	}
	return l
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
func (r *netRules) peer(ps []networkingv1.NetworkPolicyPeer, home string, x *podNet) bool {
	return len(ps) == 0 || slices.ContainsFunc(ps, func(p networkingv1.NetworkPolicyPeer) bool {
		if p.IPBlock != nil {
			return (x.ns == "" || x.host && !r.noNodes || !x.host && !r.noPods) && slices.ContainsFunc(x.ips, func(ip netip.Addr) bool { return inBlock(p.IPBlock, ip) })
		}
		if x.host || x.ns == "" { // an address outside, or an app that goes by its node's address
			return false
		}
		if p.NamespaceSelector == nil {
			if x.ns != home {
				return false
			}
		} else if !r.matches(p.NamespaceSelector, r.ns[x.ns]) {
			return false
		}
		return p.PodSelector == nil || r.matches(p.PodSelector, x.labels)
	})
}

// portIn tells whether a rule's list of ports has this one. No list means every port, and a name means
// whatever the pod calls that.
func portIn(ps []networkingv1.NetworkPolicyPort, x *podNet, w wire) bool {
	protocol, port := w.protocol, w.port
	return len(ps) == 0 || slices.ContainsFunc(ps, func(p networkingv1.NetworkPolicyPort) bool {
		if p.Protocol != nil && *p.Protocol != protocol || p.Protocol == nil && protocol != corev1.ProtocolTCP {
			return false
		}
		switch {
		case p.Port == nil:
			return true
		case p.Port.Type == intstr.String:
			return x.calls(p.Port.StrVal, w)
		case p.EndPort != nil:
			return port >= p.Port.IntVal && port <= *p.EndPort
		}
		return port == p.Port.IntVal
	})
}

// limits tells whether an ordinary rule is about an app in one direction, and whether one allows this connection.
func (r *netRules) limits(x, other *podNet, w wire, out bool) (limited, allowed bool) {
	to := x
	if out {
		to = other
	}
	for _, p := range r.by[x.ns] {
		if !p.about(x, out) {
			continue
		}
		limited = true
		if out && slices.ContainsFunc(p.Spec.Egress, func(e networkingv1.NetworkPolicyEgressRule) bool {
			return r.peer(e.To, p.Namespace, other) && portIn(e.Ports, to, w)
		}) || !out && slices.ContainsFunc(p.Spec.Ingress, func(e networkingv1.NetworkPolicyIngressRule) bool {
			return r.peer(e.From, p.Namespace, other) && portIn(e.Ports, to, w)
		}) {
			return true, true
		}
	}
	return limited, false
}

// kubeRules are Kubernetes' own rules, on a network that has no others.
type kubeRules struct{ *netRules }

func (k kubeRules) out(from, to *podNet, w wire) verdict {
	limited, allowed := k.limits(from, to, w, true)
	return says(from.host || !limited || allowed) // no rule holds on the node's network
}

func (k kubeRules) in(from, to *podNet, w wire) verdict {
	limited, allowed := k.limits(to, from, w, false)
	return says(to.host || from.host || !limited || allowed) // a node may always connect to its own pods
}

// rules are the ones that this cluster's network follows.
func (r *netRules) rules() networkRules {
	if r.own != nil {
		return r.own
	}
	return kubeRules{r}
}

// connects tells whether one app can connect to another: the network on both sides must agree, and then the mesh.
func (r *netRules) connects(from, to *podNet, w wire) verdict {
	n := r.rules()
	if r.mesh == nil || w.protocol != corev1.ProtocolTCP {
		return both(n, from, to, w)
	}
	return anyOf(viaMesh(from, to, w.port), func(way callVia) verdict {
		seen := wire{w.protocol, way.port}
		if v := both(n, from, to, seen); v != no {
			return min(v, r.mesh.takes(from, to, w, way.proven))
		}
		return no
	})
}

// both asks the network at the two ends. If the first says no, the second doesn't matter.
func both(n networkRules, from, to *podNet, w wire) verdict {
	v := n.in(from, to, w)
	if v != no {
		v = min(v, n.out(from, to, w))
	}
	return v
}

// anyPort stands for all the ports that no app or rule mentions.
const anyPort = 47123

// between says on which ports one app can connect to another, or returns "".
func (r *netRules) between(from, to *podNet) string {
	open := func(w wire) bool {
		v := r.connects(from, to, w)
		if v == maybe {
			r.guessed[from.id] = true
		}
		return v != no
	}
	rest := open(wire{corev1.ProtocolTCP, anyPort})
	if rest && r.own == nil && r.mesh == nil { // Kubernetes' own rules can't refuse a single port
		return "any port"
	}
	var try []wire
	for _, c := range to.ports {
		try = append(try, wire{cmp.Or(c.Protocol, corev1.ProtocolTCP), c.ContainerPort})
	}
	// Apps don't have to name their ports, so also try the ones that rules mention.
	try = append(append(try, r.mentioned(from, true)...), r.mentioned(to, false)...)
	slices.SortFunc(try, func(a, b wire) int { return cmp.Or(cmp.Compare(a.port, b.port), cmp.Compare(a.protocol, b.protocol)) })
	var some, shut []string
	for _, w := range slices.Compact(try) {
		// These two are the mesh's own doors. Behind them it asks about the real port, which is also on the list.
		if to.mesh != "" && (w.port == tunnelPort || w.port == linkerdPort) {
			continue
		}
		s := strconv.Itoa(int(w.port))
		if w.protocol != corev1.ProtocolTCP {
			s += " (" + string(w.protocol) + ")"
		}
		if open(w) {
			some = append(some, s)
		} else {
			shut = append(shut, s)
		}
	}
	switch {
	case !rest:
		return strings.Join(some, ", ")
	case len(shut) > 0:
		return "any port except " + strings.Join(shut, ", ")
	}
	return "any port"
}

func (k kubeRules) ports(x *podNet, out bool) []wire { return k.netRules.ports(x, out) }

// ports are the ones that ordinary rules about an app mention.
func (r *netRules) ports(x *podNet, out bool) (l []wire) {
	for _, p := range r.by[x.ns] {
		if !p.about(x, out) {
			continue
		}
		var all []networkingv1.NetworkPolicyPort
		for _, e := range p.Spec.Egress {
			if out {
				all = append(all, e.Ports...)
			}
		}
		for _, e := range p.Spec.Ingress {
			if !out {
				all = append(all, e.Ports...)
			}
		}
		for _, x := range all {
			if x.Port != nil && x.Port.Type == intstr.Int {
				w := wire{corev1.ProtocolTCP, x.Port.IntVal}
				if x.Protocol != nil {
					w.protocol = *x.Protocol
				}
				l = append(l, w)
			}
		}
	}
	return l
}

func (k kubeRules) outside(from *podNet) bool { return k.netRules.outside(from) }

// outside tells whether an ordinary rule lets an app connect to some addresses on the internet.
func (r *netRules) outside(from *podNet) bool {
	return slices.ContainsFunc(r.by[from.ns], func(p netPolicy) bool {
		return p.about(from, true) && slices.ContainsFunc(p.Spec.Egress, func(e networkingv1.NetworkPolicyEgressRule) bool {
			return slices.ContainsFunc(e.To, func(x networkingv1.NetworkPolicyPeer) bool { return x.IPBlock != nil && isPublic(x.IPBlock.CIDR) })
		})
	})
}

// internet says how much outside the cluster an app may connect to.
func (r *netRules) internet(from *podNet) string {
	public := &podNet{ips: []netip.Addr{netip.MustParseAddr("1.1.1.1")}}
	out := func(port int32) bool { return r.rules().out(from, public, wire{corev1.ProtocolTCP, port}) == yes }
	switch {
	case out(anyPort), out(443) && out(80):
		return "all"
	case out(443), r.rules().outside(from):
		return "some"
	}
	return "none"
}

// cloud tells whether an app can ask for the credentials of its node.
func (r *netRules) cloud(from *podNet) bool {
	at := &podNet{ips: []netip.Addr{netip.MustParseAddr(cloudAddress)}}
	return r.rules().out(from, at, wire{corev1.ProtocolTCP, 80}) != no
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
func (c *Cluster) Reaches(ctx context.Context) ([]Reach, error) {
	s, err := c.survey(ctx, "")
	if err != nil {
		return nil, err
	}
	return s.all, nil
}

// ReachOf returns every app that one app can connect to.
func (c *Cluster) ReachOf(ctx context.Context, app string) ([]Target, error) {
	s, err := c.survey(ctx, app)
	if err != nil || len(s.all) == 0 {
		return []Target{}, err
	}
	return s.all[0].Apps, nil
}

// survey is everything we worked out about who reaches what.
type survey struct {
	ws    []Workload
	net   *Network
	rules *netRules
	nets  []*podNet // in the order of ws
	all   []Reach
	next  [][]int32 // the apps that each app can connect to, by their place in ws
}

// survey works it out for one app completely, or for all of them in short.
func (c *Cluster) survey(ctx context.Context, only string) (*survey, error) {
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
	nets, in := make([]*podNet, len(ws)), bySpace(pods.Items)
	for i, w := range ws {
		if nets[i], err = netOf(w, in[w.Namespace]); err != nil {
			return nil, err
		}
	}
	out, from, next := []Reach{}, make([]int, len(ws)), make([][]int32, len(ws))
	for i, w := range ws {
		if only != "" && only != w.id() {
			continue
		}
		x := Reach{Namespace: w.Namespace, Kind: w.Kind, Name: w.Name, Outside: n.outsideOf(w), Helps: []string{}, Stops: append([]string{}, stops[i]...),
			Secrets: secretsOf(w), Apps: []Target{}, Of: len(ws) - 1, AnyPort: true, Kubernetes: []string{}, Token: g.token(w)}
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
			if p := r.between(nets[i], nets[j]); p != "" {
				x.Count++
				from[j]++
				next[i] = append(next[i], int32(j))
				x.AnyPort = x.AnyPort && p == "any port"
				if only != "" || x.Count <= firstTargets {
					x.Apps = append(x.Apps, Target{ws[j].Namespace, ws[j].Kind, ws[j].Name, p})
				}
			}
		}
		x.Internet = r.internet(nets[i])
		x.Cloud = r.cloud(nets[i])
		if x.Unsure = append([]string{}, unsure...); r.guessed[w.id()] {
			x.Unsure = append([]string{"Some rules ask for more than the cluster shows, such as the path of a request. We counted those as open, so it may reach less than this."}, x.Unsure...)
		}
		out = append(out, x)
	}
	if only == "" {
		for i := range out {
			out[i].From = from[i]
		}
	}
	return &survey{ws, n, r, nets, out, next}, nil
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
func netOf(w Workload, pods []corev1.Pod) (*podNet, error) {
	var spec corev1.PodSpec
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(w.Full()["spec"].(map[string]any), &spec); err != nil {
		return nil, fmt.Errorf("read %s: %w", w.Name, err)
	}
	x := &podNet{id: w.id(), ns: w.Namespace, labels: w.Labels, host: spec.HostNetwork, account: account(w), notes: w.Annotations}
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
		switch {
		case x.host:
		case inLinkerd(&p):
			x.mesh, x.fallback = linked, startedWith(&p)
		case p.Annotations["ambient.istio.io/redirection"] == "enabled":
			x.mesh = ambient
		case inMesh(&p):
			x.mesh = sidecar
		}
		for _, a := range p.Status.PodIPs {
			if ip, err := netip.ParseAddr(a.IP); err == nil {
				x.ips = append(x.ips, ip)
			}
		}
	}
	return x, nil
}

// netRules reads every rule about connections, and says what stays uncertain about all of it.
func (c *Cluster) netRules(ctx context.Context) (*netRules, []string, error) {
	r := &netRules{by: map[string][]netPolicy{}, ns: map[string]labels.Set{}, guessed: map[string]bool{}}
	nss, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, fmt.Errorf("list namespaces: %w", err)
	}
	for _, x := range nss.Items {
		r.ns[x.Name] = x.Labels
	}
	unsure := []string{"This is worked out from the rules. Only the wizard's test of real connections shows whether this cluster's network follows them."}
	if r.mesh, err = c.meshRules(ctx); err != nil {
		return nil, nil, err
	}
	x, err := c.readCilium(ctx)
	if err != nil {
		return nil, nil, err
	} else if x != nil && x.off != "" { // then everything is open
		return r, []string{x.off + " So we counted no network rules."}, nil
	}
	l, err := c.kube.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, fmt.Errorf("list network policies: %w", err)
	}
	for _, p := range l.Items {
		r.by[p.Namespace] = append(r.by[p.Namespace], newPolicy(p))
	}
	if x != nil {
		r.noPods, r.noNodes = !x.pods, !x.nodes
		if r.own, err = c.readCiliumRules(ctx, r, x); err != nil {
			return nil, nil, err
		}
	} else if own, err := c.readCalico(ctx, r); err != nil {
		return nil, nil, err
	} else if own != nil {
		r.own = own
	}
	for _, kind := range []string{"clusternetworkpolicies", "adminnetworkpolicies", "baselineadminnetworkpolicies"} {
		for _, version := range []string{"v1", "v1beta1", "v1alpha2", "v1alpha1"} {
			some := false
			if served, err := c.each(ctx, schema.GroupVersionResource{Group: "policy.networking.k8s.io", Version: version, Resource: kind}, func(unstructured.Unstructured) { some = true }); err != nil {
				return nil, nil, err
			} else if some {
				unsure = append(unsure, "This cluster also has network rules for administrators ("+kind+"). Those aren't counted here, so it may reach more or less than this.")
			} else if !served {
				continue
			}
			break
		}
	}
	return r, unsure, nil
}

// meshRules reads the service mesh's rules, or returns nil if there's no mesh.
func (c *Cluster) meshRules(ctx context.Context) (*meshRules, error) {
	if !c.serves(accessGVR) && !c.serves(serverGVR) {
		return nil, nil
	}
	root := "istio-system"
	if m, err := c.istioNow(ctx); err != nil {
		return nil, err
	} else if m != nil {
		root = m.root
	}
	return c.readMesh(ctx, root)
}
