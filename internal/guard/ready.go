package guard

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// Being ready for production: does the protection survive the loss of a node, an upgrade, or Kubernetes
// moving to another address? These don't change a cluster's level. A test cluster is fine without.

// Ready is one of those questions, with the answer for this cluster.
type Ready struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Fact
	Next *Step `json:"next,omitempty"`
}

// protector is a tool that has to run on each node, because it only protects the apps there.
type protector struct {
	name, label string // which pods it has
	without     string // what's wrong on a node that doesn't have it
}

var protectors = []protector{
	{"KubeArmor", "kubearmor-app=kubearmor", "Nothing limits what running apps do there."},
	{"Tetragon", "app.kubernetes.io/name=tetragon", "Nothing limits what running apps do there."},
	{"Istio's ztunnel", "app=ztunnel", "Apps of the mesh can't call each other from there."},
	{"Cilium", "k8s-app=cilium", "No network rule holds there."},
	{"Calico", "k8s-app=calico-node", "No network rule holds there."},
}

// judgeReady answers all of these questions. Only Gap needs work. Info is for what doesn't apply yet.
func (c *Cluster) judgeReady(ctx context.Context, nodes []corev1.Node, pods []corev1.Pod) ([]Ready, error) {
	out := []Ready{}
	add := func(id, title, kind string, next *Step, format string, a ...any) {
		out = append(out, Ready{ID: id, Title: title, Fact: Fact{Kind: kind, Text: fmt.Sprintf(format, a...)}, Next: next})
	}

	if len(nodes) == 1 {
		add("nodes", "Losing a node", Gap, nil, "There's one node, so everything stops when it does. The rest of this list only helps once you have more.")
	} else {
		add("nodes", "Losing a node", Good, nil, "There are %d nodes, so apps can move when one stops.", len(nodes))
	}

	if err := c.kyvernoStays(ctx, pods, add); err != nil {
		return nil, err
	}

	c.kyvernoFits(pods, add)

	found := false
	for _, p := range protectors {
		missing, there := without(p.label, pods)
		if !there {
			continue
		}
		found = true
		if p.label == kubeArmor.pods {
			quit, err := c.armorQuit(ctx)
			if err != nil {
				return nil, err
			}
			if len(quit) > 0 {
				what, command := kubeArmor.whyNot(Tool{quit: quit})
				add(p.label, p.name+" on every node", Gap, &Step{Text: "Start it again there.", Command: command}, "%s", what)
				continue
			}
		}
		if len(missing) == 0 {
			add(p.label, p.name+" on every node", Good, nil, "It runs on every node that has apps.")
			continue
		}
		add(p.label, p.name+" on every node", Gap, &Step{Text: "See why. Often the node has a taint that " + p.name + " doesn't tolerate, or it's still starting.",
			Command: "kubectl get pods -A -l " + p.label + " -o wide\nkubectl describe node " + missing[0]},
			"It isn't ready on %s with apps: %s. %s", plural(len(missing), "node", "nodes"), few3(missing), p.without)
	}
	if !found {
		add("protectors", "Protection on every node", Info, nil, "Nothing here has to run on each node yet, such as KubeArmor or Tetragon.")
	}

	x, err := c.readCilium(ctx)
	if err != nil {
		return nil, err
	}
	at, err := c.kubernetesAt(ctx)
	if err != nil {
		return nil, err
	}
	closed, err := c.kube.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{LabelSelector: managedByLabel + "=" + managedBy})
	if err != nil {
		return nil, fmt.Errorf("list network policies: %w", err)
	}
	var opened []netip.Prefix // addresses in our rules
	for _, p := range closed.Items {
		for _, e := range p.Spec.Egress {
			for _, to := range e.To {
				if to.IPBlock != nil {
					if b, err := netip.ParsePrefix(to.IPBlock.CIDR); err == nil && b.Bits() > 0 {
						opened = append(opened, b)
					}
				}
			}
		}
	}
	const title = "Kubernetes at another address"
	reached := slices.DeleteFunc(slices.Clone(at), func(a address) bool { return !within(a, opened) })
	named := slices.ContainsFunc(at, func(a address) bool {
		return slices.ContainsFunc(opened, func(b netip.Prefix) bool { return !b.IsSingleIP() && within(a, []netip.Prefix{b}) })
	})
	name := &Step{Text: "Ask your provider which addresses its control plane can get. Then name that range in step 4 of the wizard, below the connections.", Wizard: true}
	switch {
	case x != nil && x.off == "":
		add("address", title, Good, nil, "Cilium knows Kubernetes by what it is, so your rules follow it.")
	case len(opened) == 0 || len(reached) == 0:
		add("address", title, Info, nil, "Your network rules don't name its address, so it can move.")
	case len(reached) < len(at):
		add("address", title, Gap, &Step{Text: "Open the wizard and apply your setup again.", Wizard: true}, "It moved: %s. Apps that need it may be cut off, because your rules still name the old address.", few3(lost(at, opened)))
	case named:
		add("address", title, Good, nil, "Your rules allow the whole range that you named, so it can move within it.")
	default:
		add("address", title, Gap, name, "Your network rules name the address that it has now. Some clouds change it in an upgrade, and so does a new control plane node. Then apps that need Kubernetes are cut off until you apply again. The watcher tells you.")
	}
	return out, nil
}

// kyvernoStays looks at whether apps can still start while one node is gone.
func (c *Cluster) kyvernoStays(ctx context.Context, pods []corev1.Pod, add func(string, string, string, *Step, string, ...any)) error {
	const id, title = "kyverno", "Kyverno without a pause"
	mine, err := labels.Parse(kyvernoLabels)
	if err != nil {
		return err
	}
	on, space, release, chart := map[string]bool{}, "kyverno", "kyverno", ""
	n := 0
	for _, p := range pods {
		if mine.Matches(labels.Set(p.Labels)) && ready(&p) {
			on[p.Spec.NodeName], space = true, p.Namespace
			release = cmp.Or(p.Labels["app.kubernetes.io/instance"], release)
			if v := p.Labels["app.kubernetes.io/version"]; v != "" && v[0] != 'v' { // the chart puts its own version here
				chart = v
			}
			n++
		}
	}
	if n == 0 {
		add(id, title, Info, nil, "Kyverno isn't running, so there's nothing to keep running.")
		return nil
	}
	hooks, err := c.kube.AdmissionregistrationV1().ValidatingWebhookConfigurations().List(ctx, metav1.ListOptions{LabelSelector: "webhook.kyverno.io/managed-by=kyverno"})
	if err != nil {
		return fmt.Errorf("list webhooks: %w", err)
	}
	refuses := false // while it's gone, nothing new may start
	for _, h := range hooks.Items {
		for _, w := range h.Webhooks {
			for _, r := range w.Rules {
				refuses = refuses || w.FailurePolicy != nil && *w.FailurePolicy == "Fail" && slices.Contains(r.Resources, "pods")
			}
		}
	}
	gone := "While it restarts, new apps start without being checked."
	if refuses {
		gone = "While it restarts, no app can start or move to another node, because your rules refuse what nobody checked."
	}
	step := &Step{Text: "Run three copies. Its chart then also keeps an upgrade from stopping them all together."}
	if chart != "" {
		step.Command = "helm upgrade " + release + " oci://ghcr.io/kyverno/charts/kyverno --version " + chart + " -n " + space + " --reuse-values --set admissionController.replicas=3 --wait"
	} else {
		step.Text = "Run three copies, and give them a disruption budget. You installed it without Helm, so change it where you keep its files."
	}
	budget, err := c.budgeted(ctx, space, mine)
	if err != nil {
		return err
	}
	switch {
	case n == 1:
		add(id, title, Gap, step, "The part that checks new apps runs once. %s", gone)
	case len(on) == 1:
		add(id, title, Gap, &Step{Text: "Spread them over your nodes.", Command: "kubectl get pods -n " + space + " -l " + kyvernoLabels + " -o wide"},
			"The part that checks new apps runs %d times, but all on one node. %s", n, gone)
	case !budget:
		add(id, title, Gap, step, "The part that checks new apps runs %d times, but nothing keeps an upgrade of your nodes from stopping all of them together. %s", n, gone)
	default:
		add(id, title, Good, nil, "The part that checks new apps runs %d times on %d nodes, and an upgrade of your nodes can't stop them together.", n, len(on))
	}
	return nil
}

// Kyverno's chart gives most of its parts 128 MB. That's too little for thousands of pods: with 6,000, the
// part that reports kept running out of memory as soon as it had rules.
const (
	manyPods   = 1500
	muchMemory = "512Mi"
)

// kyvernoFits looks at whether Kyverno has enough memory for a cluster of this size.
func (c *Cluster) kyvernoFits(pods []corev1.Pod, add func(string, string, string, *Step, string, ...any)) {
	const id, title = "memory", "Enough memory for Kyverno"
	part := map[string]string{"admission-controller": "admissionController.container", "background-controller": "backgroundController", "reports-controller": "reportsController"}
	space, release, chart := "", "", ""
	var died, small []string
	for _, p := range pods {
		of := part[p.Labels["app.kubernetes.io/component"]]
		if of == "" || p.Labels["app.kubernetes.io/part-of"] == "" || !strings.Contains(p.Labels["app.kubernetes.io/part-of"], "kyverno") || p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue // also old ones that ended
		}
		space, release = p.Namespace, cmp.Or(p.Labels["app.kubernetes.io/instance"], "kyverno")
		if v := p.Labels["app.kubernetes.io/version"]; v != "" && v[0] != 'v' {
			chart = v
		}
		if _, yes := starved(p); yes && !slices.Contains(died, of) {
			died = append(died, of)
		}
		for _, x := range p.Spec.Containers {
			if m := x.Resources.Limits.Memory(); of == "reportsController" && len(pods) >= manyPods && !m.IsZero() && m.Cmp(resource.MustParse(muchMemory)) < 0 && !slices.Contains(small, of) {
				small = append(small, of)
			}
		}
	}
	if space == "" {
		return
	}
	l := slices.Concat(died, small)
	slices.Sort(l)
	l = slices.Compact(l)
	if len(l) == 0 {
		add(id, title, Good, nil, "None of its parts ran out of memory, with %d pods to look after.", len(pods))
		return
	}
	step := &Step{Text: "Allow it up to " + muchMemory + ". It only takes what it needs."}
	if chart != "" {
		step.Command = "helm upgrade " + release + " oci://ghcr.io/kyverno/charts/kyverno --version " + chart + " -n " + space + " --reuse-values --wait"
		for _, x := range l {
			step.Command += " --set " + x + ".resources.limits.memory=" + muchMemory
		}
	}
	if len(died) > 0 {
		add(id, title, Gap, step, "A part of it ran out of memory and was stopped. Then rules may not be loaded, or reports are missing.")
		return
	}
	add(id, title, Gap, step, "You have %d pods, and the part of Kyverno that writes reports needs more memory the more there are. With 6,000 pods, its usual 128 MB ran out again and again.", len(pods))
}

// budgeted says whether a disruption budget covers these pods.
func (c *Cluster) budgeted(ctx context.Context, ns string, mine labels.Selector) (bool, error) {
	l, err := c.kube.PolicyV1().PodDisruptionBudgets(ns).List(ctx, metav1.ListOptions{})
	if apierrors.IsForbidden(err) {
		return true, nil // it can't be a gap if we may not look
	}
	if err != nil {
		return false, fmt.Errorf("list disruption budgets: %w", err)
	}
	for _, b := range l.Items {
		if b.Spec.Selector != nil && mine.Matches(labels.Set(b.Spec.Selector.MatchLabels)) {
			return true, nil
		}
	}
	// Its selector names fewer labels than the pods have, so compare with a real one.
	pods, err := c.kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: mine.String(), Limit: 1})
	if err != nil || len(pods.Items) == 0 {
		return false, err
	}
	return slices.ContainsFunc(l.Items, func(b policyv1.PodDisruptionBudget) bool {
		s, err := metav1.LabelSelectorAsSelector(b.Spec.Selector)
		return err == nil && s.Matches(labels.Set(pods.Items[0].Labels))
	}), nil
}

// without names the nodes that run apps, but none of these pods. there is false if there are none at all.
func without(label string, pods []corev1.Pod) (nodes []string, there bool) {
	k, v, _ := strings.Cut(label, "=")
	has, apps := map[string]bool{}, map[string]bool{}
	for _, p := range pods {
		if p.Labels[k] == v {
			there = true
			has[p.Spec.NodeName] = has[p.Spec.NodeName] || ready(&p)
		} else if !clusterSpace(p.Namespace) && p.Spec.NodeName != "" && p.Status.Phase == corev1.PodRunning && !p.Spec.HostNetwork {
			apps[p.Spec.NodeName] = true
		}
	}
	for n := range apps {
		if !has[n] {
			nodes = append(nodes, n)
		}
	}
	slices.Sort(nodes)
	return nodes, there
}

// kubernetesAt finds where Kubernetes itself answers. The rules see the real address on most clusters,
// and the service's address on some.
func (c *Cluster) kubernetesAt(ctx context.Context) (out []address, err error) {
	es, err := c.kube.DiscoveryV1().EndpointSlices("default").List(ctx, metav1.ListOptions{LabelSelector: discoveryv1.LabelServiceName + "=kubernetes"})
	if err != nil {
		return nil, fmt.Errorf("find the Kubernetes API: %w", err)
	}
	add := func(ip string, port int32) {
		if a := (address{ip, port}); ip != "" && ip != corev1.ClusterIPNone && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	s, err := c.kube.CoreV1().Services("default").Get(ctx, "kubernetes", metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("find the Kubernetes API: %w", err)
	}
	if err == nil {
		for _, p := range s.Spec.Ports {
			add(s.Spec.ClusterIP, p.Port)
		}
	}
	for _, e := range es.Items {
		for _, p := range e.Ports {
			for _, x := range e.Endpoints {
				for _, ip := range x.Addresses {
					add(ip, *p.Port)
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b address) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
	return out, nil
}

// validRange accepts a range where Kubernetes may answer. A very wide one would open too much.
func validRange(s string) error {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return fmt.Errorf("%q isn't a range of addresses, such as 10.0.4.0/24", s)
	}
	if p != p.Masked() {
		return fmt.Errorf("%q isn't a whole range. Did you mean %s?", s, p.Masked())
	}
	if least := 16; p.Addr().Is4() && p.Bits() < least || p.Addr().Is6() && p.Bits() < 48 {
		return errors.New(s + " is too wide. Every app that uses Kubernetes could connect to all of it")
	}
	return nil
}

func within(a address, l []netip.Prefix) bool {
	ip, err := netip.ParseAddr(a.ip)
	return err == nil && slices.ContainsFunc(l, func(p netip.Prefix) bool { return p.Contains(ip) })
}

// lost are the addresses that these ranges don't cover.
func lost(at []address, l []netip.Prefix) (out []string) {
	for _, a := range at {
		if !within(a, l) {
			out = append(out, a.String())
		}
	}
	return out
}

// String writes it the way people know it.
func (a address) String() string { return fmt.Sprintf("%s:%d", a.ip, a.port) }

// reviewAddress notices that Kubernetes answers somewhere that the saved rules don't allow.
func (c *Cluster) reviewAddress(ctx context.Context, v *Review, r *Record) error {
	if len(r.Kubernetes) == 0 {
		return nil
	}
	at, err := c.kubernetesAt(ctx)
	if err != nil {
		return err
	}
	var known []netip.Prefix
	for _, s := range r.Kubernetes {
		if p, err := netip.ParsePrefix(s); err == nil {
			known = append(known, p)
		}
	}
	if l := lost(at, known); len(l) > 0 {
		v.Notices = append(v.Notices, Notice{Level: Broken, id: "Kubernetes moved", Title: "Apps that need Kubernetes may be cut off from it",
			Detail: "Kubernetes now also answers at " + few3(l) + ", and your network rules don't allow that address yet. Open the wizard and apply your setup again. If your provider moves it from time to time, name its range in step 4."})
	}
	return nil
}

// addresses are what the rules of a plan allow for Kubernetes. It's nil if they follow it by themselves.
func (n *Network) addresses() (out []string) {
	if n == nil || n.cilium != nil {
		return nil
	}
	for _, a := range n.api {
		if s := a.cidr(); !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}
