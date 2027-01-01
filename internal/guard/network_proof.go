package guard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/util/exec"
)

const (
	testPrefix = "diamondkube-test-"
	testLabel  = "diamondkube-test" // on a test namespace that must look like anyone's
	// The digest matters: the image rules make an exception for exactly this image.
	proberImage     = "docker.io/library/busybox:1.38.0@sha256:850f8d5ddea5167d5818f023fbbf809d9dcffc9d3c844e597e26b27b401ab7d5"
	maxTestedSpaces = 10
	maxTestedPerNS  = 3
)

// target is an address that a test connects to.
type target struct {
	service, ip string
	port        int32
}

// ProveNetwork makes real connections between temporary pods and the apps. It cleans up after itself.
func (c *Cluster) ProveNetwork(ctx context.Context) ([]Proof, error) {
	l, err := c.kube.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{LabelSelector: managedByLabel + "=" + managedBy})
	if err != nil {
		return nil, err
	}
	separate, cloud, public := map[string]bool{}, map[string]bool{}, map[string][]labels.Selector{}
	deny, opened, apps := map[string]bool{}, map[string]bool{}, map[string]bool{}
	serves := map[string]bool{}
	var spaces []string
	for _, p := range l.Items {
		if !slices.Contains(spaces, p.Namespace) {
			spaces = append(spaces, p.Namespace)
		}
		switch {
		case p.Name == separatePolicy:
			separate[p.Namespace] = true
		case strings.HasPrefix(p.Name, appPrefix):
			apps[p.Namespace] = true
		case p.Name == denyPolicy:
			deny[p.Namespace] = true
		case p.Name == outPolicy: // an opening to everything outside covers our test pod's address too
			opened[p.Namespace] = letsEverythingOut(p)
			serves[p.Namespace] = reachesEveryApp(p)
		case p.Name == cloudPolicy:
			cloud[p.Namespace] = true
		case len(p.Spec.Ingress) == 1 && len(p.Spec.Ingress[0].From) == 0:
			public[p.Namespace] = append(public[p.Namespace], labels.SelectorFromSet(p.Spec.PodSelector.MatchLabels))
		}
	}
	// Argo CD's own rules let more in than ours, so its parts can't show whether ours work.
	all, err := c.kube.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/part-of=argocd"})
	if err != nil {
		return nil, err
	}
	for _, p := range all.Items {
		if argoOwn(&p) {
			public[p.Namespace] = append(public[p.Namespace], labels.SelectorFromSet(p.Spec.PodSelector.MatchLabels))
		}
	}
	x, err := c.readCilium(ctx)
	if err != nil {
		return nil, err
	}
	if x != nil {
		if _, err := c.each(ctx, ciliumGVR, func(o unstructured.Unstructured) {
			if ours(&o) && o.GetName() == cloudPolicy {
				cloud[o.GetNamespace()] = true
				if !slices.Contains(spaces, o.GetNamespace()) {
					spaces = append(spaces, o.GetNamespace())
				}
			}
		}); err != nil {
			return nil, err
		}
		if !x.pods { // there, "outside" never includes a pod, so the test still works
			opened = map[string]bool{}
		}
		slices.Sort(spaces)
	}
	// Why the attack from a namespace to the outside would say nothing.
	free := map[string]string{}
	for _, ns := range spaces {
		if serves[ns] {
			free[ns] = "It needs to reach every app in the cluster, and our test address is one of them."
		} else if opened[ns] {
			free[ns] = "It may connect outside the cluster, and our test address counts as outside."
		}
	}
	out := []Proof{}
	if len(spaces) == 0 {
		return out, nil
	}

	// Remove what an interrupted run may have left behind, then what this one makes.
	clean := func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_ = c.removeTests(ctx)
	}
	clean()
	defer clean()
	testSpace := func(labels map[string]string) (*corev1.Namespace, error) {
		return c.kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: testPrefix, Labels: labels}}, metav1.CreateOptions{})
	}
	ns, err := testSpace(map[string]string{managedByLabel: managedBy})
	if err != nil {
		return nil, fmt.Errorf("create a test namespace: %w", err)
	}
	// The Kubernetes API is the one address every cluster has. We use its number, so DNS can't matter.
	api, err := c.kube.CoreV1().Services("default").Get(ctx, "kubernetes", metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	outside, err := c.prober(ctx, ns.Name)
	if err != nil {
		return nil, fmt.Errorf("the test pod didn't start: %w", err)
	}
	if ok, err := c.connects(ctx, outside, api.Spec.ClusterIP, 443); !ok {
		return nil, fmt.Errorf("the test pod has no working network, so a test would prove nothing: %w", err)
	}
	hasCloud, _ := c.connects(ctx, outside, cloudAddress, 80)
	// Where each app has its own rule, a pod that we let in on purpose shows that the app answers.
	var guest *corev1.Pod
	if len(apps) > 0 {
		if guest, err = c.startPod(ctx, ns.Name, map[string]any{guestLabel: "yes"}, nil, "sleep", "600"); err != nil {
			return nil, fmt.Errorf("the test pod didn't start: %w", err)
		}
	}
	// Something that answers, for the namespaces that may not connect out. Another pod shows that it does.
	var answers *target
	if len(deny) > 0 {
		s, err := c.listener(ctx, ns.Name)
		if err != nil {
			return nil, fmt.Errorf("the test pod that answers didn't start: %w", err)
		}
		answers = &target{"", s.Status.PodIP, testPort}
		if ok, err := c.connects(ctx, outside, answers.ip, answers.port); !ok {
			return nil, fmt.Errorf("the test pod doesn't answer, so a test would prove nothing: %w", err)
		}
	}

	var wg sync.WaitGroup
	results := make([][]Proof, len(spaces)+1) // the last one is for a new namespace
	slots := make(chan struct{}, 4)
	for i, ns := range spaces {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			base := Proof{Namespace: ns, Rule: "separate", Name: "Connect from another namespace"}
			if i >= maxTestedSpaces {
				base.Outcome, base.Detail = "not-tested", fmt.Sprintf("We test %d namespaces at a time.", maxTestedSpaces)
				results[i] = []Proof{base}
				return
			}
			results[i] = c.attackNetwork(ctx, base, outside, api.Spec.ClusterIP, separate[ns], cloud[ns], hasCloud, public[ns])
			if apps[ns] {
				results[i] = append(results[i], c.attackApps(ctx, base, outside, guest, public[ns])...)
			}
			if deny[ns] {
				results[i] = append(results[i], c.attackOut(ctx, ns, *answers, free[ns]))
			}
		})
	}
	if len(deny) > 0 {
		results[len(spaces)], err = c.tryNewNamespace(ctx, outside, *answers, testSpace)
	}
	wg.Wait()
	if err != nil {
		return nil, err
	}
	return slices.Concat(results...), nil
}

const testPort = 8080

// listener starts a pod that accepts connections and says nothing.
func (c *Cluster) listener(ctx context.Context, ns string) (*corev1.Pod, error) {
	return c.testPod(ctx, ns, "nc", "-lk", "-p", strconv.Itoa(testPort), "-e", "true")
}

// connectsOut tells whether a pod still gets out, after giving a new rule time to reach its node.
func (c *Cluster) connectsOut(ctx context.Context, p Proof, from *corev1.Pod, to target) Proof {
	for try := range 6 {
		if try > 0 {
			time.Sleep(2 * time.Second)
		}
		ok, err := c.connects(ctx, from, to.ip, to.port)
		switch {
		case ok:
			continue
		case isRefusal(err):
			p.Outcome, p.Detail = "blocked", "A pod without our rules can connect there. A pod in this namespace can't."
		default:
			p.Outcome, p.Detail = "invalid", "The test couldn't finish: "+shorten(err.Error())
		}
		return p
	}
	p.Outcome, p.Detail = "allowed", "It connected. Either another network policy allows it, or your cluster's network doesn't support them."
	return p
}

// attackOut tries to send data out of a namespace. free says why that's allowed there. Then nothing is tried.
func (c *Cluster) attackOut(ctx context.Context, ns string, to target, free string) Proof {
	p := Proof{Namespace: ns, Rule: "out", Name: "Send data out of the namespace"}
	if free != "" {
		p.Outcome, p.Detail = "not-tested", free
		return p
	}
	from, err := c.prober(ctx, ns)
	if err != nil {
		p.Outcome, p.Detail = "invalid", "The test pod didn't start: "+shorten(err.Error())
		return p
	}
	return c.connectsOut(ctx, p, from, to)
}

// tryNewNamespace makes a namespace the way anyone would, and sees whether it starts closed.
func (c *Cluster) tryNewNamespace(ctx context.Context, outside *corev1.Pod, to target, create func(map[string]string) (*corev1.Namespace, error)) ([]Proof, error) {
	if !c.serves(generatingGVR) {
		return nil, nil
	}
	if _, err := c.dyn.Resource(generatingGVR).Get(ctx, newSpaces, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	p := Proof{Namespace: "a new namespace", Rule: "new", Name: "Send data out of a namespace created just now"}
	ns, err := create(map[string]string{testLabel: "yes"})
	if err != nil {
		return nil, fmt.Errorf("create a test namespace: %w", err)
	}
	from, err := c.prober(ctx, ns.Name)
	if err != nil {
		p.Outcome, p.Detail = "invalid", "The test pod didn't start: "+shorten(err.Error())
		return []Proof{p}, nil
	}
	return []Proof{c.connectsOut(ctx, p, from, to)}, nil
}

// attackNetwork tries to connect to one namespace's apps from outside it, and from a new pod in it to the
// cloud's own address. Each try has a control: something that must work, or a refusal proves nothing.
func (c *Cluster) attackNetwork(ctx context.Context, base Proof, outside *corev1.Pod, api string, separate, cloud, hasCloud bool, public []labels.Selector) (out []Proof) {
	add := func(p Proof, outcome, detail string) {
		p.Outcome, p.Detail = outcome, detail
		out = append(out, p)
	}
	creds := base
	creds.Rule, creds.Name = "cloud", "Ask the cloud for the node's credentials"
	if cloud && !hasCloud {
		add(creds, "absent", "Nothing answers at the cloud's credentials address here, even without our rules.")
		cloud = false
	}
	var targets []target
	if separate {
		var err error
		if targets, err = c.targets(ctx, base.Namespace, public); err != nil {
			add(base, "invalid", "We couldn't find its apps: "+err.Error())
		} else if len(targets) == 0 {
			add(base, "not-tested", "It has no running app with a private TCP service to connect to.")
		}
	}
	if len(targets) == 0 && !cloud {
		return out
	}
	inside, err := c.prober(ctx, base.Namespace)
	if err != nil {
		detail := "The test pod didn't start: " + shorten(err.Error())
		for _, t := range targets {
			p := base
			p.App = t.service
			add(p, "invalid", detail)
		}
		if cloud {
			add(creds, "invalid", detail)
		}
		return out
	}
	// A new rule can take a moment to reach every node.
	refused := func(from *corev1.Pod, host string, port int32) (bool, error) {
		for try := range 6 {
			if try > 0 {
				time.Sleep(2 * time.Second)
			}
			if ok, err := c.connects(ctx, from, host, port); !ok {
				return isRefusal(err), err
			}
		}
		return false, nil
	}
	report := func(p Proof, from *corev1.Pod, host string, port int32, good string) {
		stopped, err := refused(from, host, port)
		switch {
		case stopped:
			add(p, "blocked", good)
		case err != nil:
			add(p, "invalid", "The test couldn't finish: "+shorten(err.Error()))
		default:
			add(p, "allowed", "It connected. Either another network policy allows it, or your cluster's network doesn't support them.")
		}
	}
	for _, t := range targets {
		p := base
		p.App = t.service
		if ok, _ := c.connects(ctx, inside, t.ip, t.port); !ok {
			add(p, "invalid", "It didn't answer its own namespace either, so this test proves nothing.")
			continue
		}
		report(p, outside, t.ip, t.port, "Its own namespace can connect. A pod in another namespace can't.")
	}
	if cloud {
		if ok, _ := c.connects(ctx, inside, api, 443); !ok {
			add(creds, "invalid", "The test pod couldn't reach Kubernetes either, so this test proves nothing.")
		} else {
			report(creds, inside, cloudAddress, 80, "A pod without our rules can connect. A pod in this namespace can't.")
		}
	}
	return out
}

const guestLabel = "diamondkube.test/guest"

// isGuest recognises the rule that lets our own test pod in for a moment.
func isGuest(p networkingv1.NetworkPolicy) bool {
	if p.Name != testPrefix+"guest" || len(p.Spec.Egress) > 0 || len(p.Spec.Ingress) != 1 || len(p.Spec.Ingress[0].From) != 1 {
		return false
	}
	x := p.Spec.Ingress[0].From[0]
	return x.PodSelector != nil && x.PodSelector.MatchLabels[guestLabel] == "yes"
}

// attackApps connects to each app from another namespace, and from a pod next to it. First, a rule that
// only lasts for the test lets one pod of ours in. Without that, a refusal could also mean that the app
// doesn't answer.
func (c *Cluster) attackApps(ctx context.Context, base Proof, outside, guest *corev1.Pod, public []labels.Selector) (out []Proof) {
	far, near := base, base
	near.Rule, near.Name = "app", "Connect from another app in the same namespace"
	all := func(outcome, detail string) []Proof {
		far.Outcome, far.Detail, near.Outcome, near.Detail = outcome, detail, outcome, detail
		return []Proof{far, near}
	}
	targets, err := c.targets(ctx, base.Namespace, public)
	if err != nil {
		return all("invalid", "We couldn't find its apps: "+err.Error())
	}
	if len(targets) == 0 {
		return all("not-tested", "It has no running app with a private TCP service to connect to.")
	}
	inside, err := c.prober(ctx, base.Namespace)
	if err != nil {
		return all("invalid", "The test pod didn't start: "+shorten(err.Error()))
	}
	let := networkPolicy(base.Namespace, testPrefix+"guest", map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Ingress"},
		"ingress": []any{map[string]any{"from": []any{map[string]any{
			"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": guest.Namespace}},
			"podSelector":       map[string]any{"matchLabels": map[string]any{guestLabel: "yes"}}}}}}})
	policies := c.dyn.Resource(networkGVR).Namespace(base.Namespace)
	remove := func() error {
		delCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		defer cancel()
		if err := policies.Delete(delCtx, let.GetName(), metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("remove temporary network policy %s/%s: %w", base.Namespace, let.GetName(), err)
		}
		return nil
	}
	if err := remove(); err != nil { // from a run that was interrupted
		return all("invalid", "We couldn't clear an old temporary test rule: "+shorten(err.Error()))
	}
	if _, err := policies.Create(ctx, let, metav1.CreateOptions{}); err != nil {
		return all("invalid", "We couldn't let our own test pod in: "+shorten(err.Error()))
	}
	defer func() {
		if err := remove(); err != nil {
			out = append(out, Proof{
				Namespace: base.Namespace,
				Rule:      "cleanup",
				Name:      "Remove temporary network test rule",
				Outcome:   "invalid",
				Detail:    "Could not remove temporary network policy " + base.Namespace + "/" + let.GetName() + ": " + shorten(err.Error()),
			})
		}
	}()
	for _, t := range targets {
		answers := false
		for try := 0; try < 8 && !answers; try++ {
			if try > 0 {
				time.Sleep(2 * time.Second)
			}
			answers, _ = c.connects(ctx, guest, t.ip, t.port)
		}
		for _, x := range []struct {
			Proof
			from *corev1.Pod
			good string
		}{
			{far, outside, "A pod that we let in for this test can connect. Another one next to it can't."},
			{near, inside, "A pod that we let in for this test can connect. A pod in the app's own namespace can't."},
		} {
			p := x.Proof
			p.App = t.service
			ok, err := c.connects(ctx, x.from, t.ip, t.port)
			switch {
			case !answers:
				p.Outcome, p.Detail = "invalid", "It didn't answer the pod that we let in either, so this test proves nothing."
			case ok:
				p.Outcome, p.Detail = "allowed", "It connected. Another network policy allows it, or your cluster's network doesn't support them."
			case isRefusal(err):
				p.Outcome, p.Detail = "blocked", x.good
			default:
				p.Outcome, p.Detail = "invalid", "The test couldn't finish: "+shorten(err.Error())
			}
			out = append(out, p)
		}
	}
	return out
}

// targets picks running pods behind private TCP services.
func (c *Cluster) targets(ctx context.Context, ns string, public []labels.Selector) ([]target, error) {
	svcs, err := c.kube.CoreV1().Services(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	pods, err := c.kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	var out []target
	for _, s := range svcs.Items {
		if len(s.Spec.Selector) == 0 || len(out) == maxTestedPerNS {
			continue
		}
		sel := labels.SelectorFromSet(s.Spec.Selector)
		for _, p := range pods.Items {
			set := labels.Set(p.Labels)
			if !sel.Matches(set) || !ready(&p) || p.Spec.HostNetwork ||
				slices.ContainsFunc(public, func(x labels.Selector) bool { return x.Matches(set) }) {
				continue
			}
			if port := tcpPort(s, p); port != 0 {
				out = append(out, target{s.Name, p.Status.PodIP, port})
				break
			}
		}
	}
	return out, nil
}

// tcpPort is the port on which a service's pod really listens. A service can name it instead of a number.
// It's 0 if there is none.
func tcpPort(s corev1.Service, p corev1.Pod) int32 {
	for _, sp := range s.Spec.Ports {
		if sp.Protocol != corev1.ProtocolTCP {
			continue
		}
		if sp.TargetPort.StrVal == "" {
			return sp.TargetPort.IntVal
		}
		for _, ct := range p.Spec.Containers {
			for _, cp := range ct.Ports {
				if cp.Name == sp.TargetPort.StrVal {
					return cp.ContainerPort
				}
			}
		}
	}
	return 0
}

func ready(p *corev1.Pod) bool {
	return p.DeletionTimestamp == nil && slices.ContainsFunc(p.Status.Conditions, func(x corev1.PodCondition) bool {
		return x.Type == corev1.PodReady && x.Status == corev1.ConditionTrue
	})
}

// prober starts a small pod that can try connections. It meets every rule and stops by itself.
func (c *Cluster) prober(ctx context.Context, ns string) (*corev1.Pod, error) {
	return c.testPod(ctx, ns, "sleep", "240")
}

// testPod stays outside a mesh. There, every connection seems to work, because the mesh answers it first.
func (c *Cluster) testPod(ctx context.Context, ns string, command ...any) (*corev1.Pod, error) {
	return c.startPod(ctx, ns, map[string]any{managedByLabel: managedBy, "istio.io/dataplane-mode": "none", "sidecar.istio.io/inject": "false"}, map[string]any{linkerdInject: "disabled"}, command...)
}

// startPod starts a small pod that follows all of our own rules.
func (c *Cluster) startPod(ctx context.Context, ns string, labels, notes map[string]any, command ...any) (*corev1.Pod, error) {
	spec := compliantPod()
	ct := spec["containers"].([]any)[0].(map[string]any)
	ct["image"], ct["command"] = proberImage, command
	// With too little processor time, a slow start could look like a refused connection.
	ct["resources"].(map[string]any)["limits"] = map[string]any{"cpu": "500m", "memory": "32Mi"}
	spec["automountServiceAccountToken"] = false
	spec["restartPolicy"] = "Never"
	spec["activeDeadlineSeconds"] = int64(240)
	spec["terminationGracePeriodSeconds"] = int64(0)
	o := map[string]any{"spec": spec, "metadata": map[string]any{
		"generateName": testPrefix, "namespace": ns, "labels": labels, "annotations": notes}}
	pod := &corev1.Pod{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o, pod); err != nil {
		return nil, err
	}
	pod, err := c.kube.CoreV1().Pods(ns).Create(ctx, pod, metav1.CreateOptions{})
	if err != nil {
		return nil, err
	}
	name, why := pod.Name, "it's still waiting"
	for range 60 {
		time.Sleep(time.Second)
		if pod, err = c.kube.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{}); err != nil {
			return nil, err
		}
		if ready(pod) {
			return pod, nil
		}
		for _, s := range pod.Status.ContainerStatuses {
			if s.State.Waiting != nil {
				why = s.State.Waiting.Reason + " " + s.State.Waiting.Message
			}
		}
	}
	return nil, errors.New(why)
}

// connects opens a TCP connection and closes it again. It sends nothing.
func (c *Cluster) connects(ctx context.Context, from *corev1.Pod, host string, port int32) (bool, error) {
	if net.ParseIP(host) == nil {
		return false, fmt.Errorf("%q isn't an address", host)
	}
	r := c.exec(ctx, from, "nc", "-z", "-w", "3", host, strconv.Itoa(int(port)))
	return r.err == nil, r.err
}

// isRefusal tells a failed connection from a test that couldn't run.
func isRefusal(err error) bool {
	var code exec.CodeExitError
	return errors.As(err, &code) && code.Code == 1
}

// removeTests removes the pods and namespaces of tests, also those of a run that was interrupted.
func (c *Cluster) removeTests(ctx context.Context) error {
	o := metav1.ListOptions{LabelSelector: managedByLabel + "=" + managedBy}
	pods, err := c.kube.CoreV1().Pods("").List(ctx, o)
	if err != nil {
		return err
	}
	var errs []error
	for _, p := range pods.Items {
		if strings.HasPrefix(p.Name, testPrefix) {
			errs = append(errs, c.kube.CoreV1().Pods(p.Namespace).Delete(ctx, p.Name, metav1.DeleteOptions{}))
		}
	}
	nps, err := c.kube.NetworkingV1().NetworkPolicies("").List(ctx, o)
	if err != nil {
		return err
	}
	for _, p := range nps.Items {
		if strings.HasPrefix(p.Name, testPrefix) {
			errs = append(errs, c.kube.NetworkingV1().NetworkPolicies(p.Namespace).Delete(ctx, p.Name, metav1.DeleteOptions{}))
		}
	}
	for _, gvr := range append([]schema.GroupVersionResource{accessGVR}, linkerdGVRs...) {
		if !c.serves(gvr) {
			continue
		}
		l, err := c.dyn.Resource(gvr).List(ctx, o)
		if err != nil {
			return err
		}
		for _, p := range l.Items {
			if strings.HasPrefix(p.GetName(), testPrefix) {
				errs = append(errs, c.dyn.Resource(gvr).Namespace(p.GetNamespace()).Delete(ctx, p.GetName(), metav1.DeleteOptions{}))
			}
		}
	}
	svcs, err := c.kube.CoreV1().Services("").List(ctx, o)
	if err != nil {
		return err
	}
	for _, s := range svcs.Items {
		if strings.HasPrefix(s.Name, testPrefix) {
			errs = append(errs, c.kube.CoreV1().Services(s.Namespace).Delete(ctx, s.Name, metav1.DeleteOptions{}))
		}
	}
	nss, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	for _, n := range nss.Items {
		if strings.HasPrefix(n.Name, testPrefix) && (n.Labels[managedByLabel] == managedBy || n.Labels[testLabel] != "") {
			errs = append(errs, c.kube.CoreV1().Namespaces().Delete(ctx, n.Name, metav1.DeleteOptions{}))
		}
	}
	return errors.Join(errs...)
}

// reachesEveryApp recognises the opening for tools that serve every app, such as Traefik and Prometheus.
func reachesEveryApp(p networkingv1.NetworkPolicy) bool {
	return slices.ContainsFunc(p.Spec.Egress, func(r networkingv1.NetworkPolicyEgressRule) bool {
		return len(r.Ports) == 0 && slices.ContainsFunc(r.To, func(t networkingv1.NetworkPolicyPeer) bool {
			s := t.NamespaceSelector
			return s != nil && t.PodSelector == nil && len(s.MatchLabels)+len(s.MatchExpressions) == 0
		})
	})
}
