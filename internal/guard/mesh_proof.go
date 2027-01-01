package guard

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// ProveConnections tests the network's rules, and then the mesh's.
func (c *Cluster) ProveConnections(ctx context.Context) ([]Proof, error) {
	out, err := c.ProveNetwork(ctx)
	if err != nil {
		return nil, err
	}
	mesh, err := c.ProveMesh(ctx)
	return append(out, mesh...), err
}

// ProveMesh calls a pod of its own in each namespace with our rules for Istio or Linkerd. A mesh accepts a
// connection before it judges it, so only an answer counts. Your apps receive nothing.
func (c *Cluster) ProveMesh(ctx context.Context) ([]Proof, error) {
	limited, linkerd, reports := map[string]bool{}, map[string]bool{}, map[string]bool{}
	var spaces []string
	add := func(ns string) {
		if !slices.Contains(spaces, ns) {
			spaces = append(spaces, ns)
		}
	}
	if _, err := c.each(ctx, encryptGVR, func(o unstructured.Unstructured) {
		if ours(&o) && o.GetName() == strictPolicy {
			add(o.GetNamespace())
		}
	}); err != nil {
		return nil, err
	}
	if _, err := c.each(ctx, accessGVR, func(o unstructured.Unstructured) {
		if ours(&o) && o.GetName() == noCalls {
			limited[o.GetNamespace()] = true
			add(o.GetNamespace())
		}
	}); err != nil {
		return nil, err
	}
	if _, err := c.each(ctx, serverGVR, func(o unstructured.Unstructured) {
		if ns := o.GetNamespace(); ours(&o) && !strings.HasPrefix(o.GetName(), testPrefix) {
			add(ns)
			linkerd[ns] = true
			limited[ns] = limited[ns] || o.GetName() == proxyPolicy
			reports[ns] = reports[ns] || str(o.Object, "spec", "accessPolicy") == "audit"
		}
	}); err != nil {
		return nil, err
	}
	out := []Proof{}
	if len(spaces) == 0 {
		return out, nil
	}
	slices.Sort(spaces)

	clean := func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		_ = c.removeTests(ctx)
	}
	clean()
	defer clean()
	// One caller outside the mesh, and one inside it, in a namespace that joins the way yours does.
	first, err := c.kube.CoreV1().Namespaces().Get(ctx, spaces[0], metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	caller := func(join bool) (*corev1.Pod, error) {
		l := map[string]string{managedByLabel: managedBy}
		for _, k := range meshLabels {
			if v := first.Labels[k]; v != "" && join {
				l[k] = v
			}
		}
		notes := map[string]string{linkerdInject: "disabled"}
		if join && linkerd[spaces[0]] {
			notes[linkerdInject] = "enabled"
		}
		ns, err := c.kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: testPrefix, Labels: l, Annotations: notes}}, metav1.CreateOptions{})
		if err != nil {
			return nil, fmt.Errorf("create a test namespace: %w", err)
		}
		if join {
			return c.member(ctx, ns.Name, "sleep", "240")
		}
		return c.prober(ctx, ns.Name)
	}
	outside, err := caller(false)
	if err != nil {
		return nil, fmt.Errorf("the test pod didn't start: %w", err)
	}
	var stranger *corev1.Pod
	var strangerWhy error
	if len(limited) > 0 {
		if stranger, strangerWhy = caller(true); strangerWhy == nil && !inMesh(stranger) && !inLinkerd(stranger) {
			strangerWhy = fmt.Errorf("our test pod didn't join the mesh")
		}
	}

	closed := map[string]bool{}
	nps, err := c.kube.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{LabelSelector: managedByLabel + "=" + managedBy})
	if err != nil {
		return nil, err
	}
	for _, p := range nps.Items {
		closed[p.Namespace] = closed[p.Namespace] || p.Name == separatePolicy
	}
	results := make([][]Proof, len(spaces))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 3)
	for i, ns := range spaces {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			skip := ""
			if i >= maxTestedSpaces {
				skip = fmt.Sprintf("We test %d namespaces at a time.", maxTestedSpaces)
			} else if reports[ns] {
				skip = "You chose to only report here, so Linkerd refuses nothing."
			}
			results[i] = c.attackMesh(ctx, ns, outside, stranger, strangerWhy, limited[ns], closed[ns], linkerd[ns], skip)
		})
	}
	wg.Wait()
	return slices.Concat(results...), nil
}

// member starts a pod that joins the mesh if its namespace does.
func (c *Cluster) member(ctx context.Context, ns string, command ...any) (*corev1.Pod, error) {
	return c.startPod(ctx, ns, map[string]any{managedByLabel: managedBy, "app": testPrefix + command[0].(string)}, nil, command...)
}

// attackMesh calls the apps of one namespace from outside the mesh, and from an app in the mesh without
// permission.
func (c *Cluster) attackMesh(ctx context.Context, ns string, outside, stranger *corev1.Pod, strangerWhy error, limited, closed, linkerd bool, skip string) (res []Proof) {
	out := []Proof{{Namespace: ns, Rule: "mesh-plain", Name: "Call without encryption, or saying who it is"}}
	if limited {
		out = append(out, Proof{Namespace: ns, Rule: "mesh-calls", Name: "Call from another app in the mesh, without permission"})
	}
	all := func(outcome, detail string) []Proof {
		for i := range out {
			out[i].Outcome, out[i].Detail = outcome, detail
		}
		return out
	}
	if skip != "" {
		return all("not-tested", skip)
	}
	svc, err := c.kube.CoreV1().Services(ns).Create(ctx, &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{GenerateName: testPrefix, Labels: map[string]string{managedByLabel: managedBy}},
		Spec: corev1.ServiceSpec{Selector: map[string]string{managedByLabel: managedBy, "app": testPrefix + "nc"},
			Ports: []corev1.ServicePort{{Name: "tcp-test", Port: testPort, TargetPort: intstr.FromInt32(testPort)}}},
	}, metav1.CreateOptions{})
	if err != nil {
		return all("invalid", "We couldn't create a test service: "+shorten(err.Error()))
	}
	// Where each app has its own callers, nothing may call our test pod. So for the test, one rule lets in
	// what belongs to this namespace, and the network lets everyone through: only the mesh is tested here.
	defer func() {
		if err := c.keepTestsOut(ctx, ns); err != nil {
			res = append(res, Proof{
				Namespace: ns,
				Rule:      "cleanup",
				Name:      "Remove temporary mesh test rules",
				Outcome:   "invalid",
				Detail:    "Could not remove temporary test rules in " + ns + ": " + shorten(err.Error()),
			})
		}
	}()
	if err := c.letTestsIn(ctx, ns, limited, linkerd); err != nil {
		return all("invalid", "We couldn't let our own test pods in: "+shorten(err.Error()))
	}
	// It sends back whatever it receives. The same pod also is the caller that must succeed.
	pod, err := c.member(ctx, ns, "nc", "-lk", "-p", strconv.Itoa(testPort), "-e", "cat")
	if err != nil {
		return all("invalid", "The test pod didn't start: "+shorten(err.Error()))
	}
	if !inMesh(pod) && !inLinkerd(pod) {
		return all("not-tested", "New pods don't join the mesh by themselves here, so our test pod isn't part of it.")
	}
	inside, err := c.member(ctx, ns, "sleep", "240")
	if err != nil {
		return all("invalid", "The test pod didn't start: "+shorten(err.Error()))
	}
	// The control: without it, silence would prove nothing. A new pod can take a moment to be known everywhere.
	var ok bool
	for try := 0; try < 10 && !ok; try++ {
		if try > 0 {
			time.Sleep(2 * time.Second)
		}
		ok, err = c.answers(ctx, inside, svc.Spec.ClusterIP)
	}
	if !ok {
		detail := "Our test pod didn't answer an app of its own namespace either, so this test proves nothing."
		if err != nil {
			detail = "The test couldn't finish: " + shorten(err.Error())
		}
		return all("invalid", detail)
	}
	for i, from := range []*corev1.Pod{outside, stranger}[:len(out)] {
		if i == 1 && strangerWhy != nil {
			out[i].Outcome, out[i].Detail = "invalid", "The caller in the mesh didn't start: "+shorten(strangerWhy.Error())
			continue
		}
		out[i].Outcome, out[i].Detail = "allowed", "It got an answer. Another rule may allow it."
		for try := range 5 {
			if try > 0 {
				time.Sleep(2 * time.Second)
			}
			got, err := c.answers(ctx, from, svc.Spec.ClusterIP)
			if err != nil {
				out[i].Outcome, out[i].Detail = "invalid", "The test couldn't finish: "+shorten(err.Error())
				break
			}
			if !got {
				out[i].Outcome, out[i].Detail = "blocked", "An app of the same namespace gets an answer from our test pod. This caller doesn't."
				if closed {
					out[i].Detail += " Your network rules may refuse it too, so we can't tell which of the two did."
				}
				break
			}
		}
	}
	return out
}

const meshTest = testPrefix + "mesh"

// letTestsIn opens the network for our own test pods, so that only the mesh can refuse them. limited
// means that each app here has its own callers. Then our pod needs a rule that lets its namespace in. Linkerd
// has no rule for a whole namespace, so there the pod gets a rule of its own, like the ones that your apps have.
func (c *Cluster) letTestsIn(ctx context.Context, ns string, limited, linkerd bool) error {
	if err := c.keepTestsOut(ctx, ns); err != nil { // from a run that was interrupted
		return err
	}
	pods := map[string]any{"matchLabels": map[string]any{managedByLabel: managedBy}}
	np := networkPolicy(ns, meshTest, map[string]any{"podSelector": pods, "policyTypes": []any{"Ingress", "Egress"}, "ingress": []any{map[string]any{}}, "egress": []any{map[string]any{}}})
	if _, err := c.dyn.Resource(networkGVR).Namespace(ns).Create(ctx, np, metav1.CreateOptions{}); err != nil {
		return err
	}
	if linkerd {
		who := callerSet{all: true}
		if limited {
			who = callerSet{spaces: []string{ns}}
		}
		for _, o := range []*unstructured.Unstructured{
			linkerdObject(identityGVR, "MeshTLSAuthentication", ns, meshTest, who.spec()),
			admits(ns, meshTest, meshTest, "MeshTLSAuthentication", meshTest),
			server(ns, meshTest, selects(map[string]string{managedByLabel: managedBy, "app": testPrefix + "nc"}), int64(testPort), "opaque", "deny"),
		} {
			gvr, _ := gvrOf(o)
			if _, err := c.dyn.Resource(gvr).Namespace(ns).Create(ctx, o, metav1.CreateOptions{}); err != nil {
				return err
			}
		}
		return nil
	}
	if !limited {
		return nil
	}
	rule := access(ns, meshTest, map[string]any{"action": "ALLOW", "selector": selects(map[string]string{managedByLabel: managedBy, "app": testPrefix + "nc"}),
		"rules": []any{map[string]any{"from": fromMesh(ns)}}})
	_, err := c.dyn.Resource(accessGVR).Namespace(ns).Create(ctx, rule, metav1.CreateOptions{})
	return err
}

// keepTestsOut takes the rules for the test away again, also if the test was stopped.
func (c *Cluster) keepTestsOut(ctx context.Context, ns string) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
	defer cancel()
	var errs []error
	gvrs := []schema.GroupVersionResource{networkGVR}
	for _, gvr := range append([]schema.GroupVersionResource{accessGVR}, linkerdGVRs...) {
		if c.serves(gvr) {
			gvrs = append(gvrs, gvr)
		}
	}
	for _, gvr := range gvrs {
		if err := c.dyn.Resource(gvr).Namespace(ns).Delete(ctx, meshTest, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, fmt.Errorf("remove temporary %s %s/%s: %w", gvr.Resource, ns, meshTest, err))
		}
	}
	return errors.Join(errs...)
}

// answers sends a word to the test pod, and tells whether it came back.
func (c *Cluster) answers(ctx context.Context, from *corev1.Pod, ip string) (bool, error) {
	r := c.execIn(ctx, from, "test", 15*time.Second, "sh", "-c", `echo diamondkube | nc -w 3 "$0" "$1"; true`, ip, strconv.Itoa(testPort))
	return strings.Contains(r.out, "diamondkube"), r.err
}
