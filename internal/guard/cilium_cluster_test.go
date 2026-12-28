//go:build cluster

package guard

import (
	"cmp"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// An app on its node's network, and one that calls it, uses Kubernetes and mentions a website.
const ciliumApps = `
apiVersion: v1
kind: Namespace
metadata: {name: on-the-node}
---
apiVersion: v1
kind: Service
metadata: {name: collector, namespace: on-the-node}
spec: {selector: {app: collector}, ports: [{port: 80, targetPort: 7998}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: collector, namespace: on-the-node}
spec:
  selector: {matchLabels: {app: collector}}
  template:
    metadata: {labels: {app: collector}}
    spec:
      hostNetwork: true
      terminationGracePeriodSeconds: 0
      containers: [{name: collector, image: "%[1]s", command: [sh, -c, "mkdir /tmp/w; httpd -p 7998 -h /tmp/w; httpd -f -p 7997 -h /tmp/w"]}]
---
apiVersion: v1
kind: Namespace
metadata: {name: caller}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: caller, namespace: caller}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
subjects: [{kind: ServiceAccount, name: default, namespace: caller}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: caller, namespace: caller}
spec:
  selector: {matchLabels: {app: caller}}
  template:
    metadata: {labels: {app: caller}}
    spec:
      terminationGracePeriodSeconds: 0
      containers: [{name: caller, image: "%[1]s", command: [sleep, "100000"], env: [{name: COLLECTOR, value: "http://collector.on-the-node:80"}, {name: SITE, value: "https://%[2]s/v1"}]}]
`

// A cluster whose network is Cilium, made by demo/cilium.sh.
func TestCiliumOnTheCluster(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_CILIUM") == "" {
		t.Skip("needs demo/cilium.sh")
	}
	allowed, other, _ := strings.Cut(cmp.Or(os.Getenv("DIAMONDKUBE_TEST_SITES"), "example.com,github.com"), ",")
	c, ctx := testCluster(t)
	t.Cleanup(func() { _ = c.removeTests(ctx) })
	t.Cleanup(func() {
		kubectl(t, "", "delete", "namespace", "on-the-node", "caller", "--ignore-not-found", "--wait=false")
	})
	kubectl(t, fmt.Sprintf(ciliumApps, proberImage, allowed), "apply", "-f", "-")
	kubectl(t, "", "rollout", "status", "-n", "on-the-node", "deployment/collector", "--timeout=120s")
	kubectl(t, "", "rollout", "status", "-n", "caller", "deployment/caller", "--timeout=120s")

	space := func(labels map[string]string) string {
		t.Helper()
		n, err := c.kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: testPrefix, Labels: labels}}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return n.Name
	}
	pod := func(ns string, listen bool) *corev1.Pod {
		t.Helper()
		f := c.prober
		if listen {
			f = c.listener
		}
		x, err := f(ctx, ns)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	// expect waits, because a rule takes a moment to reach the node.
	expect := func(what string, from *corev1.Pod, to string, port int32, want bool) {
		t.Helper()
		var got bool
		var err error
		for range 10 {
			r := c.exec(ctx, from, "nc", "-z", "-w", "3", to, strconv.Itoa(int(port))) // also takes names
			if got, err = r.err == nil, r.err; got == want {
				return
			}
			time.Sleep(2 * time.Second)
		}
		t.Errorf("%s: connects %v, want %v (%v)", what, got, want, err)
	}
	node, err := c.kube.CoreV1().Pods("on-the-node").List(ctx, metav1.ListOptions{})
	if err != nil || len(node.Items) == 0 {
		t.Fatal(err)
	}
	host := node.Items[0].Status.HostIP
	es, err := c.kube.DiscoveryV1().EndpointSlices("default").List(ctx, metav1.ListOptions{LabelSelector: "kubernetes.io/service-name=kubernetes"})
	if err != nil || len(es.Items) == 0 {
		t.Fatal(err)
	}
	api, apiPort := es.Items[0].Endpoints[0].Addresses[0], *es.Items[0].Ports[0].Port
	proved := func() {
		t.Helper()
		for _, x := range mustProve(t, c) {
			t.Logf("%s/%s: %s: %s: %s", x.Namespace, x.App, x.Rule, x.Outcome, x.Detail)
			if !slices.Contains([]string{"blocked", "absent", "not-tested"}, x.Outcome) {
				t.Errorf("%s %s: %s", x.Namespace, x.Rule, x.Outcome)
			}
		}
	}

	// Only the cloud's credentials. Before we had Cilium's kind of rule, this would have cut apps
	// off from Kubernetes and from their node.
	ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkCloud}
	apply(t, c, ctx, ch)
	caller := pod("caller", false)
	time.Sleep(5 * time.Second)
	expect("Kubernetes, with only the cloud closed", caller, "kubernetes.default", 443, true)
	expect("the node, with only the cloud closed", caller, host, 7998, true)
	expect(other+", with only the cloud closed", caller, other, 443, true)
	expect("the cloud's credentials", caller, cloudAddress, 80, false)
	proved()

	// Everything closed, except what's needed and one website by name.
	ch.Network, ch.Sites = NetworkDeny, map[string][]string{"caller": {allowed}}
	check := readOnly(t, c) // its namespace gets rules too
	ws, err := c.Workloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f, err := c.Facts(ctx, ws, ch)
	if err != nil {
		t.Fatal(err)
	}
	p, err := BuildPlan(ws, ch, f)
	if err != nil {
		t.Fatal(err)
	}
	_, r, err := c.Apply(ctx, ch, p.Digest, func(e Event) { t.Log(e.Message) })
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range p.Network {
		t.Logf("%s: deny %v %s, separate %v %s, sites %v", n.Namespace, n.Deny, n.DenyWhy, n.Separate, n.SeparateWhy, n.Sites)
	}
	if i := slices.IndexFunc(p.Network, func(n NamespaceNetwork) bool { return n.Namespace == "caller" }); !slices.Equal(p.Network[i].Sites, []string{allowed}) {
		t.Errorf("its settings mention %v", p.Network[i].Sites)
	}
	if p.Global != "Cilium" {
		t.Errorf("no rule for the whole cluster: %s", p.GlobalWhy)
	}
	caller = pod("caller", false) // the proofs removed the first one
	expect(other+" by name", caller, other, 443, false)
	expect(allowed+" by name", caller, allowed, 443, true)
	expect(allowed+" on another port", caller, allowed, 80, false)
	expect("Kubernetes by its service", caller, "kubernetes.default", 443, true)
	expect("Kubernetes by its address", caller, api, apiPort, true)
	expect("the app on the node", caller, "collector.on-the-node", 80, true)
	expect("something else on the node", caller, host, 7997, false)
	expect("the cloud's credentials", caller, cloudAddress, 80, false)
	quiet := pod("payments", false)
	expect("Kubernetes, for an app that doesn't use it", quiet, api, apiPort, false)
	expect(allowed+", which only caller may use", quiet, allowed, 443, false)
	proved()

	v, err := check.Review(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if s := v.Text("test"); len(v.Notices) > 0 {
		t.Error(s)
	}
	d, err := c.Diamond(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range d.Facets {
		if x.ID == "network" {
			t.Logf("level %d, unknown %q, %+v", x.Level, x.Unknown, x.Facts)
			if s := fmt.Sprint(x.Facts); x.Unknown != "" || !strings.Contains(s, "Cilium also refuses everything that no rule allows") || !strings.Contains(s, "allowed by name: caller") {
				t.Error("the diamond doesn't know our own rules")
			}
		}
	}

	// Cilium's settings change, and it would stop following rules after its next restart.
	setting := func(v string) {
		t.Helper()
		kubectl(t, "", "patch", "configmap", "cilium-config", "-n", "kube-system", "--type=merge", "-p", `{"data":{"policy-audit-mode":"`+v+`"}}`)
	}
	defer setting("false")
	setting("true")
	if v, err := check.Review(ctx, r); err != nil {
		t.Fatal(err)
	} else if !strings.Contains(v.Text("test"), "Your network rules don't work any more") {
		t.Errorf("the check missed audit mode: %s", v.Text("test"))
	}
	setting("false")

	// A new namespace starts closed, and can still reach Kubernetes.
	fresh := space(map[string]string{testLabel: "yes"})
	from := pod(fresh, false)
	expect("a website, from a new namespace", from, other, 443, false)
	expect("Kubernetes, from a new namespace", from, api, apiPort, true)
	expect("something else on the node, from a new namespace", from, host, 7997, false)

	// Someone deletes every ordinary rule in payments. On its own, that would open it to everyone.
	free := space(map[string]string{managedByLabel: managedBy})
	stranger, answers := pod(free, false), pod(free, true)
	shop, err := c.kube.CoreV1().Pods("payments").List(ctx, metav1.ListOptions{LabelSelector: "app=checkout-api"})
	if err != nil || len(shop.Items) == 0 {
		t.Fatal("no checkout: ", err)
	}
	kubectl(t, "", "delete", "networkpolicies", "--all", "-n", "payments")
	quiet = pod("payments", false)
	expect("into payments without its rules", stranger, shop.Items[0].Status.PodIP, 8080, false)
	expect("out of payments without its rules", quiet, answers.Status.PodIP, testPort, false)
	expect("the pod that answers", stranger, answers.Status.PodIP, testPort, true)

	if v, err = check.Review(ctx, r); err != nil {
		t.Fatal(err)
	} else if !strings.Contains(v.Text("test"), "payments: connections are denied by default") {
		t.Errorf("the check missed it: %s", v.Text("test"))
	}

	// Undo leaves nothing behind.
	if err := c.Restore(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if left, err := c.managed(ctx); err != nil || len(left) > 0 {
		t.Errorf("%d rules are left, %v", len(left), err)
	}
	expect("a website, after Undo", quiet, other, 443, true)
}
