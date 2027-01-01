//go:build cluster

package guard

import (
	"context"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// withDNS makes sure that there is a service for name lookups. Some test clusters have none.
func withDNS(t *testing.T, c *Cluster) {
	ctx := t.Context()
	dns := &corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: "kube-dns", Namespace: "kube-system"}, Spec: corev1.ServiceSpec{
		Selector: map[string]string{"k8s-app": "kube-dns"}, Ports: []corev1.ServicePort{{Port: 53, Protocol: "UDP", TargetPort: intstr.FromInt32(53)}}}}
	if _, err := c.kube.CoreV1().Services("kube-system").Create(ctx, dns, metav1.CreateOptions{}); err == nil {
		t.Cleanup(func() {
			_ = c.kube.CoreV1().Services("kube-system").Delete(context.Background(), "kube-dns", metav1.DeleteOptions{})
		})
	} else if !apierrors.IsAlreadyExists(err) {
		t.Fatal(err)
	}
}

// Nobody can see an address that's kept in a Secret. If closing breaks such an app, everything must
// go back by itself.
func TestDenyPutsEverythingBack(t *testing.T) {
	c, ctx := testCluster(t)
	withDNS(t, c)
	api, err := c.targets(ctx, "payments", nil)
	if err != nil || len(api) == 0 {
		t.Fatal("no checkout-api", err)
	}
	kubectl(t, "", "create", "namespace", "deny-hidden")
	defer kubectl(t, "", "delete", "namespace", "deny-hidden", "--wait=false")
	kubectl(t, `
apiVersion: v1
kind: Secret
metadata: {name: where, namespace: deny-hidden}
stringData: {ip: "`+api[0].ip+`"}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: hidden, namespace: deny-hidden}
spec:
  selector: {matchLabels: {app: hidden}}
  template:
    metadata: {labels: {app: hidden}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
        - name: hidden
          image: docker.io/rancher/mirrored-library-busybox:1.38.0
          command: [sleep, "100000"]
          env: [{name: IP, valueFrom: {secretKeyRef: {name: where, key: ip}}}]
          readinessProbe: {exec: {command: [sh, -c, "nc -z -w 1 $IP 8080"]}, periodSeconds: 3, timeoutSeconds: 3, failureThreshold: 2}
`, "apply", "-f", "-")
	kubectl(t, "", "rollout", "status", "-n", "deny-hidden", "deployment/hidden", "--timeout=60s")

	ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkDeny}
	ws, _ := c.Workloads(ctx)
	f, err := c.Facts(ctx, ws, ch)
	if err != nil {
		t.Fatal(err)
	}
	p, err := BuildPlan(ws, ch, f)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.Apply(ctx, ch, p.Digest, func(Event) {})
	if err == nil || !strings.Contains(err.Error(), "deny-hidden/hidden stopped working") || !strings.Contains(err.Error(), "Policy rollback completed") {
		t.Fatalf("it didn't notice the broken app: %v", err)
	}
	kubectl(t, "", "rollout", "status", "-n", "deny-hidden", "deployment/hidden", "--timeout=30s")
	if l, err := c.managed(ctx); err != nil || len(l) > 0 {
		t.Errorf("%d policies are still there: %v", len(l), err)
	}
}

// Every app namespace closes at once, new ones too, and what the apps need stays open.
func TestDenyByDefaultOnTheCluster(t *testing.T) {
	c, ctx := testCluster(t)
	withDNS(t, c)
	// An app that may use Kubernetes keeps its way there.
	kubectl(t, "", "create", "namespace", "deny-talks")
	defer kubectl(t, "", "delete", "namespace", "deny-talks", "--wait=false")
	kubectl(t, "", "create", "rolebinding", "talks", "-n", "deny-talks", "--clusterrole=view", "--serviceaccount=deny-talks:default")
	kubectl(t, "", "create", "deployment", "talker", "-n", "deny-talks", "--image=docker.io/rancher/mirrored-library-busybox:1.38.0", "--", "sleep", "100000")
	kubectl(t, "", "rollout", "status", "-n", "deny-talks", "deployment/talker", "--timeout=60s")

	ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkDeny, Outside: []string{"batch"}}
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
	for _, n := range p.Network {
		t.Logf("%s: deny %v %s, separate %v %s, exits %v", n.Namespace, n.Deny, n.DenyWhy, n.Separate, n.SeparateWhy, n.Exits)
		if !n.Deny {
			t.Errorf("%s stays open: %s", n.Namespace, n.DenyWhy)
		}
	}
	if !p.Future {
		t.Error("new namespaces stay open: ", p.FutureWhy)
	}
	_, r, err := c.Apply(ctx, ch, p.Digest, func(e Event) { t.Log(e.Message) })
	if err != nil {
		t.Fatal(err)
	}

	got := map[string]string{}
	ps, err := c.ProveNetwork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range ps {
		t.Logf("%s/%s: %s: %s: %s", x.Namespace, x.App, x.Rule, x.Outcome, x.Detail)
		got[x.Namespace+" "+x.Rule] = x.Outcome
	}
	for k, want := range map[string]string{"payments separate": "blocked", "payments out": "blocked", "frontend out": "blocked", "batch out": "not-tested", "a new namespace new": "blocked"} {
		if got[k] != want {
			t.Errorf("%s: %q, want %q", k, got[k], want)
		}
	}

	// The storefront needs checkout-api, and must still reach it.
	pods, err := c.kube.CoreV1().Pods("frontend").List(ctx, metav1.ListOptions{LabelSelector: "app=storefront"})
	if err != nil || len(pods.Items) == 0 {
		t.Fatal("no storefront", err)
	}
	api, err := c.targets(ctx, "payments", nil)
	if err != nil || len(api) == 0 {
		t.Fatal("no checkout-api", err)
	}
	eventually(t, "the storefront reaches checkout-api", func() (bool, string) {
		ok, err := c.connects(ctx, &pods.Items[0], api[0].ip, api[0].port)
		if err != nil {
			return ok, err.Error()
		}
		return ok, ""
	})

	k8s, err := c.kube.CoreV1().Services("default").Get(ctx, "kubernetes", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	talkers, err := c.kube.CoreV1().Pods("deny-talks").List(ctx, metav1.ListOptions{LabelSelector: "app=talker"})
	if err != nil || len(talkers.Items) == 0 {
		t.Fatal("no talker", err)
	}
	eventually(t, "an app that may use Kubernetes reaches it", func() (bool, string) {
		ok, err := c.connects(ctx, &talkers.Items[0], k8s.Spec.ClusterIP, 443)
		return ok, fmt.Sprint(err)
	})
	if ok, err := c.connects(ctx, &pods.Items[0], k8s.Spec.ClusterIP, 443); ok || !isRefusal(err) {
		t.Errorf("the storefront has no business with Kubernetes, but: %v %v", ok, err)
	}

	d, err := c.Diamond(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range d.Facets {
		// Everything is closed, except for the one app that no rule can limit.
		if s := fmt.Sprint(x.Facts); x.ID == "network" && (x.Level != LevelNone || strings.Count(s, "{gap ") != 1 || !strings.Contains(s, "No network rule applies to analytics-job")) {
			t.Errorf("the diamond doesn't see it: %+v", x)
		}
	}

	// The check: fine now, also with a namespace that Kyverno closed since, but not with a hole.
	reader := readOnly(t, c) // the account for the nightly check must be able to see all of it
	review := func() string {
		v, err := reader.Review(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		return v.Text("test")
	}
	kubectl(t, "", "create", "namespace", "deny-later")
	defer kubectl(t, "", "delete", "namespace", "deny-later", "--wait=false")
	eventually(t, "Kyverno closes a new namespace", func() (bool, string) {
		l, _ := c.kube.NetworkingV1().NetworkPolicies("deny-later").List(ctx, metav1.ListOptions{})
		return len(l.Items) == 3, "not yet"
	})
	if s := review(); !strings.Contains(s, "Still protected") || strings.Contains(s, "aren't in the file") || strings.Contains(s, "cut off") {
		t.Error(s)
	}
	// Applying again must work with it too: the rules there then become ours, instead of Kyverno's.
	if r = saved(t, c, ctx, r.Answers); strings.Contains(review(), "aren't in the file") {
		t.Error(review())
	}
	kubectl(t, `{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: hole, namespace: payments}, spec: {podSelector: {}, policyTypes: [Egress], egress: [{}]}}`, "apply", "-f", "-")
	s := review()
	kubectl(t, "", "delete", "networkpolicy", "-n", "payments", "hole")
	if !strings.Contains(s, "payments: outgoing connections are denied") {
		t.Error(s)
	}

	// Undo removes all of it, also what Kyverno made.
	if err := c.Restore(ctx, nil); err != nil {
		t.Fatal(err)
	}
	l, _ := c.kube.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{})
	for _, x := range l.Items {
		if strings.HasPrefix(x.Name, policyPrefix) {
			t.Errorf("%s is still in %s", x.Name, x.Namespace)
		}
	}
}
