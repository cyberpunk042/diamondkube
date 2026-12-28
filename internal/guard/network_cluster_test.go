//go:build cluster

package guard

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestNetwork(t *testing.T) {
	c, ctx := testCluster(t)
	ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkSeparate}
	outcomes := func() map[string]string {
		ps, err := c.ProveNetwork(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, p := range ps {
			t.Logf("%s/%s: %s: %s: %s", p.Namespace, p.App, p.Rule, p.Outcome, p.Detail)
			out[p.Namespace+" "+p.Rule] = p.Outcome
		}
		return out
	}

	// Someone else's rules in "batch" must be found and left alone.
	theirs := &netv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "theirs", Namespace: "batch"},
		Spec: netv1.NetworkPolicySpec{PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeIngress}}}
	if _, err := c.kube.NetworkingV1().NetworkPolicies("batch").Create(ctx, theirs, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = c.kube.NetworkingV1().NetworkPolicies("batch").Delete(ctx, "theirs", metav1.DeleteOptions{})
	}()

	p, _, _ := apply(t, c, ctx, ch)
	for _, n := range p.Network {
		if n.Namespace == "batch" && (n.Separate || n.Cloud || !strings.Contains(n.SeparateWhy, "theirs")) {
			t.Errorf("batch has rules of its own: %+v", n)
		}
	}
	o := outcomes()
	if o["payments separate"] != "blocked" {
		t.Error("a stranger reached checkout-api")
	}
	if _, tested := o["batch separate"]; tested {
		t.Error("batch isn't ours to test")
	}
	if o["payments cloud"] != "blocked" && o["payments cloud"] != "absent" {
		t.Errorf("cloud credentials: %s", o["payments cloud"])
	}

	// The proof must notice when a rule does nothing: allow everyone, behind the wizard's back.
	hole := &netv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Name: "hole", Namespace: "payments"},
		Spec: netv1.NetworkPolicySpec{Ingress: []netv1.NetworkPolicyIngressRule{{}}, PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeIngress}}}
	if _, err := c.kube.NetworkingV1().NetworkPolicies("payments").Create(ctx, hole, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = c.kube.NetworkingV1().NetworkPolicies("payments").Delete(ctx, "hole", metav1.DeleteOptions{})
	}()
	if o := outcomes(); o["payments separate"] != "allowed" {
		t.Errorf("the proof missed an open door: %v", o)
	}

	nss, _ := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	for _, n := range nss.Items {
		if strings.HasPrefix(n.Name, testPrefix) && n.Status.Phase == corev1.NamespaceActive {
			t.Errorf("%s was left behind", n.Name)
		}
	}
}

// If we can't find what controls a mesh, our rules can't fit it, and must stay off.
func TestMeshIsLeftAlone(t *testing.T) {
	c, ctx := testCluster(t)
	if c.serves(meshes[0].gvr) {
		t.Skip("this cluster has the real Istio")
	}
	kubectl(t, `apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: authorizationpolicies.security.istio.io}
spec:
  group: security.istio.io
  scope: Namespaced
  names: {kind: AuthorizationPolicy, plural: authorizationpolicies}
  versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
`, "create", "-f", "-")
	defer kubectl(t, "", "delete", "crd", "authorizationpolicies.security.istio.io")
	eventually(t, "the cluster serves Istio's API", func() (bool, string) { return c.serves(meshes[0].gvr), "not yet" })

	ws, err := c.Workloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkSeparate}
	facts, err := c.Facts(ctx, ws, ch)
	if err != nil {
		t.Fatal(err)
	}
	rs, _ := networkFor(ws, ch, facts.Network)
	if len(rs) == 0 {
		t.Fatal("no namespaces")
	}
	for _, r := range rs {
		if r.Separate || !strings.Contains(r.SeparateWhy, "Istio") || !r.Cloud {
			t.Errorf("%+v", r)
		}
	}
}
