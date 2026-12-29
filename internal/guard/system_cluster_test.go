//go:build cluster

package guard

import (
	"os"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Closes every system namespace of the real cluster that it knows, restarts what's in them, and
// sees that the cluster still does its work. DIAMONDKUBE_TEST_SYSTEM lists those that must close.
func TestSystemOnTheCluster(t *testing.T) {
	must := strings.Fields(os.Getenv("DIAMONDKUBE_TEST_SYSTEM"))
	if len(must) == 0 {
		t.Skip("set DIAMONDKUBE_TEST_SYSTEM, such as \"kube-system kyverno\"")
	}
	c, ctx := testCluster(t)
	parts, err := c.extensions(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("adds to Kubernetes:", parts)
	ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkDeny, System: must}
	p, _, _ := apply(t, c, ctx, ch)
	t.Cleanup(func() { _ = c.Restore(ctx, nil) })
	on := 0
	for _, s := range p.System {
		t.Logf("%+v", s)
		if s.On {
			on++
		}
	}
	if on != len(must) {
		t.Fatalf("%d closed, not %d", on, len(must))
	}

	// A rule that only leaves old connections alone would hide a mistake. So start everything again.
	for _, ns := range must {
		l, err := c.kube.AppsV1().Deployments(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range l.Items {
			kubectl(t, "", "rollout", "restart", "-n", ns, "deployment/"+d.Name)
		}
		for _, d := range l.Items {
			kubectl(t, "", "rollout", "status", "-n", ns, "deployment/"+d.Name, "--timeout=120s")
		}
		sets, err := c.kube.AppsV1().DaemonSets(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range sets.Items {
			if !d.Spec.Template.Spec.HostNetwork {
				kubectl(t, "", "rollout", "restart", "-n", ns, "daemonset/"+d.Name)
				kubectl(t, "", "rollout", "status", "-n", ns, "daemonset/"+d.Name, "--timeout=120s")
			}
		}
	}
	eventually(t, "the cluster still works", func() (bool, string) {
		if err := c.systemWorks(ctx, parts); err != nil {
			return false, err.Error()
		}
		return true, ""
	})
	ps, err := c.ProveNetwork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	blocked := map[string]bool{}
	for _, x := range ps {
		t.Logf("%s/%s: %s: %s: %s", x.Namespace, x.App, x.Rule, x.Outcome, x.Detail)
		blocked[x.Namespace] = blocked[x.Namespace] || (x.Rule == "out" && x.Outcome == "blocked")
	}
	for _, ns := range must {
		if !blocked[ns] {
			t.Errorf("a pod in %s can still send data anywhere", ns)
		}
	}
	r := saved(t, c, ctx, ch)
	if v, err := readOnly(t, c).Review(ctx, r); err != nil || v.Count(Broken) > 0 {
		t.Errorf("%v %s", err, v.Text("x"))
	}
}
