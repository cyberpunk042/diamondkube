//go:build cluster

package guard

import (
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// Someone scales Kyverno to zero. It then takes its own gate away, and Kubernetes has to refuse by itself.
func TestKyvernoSwitchedOff(t *testing.T) {
	c, ctx := testCluster(t)
	apply(t, c, ctx, Choices{Profile: Production, Strictness: Enforce, Lock: LockOn})
	proof, err := c.Prove(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range proof {
		if p.Rule != "" && (p.Outcome != "blocked" || !strings.Contains(p.Detail, "Kubernetes itself refused") && !strings.HasPrefix(p.Name, "Misuse")) {
			t.Errorf("%+v", p)
		}
	}
	const space, name = "kyverno", "kyverno-admission-controller"
	scale := func(n string) {
		if _, err := c.kube.AppsV1().Deployments(space).Patch(ctx, name, types.MergePatchType, []byte(`{"spec":{"replicas":`+n+`}}`), metav1.PatchOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(what string, done func() bool) {
		t.Helper()
		for end := time.Now().Add(2 * time.Minute); !done(); time.Sleep(time.Second) {
			if time.Now().After(end) {
				t.Fatal("still not: " + what)
			}
		}
	}
	scale("0")
	t.Cleanup(func() {
		scale("1")
		wait("Kyverno is back", func() bool {
			d, err := c.kube.AppsV1().Deployments(space).Get(ctx, name, metav1.GetOptions{})
			return err == nil && d.Status.ReadyReplicas > 0 && c.tryDeployment(ctx, "frontend", compliantPod()) == nil
		})
	})
	bad := attackPod(Rules[0])
	// A Deployment is only Kyverno's to refuse, so this shows that its gate is gone.
	wait("Kyverno's gate is gone", func() bool { return c.tryDeployment(ctx, "frontend", bad) == nil })
	for _, r := range Rules {
		if err := c.tryPod(ctx, "frontend", attackPod(r)); err == nil || !strings.Contains(err.Error(), lockKind+" '"+policyPrefix) {
			t.Errorf("%s with Kyverno off: %v", r.ID, err)
		}
	}
	if err := c.tryPod(ctx, "frontend", compliantPod()); err != nil {
		t.Errorf("a good pod with Kyverno off: %v", err)
	}
}
