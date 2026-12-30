//go:build cluster

package guard

import (
	"slices"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Someone deleted a namespace since the change. Undo must still put the rules of all the others back.
func TestUndoWithoutANamespace(t *testing.T) {
	c, ctx := testCluster(t)
	kubectl(t, "", "create", "namespace", "gone-soon")
	t.Cleanup(func() {
		kubectl(t, "", "delete", "namespace", "gone-soon", "--ignore-not-found", "--wait=false")
		if err := c.Restore(ctx, nil); err != nil {
			t.Error(err)
		}
	})
	kubectl(t, "", "create", "deployment", "app", "-n", "gone-soon", "--image=docker.io/rancher/mirrored-library-busybox:1.38.0", "--", "sleep", "100000")
	apply(t, c, ctx, Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkDeny})
	on, err := c.managed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in := func(l Snapshot, ns string) int {
		n := 0
		for _, o := range l {
			if o.GetNamespace() == ns {
				n++
			}
		}
		return n
	}
	if in(on, "gone-soon") == 0 || in(on, "payments") == 0 {
		t.Fatal("both namespaces should have rules")
	}

	if err := c.Restore(ctx, nil); err != nil {
		t.Fatal(err)
	}
	kubectl(t, "", "delete", "namespace", "gone-soon", "--timeout=90s")
	if err := c.Restore(ctx, on); err != nil {
		t.Fatal(err)
	}
	now, err := c.managed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range on {
		back := slices.ContainsFunc(now, func(x *unstructured.Unstructured) bool { return key(x) == key(o) })
		if back == (o.GetNamespace() == "gone-soon") {
			t.Errorf("%s: back: %v", key(o), back)
		}
	}
	if slices.ContainsFunc(now, func(x *unstructured.Unstructured) bool { return isTemporary(x.GetName()) }) {
		t.Error("a temporary rule stayed")
	}
}
