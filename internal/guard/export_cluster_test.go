//go:build cluster

package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The export is worth something only if the files alone bring all protection back.
func TestExportRebuildsEverything(t *testing.T) {
	c, ctx := testCluster(t)
	ch := Choices{Profile: Production, Strictness: Enforce, Network: NetworkSeparate, Images: ImagesKnown, Runtime: "Off"}
	if k, t, _ := c.keeper(ctx); k != nil && t.Ready {
		ch.Runtime = RuntimeBlock
	}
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
	_, r, err := c.Apply(ctx, ch, p.Digest, func(Event) {})
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "infra")
	if plan, err := c.Export(ctx, r, dir, "none", false); err != nil || len(plan) < len(r.Policies) {
		t.Fatal(plan, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatal("a preview wrote something")
	}
	if _, err := c.Export(ctx, r, dir, "none", true); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "tools/install.sh"))
	if err != nil || !strings.Contains(string(b), "install kyverno kyverno oci://ghcr.io/kyverno/charts/kyverno") {
		t.Errorf("%v\n%s", err, b)
	}
	t.Logf("%s", b)

	if err := c.Restore(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if v, err := c.Review(ctx, r); err != nil || v.Count(Broken) == 0 {
		t.Fatal("nothing was removed, so the rest proves nothing", err)
	}
	kubectl(t, "", "apply", "-k", dir)
	if err := c.waitReady(ctx, r.policies()); err != nil {
		t.Fatal(err)
	}
	v, err := c.Review(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if v.Count(Broken) > 0 || v.Count(Unsure) > 0 {
		t.Error(v.Text("test"))
	}
	plan, err := c.Export(ctx, r, dir, "none", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range plan {
		if f.State != FileSame {
			t.Errorf("the second export changed %+v", f)
		}
	}
}
