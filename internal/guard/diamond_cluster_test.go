//go:build cluster

package guard

import (
	"os"
	"slices"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// The diamond must see what really changes in a cluster, and never call something protected too early.
func TestDiamond(t *testing.T) {
	c, ctx := testCluster(t)
	watcher := readOnly(t, c)
	facet := func(id string, saved bool) Facet {
		t.Helper()
		d, err := c.Diamond(ctx, saved)
		if err != nil {
			t.Fatal(err)
		}
		// The watcher has fewer rights, and must come to the same result. Otherwise the history would jump up and down.
		w, _, err := watcher.judge(ctx, saved, itself)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range w.Facets {
			i := slices.IndexFunc(d.Facets, func(f Facet) bool { return f.ID == x.ID })
			if x.Level != d.Facets[i].Level || x.Unknown != d.Facets[i].Unknown {
				t.Errorf("%s: level %d, and the watcher says %d. %s", x.ID, d.Facets[i].Level, x.Level, x.Unknown)
			}
		}
		lowest := LevelZeroTrust
		var out Facet
		for _, f := range d.Facets {
			if f.Unknown != "" && strings.HasPrefix(f.Unknown, "We couldn't look") {
				t.Errorf("%s: %s", f.ID, f.Unknown)
			}
			if f.Level > f.Limit {
				t.Errorf("%s says %d, but can only judge %d", f.ID, f.Level, f.Limit)
			}
			lowest = min(lowest, f.Level)
			if f.ID == id {
				out = f
			}
		}
		if d.Level != lowest || d.First == "" {
			t.Errorf("level %d, weakest %d, first %q", d.Level, lowest, d.First)
		}
		for _, x := range out.Facts {
			t.Logf("%s %d: %s: %s", id, out.Level, x.Kind, x.Text)
		}
		if out.Next != nil {
			t.Logf("next: %s %s %s", out.Next.Text, out.Next.Risk, out.Next.Command)
		}
		return out
	}
	has := func(f Facet, text string) {
		t.Helper()
		for _, x := range f.Facts {
			if strings.Contains(x.Text, text) {
				return
			}
		}
		t.Errorf("%s doesn't say %q: %+v", f.ID, text, f.Facts)
	}

	f := facet("starting", false)
	if f.Level != LevelNone || f.Next == nil || !strings.Contains(f.Next.Command, "helm install kyverno-policies") {
		t.Errorf("%+v", f)
	}
	has(f, "would refuse 1 app: analytics-job")

	// Kubernetes' own check, in every namespace with apps. The weak job already exists, so nothing breaks.
	label := func(value string) {
		for _, ns := range []string{"batch", "data-eng", "frontend", "payments"} {
			p := `{"metadata":{"labels":{"pod-security.kubernetes.io/enforce":` + value + `}}}`
			if _, err := c.kube.CoreV1().Namespaces().Patch(ctx, ns, types.MergePatchType, []byte(p), metav1.PatchOptions{}); err != nil {
				t.Fatal(err)
			}
		}
	}
	defer label("null")
	label(`"baseline"`)
	if f := facet("starting", false); f.Level != LevelBaseline {
		t.Errorf("every namespace blocks at Baseline: %+v", f)
	}
	label("null")

	// The wizard's rules must show up in their own facets, and not be taken for the standard set.
	_, _, before := apply(t, c, ctx, Choices{Profile: Production, Strictness: Enforce, Network: NetworkSeparate})
	if f := facet("starting", false); f.Level != LevelNone {
		t.Errorf("our own rules aren't the standard set: %+v", f)
	}
	if f := facet("images", false); f.Level != LevelBaseline {
		t.Errorf("fixed versions are required now: %+v", f)
	}
	f = facet("network", false)
	has(f, "refuses incoming connections by default")
	has(f, "including the internet")
	if f.Level != LevelNone {
		t.Errorf("outgoing traffic is still open: %+v", f)
	}
	if err := c.Restore(ctx, before); err != nil {
		t.Fatal(err)
	}

	if facet("watching", false).Level != LevelNone || facet("watching", true).Level != LevelBaseline {
		t.Error("a saved setup makes the difference")
	}

	// An app that is cluster admin.
	kubectl(t, "", "create", "clusterrolebinding", "diamond-test", "--clusterrole=cluster-admin", "--serviceaccount=payments:default")
	defer kubectl(t, "", "delete", "clusterrolebinding", "diamond-test", "--ignore-not-found")
	f = facet("permissions", false)
	has(f, "payments/default")
	if f.Level != LevelNone || !strings.Contains(f.Next.Command, "diamond-test") {
		t.Errorf("%+v", f)
	}
}

// Kyverno's real chart. DIAMONDKUBE_TEST_CHART is its rendered YAML when it blocks at Restricted.
func TestDiamondReadsTheChart(t *testing.T) {
	file := os.Getenv("DIAMONDKUBE_TEST_CHART")
	if file == "" {
		t.Skip("DIAMONDKUBE_TEST_CHART isn't set")
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	c, ctx := testCluster(t)
	starting := func() Facet {
		d, err := c.Diamond(ctx, false)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%d %+v %+v", d.Facets[0].Level, d.Facets[0].Facts, d.Facets[0].Next)
		return d.Facets[0]
	}
	defer kubectl(t, string(b), "delete", "--ignore-not-found", "-f", "-")
	audit := strings.NewReplacer("- Deny", "- Audit", "[Deny]", "[Audit]").Replace(string(b))
	if audit == string(b) {
		t.Fatal("the chart's format changed")
	}
	kubectl(t, audit, "apply", "-f", "-")
	if f := starting(); f.Level != LevelNone || !strings.Contains(f.Facts[0].Text, "only report") || !strings.Contains(f.Next.Command, "=Enforce") ||
		!strings.Contains(f.Next.Risk, "checkout-api") { // it only breaks Restricted
		t.Errorf("a chart that only reports protects nothing: %+v", f)
	}
	// kind's own storage part works on the node. If the chart doesn't leave it out, it can't restart.
	all := strings.ReplaceAll(string(b), "'local-path-storage'", "'nowhere'")
	if all = strings.ReplaceAll(all, `"local-path-storage"`, `"nowhere"`); all == string(b) {
		t.Fatal("the chart leaves namespaces out in another way now")
	}
	kubectl(t, all, "apply", "-f", "-")
	if f := starting(); f.Level != LevelNone || f.Next == nil || !strings.Contains(f.Next.Command, "excludeNamespaces={local-path-storage") {
		t.Errorf("the chart would stop the cluster's own storage: %+v", f)
	}
	kubectl(t, string(b), "apply", "-f", "-")
	if f := starting(); f.Level != LevelIntermediary {
		t.Errorf("the chart blocks at Restricted: %+v", f)
	}
}
