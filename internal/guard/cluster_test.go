//go:build cluster

package guard

import (
	"context"
	"os"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// These tests change the cluster named by DIAMONDKUBE_TEST_KUBECONFIG. Use a disposable one
// with Kyverno and demo/shop.yaml.
// These tests share one cluster and change its rules, so none of them may run next to another.
// testCluster connects to the cluster to test on, and takes our rules off before and after. The tests share it, so none
// of them may call t.Parallel.
func testCluster(t *testing.T) (*Cluster, context.Context) {
	path := os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG")
	if path == "" {
		t.Skip("DIAMONDKUBE_TEST_KUBECONFIG is not set")
	}
	c, err := Connect(path, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := c.Restore(ctx, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Restore(ctx, nil); err != nil {
			t.Error(err)
		}
	})
	return c, ctx
}

func apply(t *testing.T, c *Cluster, ctx context.Context, ch Choices) (*Plan, []Workload, Snapshot) {
	t.Helper()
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
	before, _, err := c.Apply(ctx, ch, p.Digest, func(e Event) { t.Log(e.Message) })
	if err != nil {
		t.Fatal(err)
	}
	return p, ws, before
}

// The main promise: what the preview says is what the real cluster does.
func TestPreviewMatchesCluster(t *testing.T) {
	c, ctx := testCluster(t)
	for _, ch := range []Choices{
		{Profile: Production, Strictness: Enforce},
		{Profile: Production, Strictness: Progressive},
		{Profile: Staging, Strictness: Enforce, AuditNamespaces: []string{"batch"}},
		{Profile: Dev, Strictness: Enforce},
		{Profile: Production, Strictness: AuditOnly},
	} {
		t.Run(ch.Profile+"/"+ch.Strictness, func(t *testing.T) {
			p, ws, _ := apply(t, c, ctx, ch)
			if len(ws) < 4 {
				t.Fatalf("only %d workloads. Apply demo/shop.yaml first", len(ws))
			}
			for i, w := range ws {
				err := c.tryPod(ctx, w.Namespace, w.Pod["spec"].(map[string]any))
				if refused := err != nil; refused != p.Results[i].Blocked {
					t.Errorf("%s/%s: preview blocked=%v, cluster said: %v", w.Namespace, w.Name, p.Results[i].Blocked, err)
				}
				for _, f := range p.Results[i].Findings {
					if named := err != nil && strings.Contains(err.Error(), policyPrefix+f.Rule); f.Blocked && !named {
						t.Errorf("%s/%s: %s should have refused it: %v", w.Namespace, w.Name, f.Rule, err)
					}
				}
			}
		})
	}
}

func TestProve(t *testing.T) {
	c, ctx := testCluster(t)
	apply(t, c, ctx, Choices{Profile: Production, Strictness: Enforce})
	ps, err := c.Prove(ctx)
	if err != nil {
		t.Fatal(err)
	}
	blocked := 0
	for _, p := range ps {
		t.Logf("%-45s %s", p.Name, p.Outcome)
		if p.Outcome == "blocked" {
			blocked++
		}
	}
	if blocked != len(Rules) {
		t.Errorf("blocked %d of %d", blocked, len(Rules))
	}
	// With only-report policies, nothing may be claimed as blocked.
	apply(t, c, ctx, Choices{Profile: Production, Strictness: AuditOnly})
	if ps, err = c.Prove(ctx); err != nil {
		t.Fatal(err)
	}
	for _, p := range ps {
		if p.Rule != "" && p.Outcome != "reported" {
			t.Errorf("%s: %s: %s", p.Name, p.Outcome, p.Detail)
		}
	}
}

func TestUndoAndSafety(t *testing.T) {
	c, ctx := testCluster(t)
	names := func() string {
		s, err := c.managed(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, o := range s {
			a, _, _ := unstructuredActions(o)
			out = append(out, o.GetName()+"="+strings.Join(a, ","))
		}
		return strings.Join(out, " ")
	}
	apply(t, c, ctx, Choices{Profile: Dev, Strictness: AuditOnly})
	first := names()
	_, _, before := apply(t, c, ctx, Choices{Profile: Production, Strictness: Enforce})
	if names() == first {
		t.Fatal("second apply changed nothing")
	}
	if err := c.Restore(ctx, before); err != nil {
		t.Fatal(err)
	}
	if got := names(); got != first {
		t.Errorf("after undo: %s\nwant: %s", got, first)
	}
	if _, _, err := c.Apply(ctx, Choices{Profile: Dev, Strictness: Enforce}, "stale", func(Event) {}); err != ErrChanged {
		t.Errorf("stale preview was accepted: %v", err)
	}

	// A policy of the same name that someone else made must be left alone.
	if err := c.Restore(ctx, nil); err != nil {
		t.Fatal(err)
	}
	theirs := policy(Rules[0], Choices{Profile: Dev}, "", "Audit", "In", []string{"nowhere"})
	theirs.SetLabels(nil)
	if _, err := c.dyn.Resource(policyGVR).Create(ctx, theirs, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.dyn.Resource(policyGVR).Delete(ctx, theirs.GetName(), metav1.DeleteOptions{}) }()
	ws, _ := c.Workloads(ctx)
	p, _ := BuildPlan(ws, Choices{Profile: Dev, Strictness: Enforce}, Facts{})
	if _, _, err := c.Apply(ctx, p.Choices, p.Digest, func(Event) {}); err == nil || names() != "" {
		t.Errorf("overwrote someone else's policy: err=%v, ours=%q", err, names())
	}
}

func unstructuredActions(o *unstructured.Unstructured) ([]string, bool, error) {
	return unstructured.NestedStringSlice(o.Object, "spec", "validationActions")
}
