//go:build cluster

package guard

import (
	"context"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Needs demo/agents.sh. The real Agent Sandbox starts code for an agent, and the rule only lets that run in gVisor.
func TestAgentsOnTheCluster(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_AGENTS") == "" {
		t.Skip("needs demo/agents.sh")
	}
	c, ctx := testCluster(t)
	const ns = "agents"
	if _, err := c.kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.kube.CoreV1().Namespaces().Delete(ctx, ns, metav1.DeleteOptions{}) })
	start := func(name string, more map[string]any) {
		t.Helper()
		spec := compliantPod()
		maps.Copy(spec, more)
		box := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": sandboxGVR.GroupVersion().String(), "kind": "Sandbox", "metadata": map[string]any{"name": name},
			"spec": map[string]any{"podTemplate": map[string]any{"spec": spec}},
		}}
		if _, err := c.dyn.Resource(sandboxGVR).Namespace(ns).Create(ctx, box, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	pod := func(name string) *corev1.Pod {
		p, err := c.kube.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil
		}
		return p
	}
	wait := func(what string, done func() bool) {
		t.Helper()
		for end := time.Now().Add(2 * time.Minute); !done(); time.Sleep(time.Second) {
			if time.Now().After(end) {
				t.Fatal("still not: " + what)
			}
		}
	}

	start("before", nil)
	wait("a sandbox without protection starts", func() bool { return pod("before") != nil })
	ai, err := c.AIApps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !ai.Operator || ai.Kept || !slices.Equal(ai.Sandboxes, []string{"gvisor"}) {
		t.Errorf("what's installed: %+v", ai)
	}
	if !slices.ContainsFunc(ai.Apps, func(a AIApp) bool { return a.Name == "before" && a.Role == roleSandbox && len(a.Problems) > 0 }) {
		t.Errorf("a sandbox in name only: %+v", ai.Apps)
	}

	p, ws, _ := apply(t, c, ctx, Choices{Profile: Production, Strictness: Enforce, Lock: LockOn, Sandboxes: ai.Sandboxes})
	seen := false
	for i, w := range ws {
		if w.Namespace == ns && w.Name == "before" {
			seen = slices.ContainsFunc(p.Results[i].Findings, func(f Finding) bool { return f.Rule == sandboxRule })
		}
	}
	if !seen {
		t.Error("the preview doesn't say that the sandbox breaks the rule")
	}
	proof, err := c.Prove(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(proof, func(p Proof) bool { return p.Rule == sandboxRule && p.Outcome == "blocked" }) {
		t.Errorf("the attack wasn't blocked: %+v", proof)
	}
	if ai, err = c.AIApps(ctx); err != nil || !ai.Kept {
		t.Errorf("the rule is on: %+v %v", ai, err)
	}

	start("after", nil)
	start("token", map[string]any{"runtimeClassName": "gvisor", "automountServiceAccountToken": true})
	start("safe", map[string]any{"runtimeClassName": "gvisor", "automountServiceAccountToken": false})
	wait("a real sandbox may start", func() bool { return pod("safe") != nil })
	if os.Getenv("DIAMONDKUBE_TEST_AGENTS") == "1" { // a lab without gVisor on its node sets something else
		wait("it runs in gVisor", func() bool { return pod("safe").Status.Phase == corev1.PodRunning })
	}
	why := func(name string) string {
		o, err := c.dyn.Resource(sandboxGVR).Namespace(ns).Get(context.Background(), name, metav1.GetOptions{})
		if err != nil {
			return err.Error()
		}
		l, _, _ := unstructured.NestedSlice(o.Object, "status", "conditions")
		s := ""
		for _, x := range l {
			s += str(x.(map[string]any), "message") + "\n"
		}
		return s
	}
	for _, name := range []string{"after", "token"} {
		wait(name+" is refused", func() bool { return strings.Contains(why(name), policyPrefix+sandboxRule) })
		if pod(name) != nil {
			t.Error("this must not run: " + name)
		}
	}
}
