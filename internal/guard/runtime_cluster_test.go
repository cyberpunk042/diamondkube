//go:build cluster

package guard

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// eventually retries for a while, because KubeArmor doesn't say when it has loaded a policy.
func eventually(t *testing.T, what string, f func() (bool, string)) {
	t.Helper()
	detail := ""
	for range 30 {
		ok, d := f()
		if ok {
			return
		}
		detail = d
		time.Sleep(2 * time.Second)
	}
	t.Errorf("%s: %s", what, detail)
}

func TestRuntime(t *testing.T) {
	if os.Getenv("IRONKUBE_TEST_KUBEARMOR") == "" {
		t.Skip("IRONKUBE_TEST_KUBEARMOR is not set")
	}
	c, ctx := testCluster(t)
	outcomes := func() map[string]string {
		ps, err := c.ProveRuntime(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, p := range ps {
			out[p.App+" "+p.Rule] = p.Outcome
			t.Logf("%s: %s: %s: %s", p.App, p.Rule, p.Outcome, p.Detail)
		}
		return out
	}

	block := Choices{Profile: Production, Strictness: AuditOnly, Runtime: RuntimeBlock}
	// On Alpine the shell is part of BusyBox. The wizard must admit that it can't stop it.
	alpine := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: "alpine", Namespace: "frontend"},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "alpine"}},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "alpine"}},
				Spec: corev1.PodSpec{Containers: []corev1.Container{{
					Name: "app", Image: "public.ecr.aws/docker/library/alpine:3.22", Command: []string{"sleep", "1000000"},
				}}},
			},
		},
	}
	if _, err := c.kube.AppsV1().Deployments("frontend").Create(ctx, alpine, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.kube.AppsV1().Deployments("frontend").Delete(context.Background(), "alpine", metav1.DeleteOptions{})
	})
	eventually(t, "the Alpine app starts", func() (bool, string) {
		d, err := c.kube.AppsV1().Deployments("frontend").Get(ctx, "alpine", metav1.GetOptions{})
		why := "not ready"
		if es, e := c.kube.CoreV1().Events("frontend").List(ctx, metav1.ListOptions{FieldSelector: "type=Warning"}); e == nil {
			for _, x := range es.Items {
				why += "; " + x.InvolvedObject.Name + ": " + x.Message
			}
		}
		return err == nil && d.Status.ReadyReplicas == 1, why
	})

	apply(t, c, ctx, block)
	eventually(t, "storefront is protected", func() (bool, string) {
		o := outcomes()
		ok := o["storefront no-credentials"] == "blocked" && o["storefront no-dropped-tools"] == "blocked" &&
			o["storefront no-shell"] == "blocked" && o["storefront no-package-managers"] == "absent" &&
			o["alpine no-credentials"] == "blocked" && o["alpine no-dropped-tools"] == "blocked" &&
			o["alpine no-shell"] == "allowed" && o["alpine no-package-managers"] == "blocked"
		// These start with a shell, so that guard must only watch.
		_, a := o["checkout-api no-shell"]
		_, b := o["legacy-worker no-shell"]
		return ok && !a && !b, strings.TrimSpace(strings.ReplaceAll(mapString(o), "map", ""))
	})
	pods, err := c.kube.CoreV1().Pods("frontend").List(ctx, metav1.ListOptions{LabelSelector: "app=storefront"})
	if err != nil || len(pods.Items) == 0 {
		t.Fatal("no storefront pod", err)
	}
	pod := &pods.Items[0]
	shell := func() execResult { return c.exec(ctx, pod, "/bin/sh", "-c", "echo hello") }

	// Undo must really lift the limits.
	if err := c.Restore(ctx, nil); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the shell works again after undo", func() (bool, string) { r := shell(); return r.err == nil, r.reason() })

	// Watching blocks nothing, but what it sees must hold back a later block.
	watch := block
	watch.Runtime = RuntimeWatch
	apply(t, c, ctx, watch)
	if o := outcomes(); len(o) != 0 {
		t.Errorf("watching apps must not be attacked: %v", o)
	}
	name := "frontend/" + guardName(Guards[2], Workload{Kind: "Deployment", Name: "storefront"})
	eventually(t, "KubeArmor sees the app open a shell", func() (bool, string) {
		if r := shell(); r.err != nil {
			return false, "watching blocked it: " + r.reason()
		}
		seen, err := c.Seen(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return seen[name] != "", mapString(seen)
	})
	ws, _ := c.Workloads(ctx)
	seen, _ := c.Seen(ctx)
	p, err := BuildPlan(ws, block, Facts{Seen: seen})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range p.Results {
		if r.Name == "storefront" && (r.Runtime[2].Mode != RuntimeWatch || !strings.Contains(r.Runtime[2].Why, "saw")) {
			t.Errorf("a shell the app used would be blocked: %+v", r.Runtime[2])
		}
	}
}

// The check must stay quiet when nothing changed, and notice what did.
func TestRuntimeReview(t *testing.T) {
	if os.Getenv("IRONKUBE_TEST_KUBEARMOR") == "" {
		t.Skip("IRONKUBE_TEST_KUBEARMOR is not set")
	}
	c, ctx := testCluster(t)
	look := readOnly(t, c)
	r := saved(t, c, ctx, Choices{Profile: Production, Strictness: AuditOnly, Runtime: RuntimeBlock})
	review := func() string {
		t.Helper()
		v, err := look.Review(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		if len(v.Notices) == 0 {
			return ""
		}
		return v.Text("test")
	}
	time.Sleep(5 * time.Second) // KubeArmor may still write to its policies
	if got := review(); got != "" {
		t.Fatalf("nothing changed, but it says:\n%s", got)
	}

	name := guardName(Guards[0], Workload{Kind: "Deployment", Name: "storefront"})
	kubectl(t, "", "delete", "kubearmorpolicies", "-n", "frontend", name)
	if got := review(); !strings.Contains(got, name+" is missing") || !strings.Contains(got, "storefront in frontend") {
		t.Errorf("a deleted limit: %s", got)
	}
	v, err := c.Review(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.PutBack(ctx, v, func(string) {}); err != nil {
		t.Fatal(err)
	}
	if got := review(); got != "" {
		t.Errorf("after putting it back: %s", got)
	}

	kubectl(t, "", "create", "namespace", "refunds")
	t.Cleanup(func() { kubectl(t, "", "delete", "namespace", "refunds") })
	kubectl(t, refunds, "apply", "-f", "-")
	if got := review(); !strings.Contains(got, "refunds in refunds isn't limited while it runs") || strings.Contains(got, "NOT PROTECTED") {
		t.Errorf("a new app: %s", got)
	}
}

func mapString(m map[string]string) string {
	var b strings.Builder
	for k, v := range m {
		b.WriteString(k + "=" + v + "; ")
	}
	return b.String()
}
