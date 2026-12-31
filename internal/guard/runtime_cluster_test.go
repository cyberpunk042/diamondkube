//go:build cluster

package guard

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// eventually retries for a while, because a tool may need some time before it follows a policy.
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

// keeperUnderTest is KubeArmor or Tetragon, whichever this cluster should have.
func keeperUnderTest(t *testing.T) *keeper {
	t.Helper()
	switch want := os.Getenv("DIAMONDKUBE_TEST_RUNTIME"); want {
	case "":
		t.Skip("DIAMONDKUBE_TEST_RUNTIME is not set")
	case tetragon.name:
		return tetragon
	case kubeArmor.name:
		return kubeArmor
	default:
		t.Fatalf("nobody knows %q", want)
	}
	return nil
}

func TestRuntime(t *testing.T) {
	keep := keeperUnderTest(t)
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
					Name: "app", Image: "docker.io/library/alpine:3.22", Command: []string{"sleep", "1000000"},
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
	eventually(t, keep.name+" sees the app open a shell", func() (bool, string) {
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
	keep := keeperUnderTest(t)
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
	for _, o := range r.policies() { // Tetragon's are for several apps
		if keep == tetragon && o.GetNamespace() == "frontend" && strings.HasPrefix(o.GetName(), credentialsPrefix) {
			name = o.GetName()
		}
	}
	kubectl(t, "", "delete", keep.gvr.Resource, "-n", "frontend", name)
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

// The cluster takes more policies than the kernel does. Whoever applies or checks must hear about it.
func TestTetragonIsFull(t *testing.T) {
	if keeperUnderTest(t) != tetragon {
		t.Skip("this is about Tetragon")
	}
	c, ctx := testCluster(t)
	r := saved(t, c, ctx, Choices{Profile: Production, Strictness: AuditOnly, Runtime: RuntimeBlock})
	if err := c.Restore(ctx, nil); err != nil {
		t.Fatal(err)
	}
	kubectl(t, "", "create", "namespace", "crowd")
	t.Cleanup(func() { kubectl(t, "", "delete", "namespace", "crowd") })
	var crowd []*unstructured.Unstructured
	w := app(nil)
	w.Namespace, w.Name, w.Selector = "crowd", "web", map[string]string{"app": "web"}
	for _, o := range tracingPolicies([]Workload{w}, [][]GuardResult{{{Guard: "no-credentials", Mode: RuntimeBlock}}}) {
		for i := range 40 {
			x := o.DeepCopy()
			x.SetName(fmt.Sprintf("crowd%d", i))
			x.SetLabels(nil) // somebody else's
			if _, err := c.client(x).Create(ctx, x, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
			crowd = append(crowd, x)
		}
	}
	eventually(t, "the kernel is full", func() (bool, string) {
		wrong, waiting, err := c.tetragonLoaded(ctx, crowd)
		return err == nil && len(waiting) == 0 && len(wrong) > 0, fmt.Sprint(len(wrong), len(waiting), err)
	})

	ws, err := c.Workloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f, err := c.Facts(ctx, ws, r.Answers)
	if err != nil {
		t.Fatal(err)
	}
	p, err := BuildPlan(ws, r.Answers, f)
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = c.Apply(ctx, r.Answers, p.Digest, func(e Event) { t.Log(e.Message) })
	if err == nil || !strings.Contains(err.Error(), "couldn't load") || !strings.Contains(err.Error(), "The kernel only lets") {
		t.Fatalf("it should have said that Tetragon is full: %v", err)
	}
	if l, err := c.managed(ctx); err != nil || len(l) > 0 {
		t.Fatalf("a failed change left %d policies, %v", len(l), err)
	}

	// Somebody restores the policies by hand, and an account that may only read checks them.
	for _, o := range r.policies() {
		if err := c.put(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	for who, x := range map[string]*Cluster{"we": c, "an account that only reads": readOnly(t, c)} {
		eventually(t, who+" notice it", func() (bool, string) {
			v, err := x.Review(ctx, r)
			if err != nil {
				t.Fatal(err)
			}
			got := v.Text("test")
			return strings.Contains(got, "Tetragon isn't using a policy"), got
		})
	}
}

func mapString(m map[string]string) string {
	var b strings.Builder
	for k, v := range m {
		b.WriteString(k + "=" + v + "; ")
	}
	return b.String()
}

// KubeArmor switches itself off when it can't load what it needs in time. Here it gets a thousandth of a
// second, so that it always happens. DiamondKube has to see that, and the command it offers has to help.
func TestKubeArmorQuits(t *testing.T) {
	if keeperUnderTest(t) != kubeArmor {
		t.Skip("only KubeArmor does this")
	}
	c, ctx := testCluster(t)
	const ns = "kubearmor"
	kubectl := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "kubectl", append([]string{"--kubeconfig", os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG")}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("kubectl %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	l, err := c.kube.AppsV1().DaemonSets(ns).List(ctx, metav1.ListOptions{LabelSelector: kubeArmor.pods})
	if err != nil || len(l.Items) == 0 {
		t.Fatal("no KubeArmor", err)
	}
	set, usual := l.Items[0].Name, l.Items[0].Spec.Template.Spec.Containers[0].Args
	// With OnDelete, a pod only gets new settings once it's deleted. The operator would undo all this.
	change := func(args []string, strategy string) {
		t.Helper()
		b, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		kubectl("patch", "daemonset", set, "-n", ns, "--type=json", "-p", fmt.Sprintf(
			`[{"op":"replace","path":"/spec/template/spec/containers/0/args","value":%s},{"op":"replace","path":"/spec/updateStrategy","value":{"type":%q}}]`, b, strategy))
	}
	kubectl("scale", "deployment/kubearmor-operator", "-n", ns, "--replicas=0")
	t.Cleanup(func() {
		change(usual, "RollingUpdate")
		kubectl("rollout", "status", "daemonset/"+set, "-n", ns, "--timeout=3m")
		kubectl("scale", "deployment/kubearmor-operator", "-n", ns, "--replicas=1")
	})
	if _, armor, err := c.keeper(ctx); err != nil || !armor.Ready {
		t.Fatalf("KubeArmor should work before the test: %+v, %v", armor, err)
	}

	change(append(slices.Clone(usual), "-initTimeout=1ms"), "OnDelete")
	kubectl("delete", "pod", "-n", ns, "-l", kubeArmor.pods)
	eventually(t, "it should see that KubeArmor switched itself off", func() (bool, string) {
		_, armor, err := c.keeper(ctx)
		return err == nil && len(armor.quit) > 0, fmt.Sprintf("%+v, %v", armor, err)
	})
	change(usual, "OnDelete")
	t.Log(kubectl("get", "pods", "-n", ns, "-l", kubeArmor.pods))
	if plain, err := c.tool(ctx, kubeArmor.pods); err != nil || !plain.Ready {
		t.Errorf("Kubernetes should still call it ready, or this isn't what we look for: %+v, %v", plain, err)
	}

	d, err := c.Diamond(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	f := d.Facets[slices.IndexFunc(d.Facets, func(f Facet) bool { return f.ID == "running" })]
	if f.Level != LevelNone || f.Next == nil || !strings.HasPrefix(f.Next.Command, "kubectl delete pod -n kubearmor ") {
		t.Fatalf("%+v, next %+v", f, f.Next)
	}
	t.Log(f.Facts, f.Next.Command)

	kubectl(strings.Fields(f.Next.Command)[1:]...)
	kubectl("wait", "pod", "-n", ns, "-l", kubeArmor.pods, "--for=condition=Ready", "--timeout=3m")
	eventually(t, "the command should start it again", func() (bool, string) {
		_, armor, err := c.keeper(ctx)
		return err == nil && armor.Ready, fmt.Sprintf("%+v, %v", armor, err)
	})
	eventually(t, "KubeArmor should load everything this time", func() (bool, string) {
		out := kubectl("logs", "-n", ns, "-l", kubeArmor.pods, "-c", "kubearmor", "--tail=-1")
		return strings.Contains(out, "informer caches synced successfully"), "its log doesn't say so"
	})
}
