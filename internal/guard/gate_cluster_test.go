//go:build cluster

package guard

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

// asWatcher returns the same cluster, seen by the watcher's account with the rights that the wizard gives it.
func asWatcher(t *testing.T, c *Cluster, ctx context.Context) *Cluster {
	t.Helper()
	if _, err := c.saveScanned(ctx, nil); err != nil {
		t.Fatal(err)
	}
	parts, err := watcherParts("", "", WatcherWish{})
	if err != nil {
		t.Fatal(err)
	}
	gate, err := gateParts()
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range append(parts, gate...) {
		if !strings.Contains(o.GetKind(), "Role") {
			continue
		}
		if err := c.write(ctx, o); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = c.watcherClient(o.GetKind(), o.GetNamespace()).Delete(context.Background(), o.GetName(), metav1.DeleteOptions{})
		})
	}
	return asAccount(c, WatcherSpace, "diamondkube-watcher")
}

// Kubernetes itself keeps the gate on: only the watcher takes it off, and the watcher can't change anything else. This
// needs neither Kyverno nor a scanner.
func TestOnlyTheWatcherLetsGo(t *testing.T) {
	c, ctx := testCluster(t)
	const space = "gate-guard"
	t.Cleanup(func() { kubectl(t, "", "delete", "namespace", space, "--wait=false") })
	kubectl(t, `
apiVersion: v1
kind: Namespace
metadata: {name: `+space+`}
---
apiVersion: v1
kind: Pod
metadata: {name: both, namespace: `+space+`, labels: {app: both}}
spec: {schedulingGates: [{name: example.com/other}, {name: `+scanGate+`}], containers: [{name: a, image: "registry.example.com/a:1"}]}
---
apiVersion: v1
kind: Pod
metadata: {name: free, namespace: `+space+`}
spec: {schedulingGates: [{name: example.com/other}], containers: [{name: a, image: "registry.example.com/a:1"}]}
`, "apply", "-f", "-")
	guard := gatePolicies(&unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"failurePolicy": "Fail", "matchConstraints": map[string]any{"namespaceSelector": map[string]any{}}}}}, nil)[:2]
	for _, o := range guard {
		gvr := lockGVR
		if o.GetKind() == lockBindKind {
			gvr = lockBindGVR
		}
		if _, err := c.dyn.Resource(gvr).Create(ctx, o, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	w := asWatcher(t, c, ctx)
	try := func(as *Cluster, pod, patch string, really bool, sub ...string) string {
		o := metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}}
		if really {
			o.DryRun = nil
		}
		_, err := as.kube.CoreV1().Pods(space).Patch(ctx, pod, types.JSONPatchType, []byte(patch), o, sub...)
		if err != nil {
			return err.Error()
		}
		return ""
	}
	const (
		ours = `{"op":"remove","path":"/spec/schedulingGates/1"}`
		all  = `{"op":"remove","path":"/spec/schedulingGates"}`
	)
	// The API server needs a moment to follow a new policy, and to forget one from before.
	for end := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
		anyone, more := try(c, "both", "["+ours+"]", false), try(w, "both", "["+all+"]", false)
		if strings.Contains(anyone, "Only DiamondKube's watcher") && strings.Contains(more, "may only take the gate") {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("anyone can let the pod start: %q, or the watcher can take every gate: %q", anyone, more)
		}
	}
	for what, patch := range map[string]string{
		"the other gate":     `[{"op":"remove","path":"/spec/schedulingGates/0"}]`,
		"and an image":       "[" + ours + `,{"op":"replace","path":"/spec/containers/0/image","value":"registry.example.com/evil:1"}]`,
		"and a label":        "[" + ours + `,{"op":"replace","path":"/metadata/labels/app","value":"evil"}]`,
		"and a note":         "[" + ours + `,{"op":"add","path":"/metadata/annotations","value":{"a":"b"}}]`,
		"and its owner":      "[" + ours + `,{"op":"add","path":"/metadata/ownerReferences","value":[{"apiVersion":"v1","kind":"Pod","name":"x","uid":"y"}]}]`,
		"and the node":       "[" + ours + `,{"op":"add","path":"/spec/nodeSelector","value":{"a":"b"}}]`,
		"and what it stands": "[" + ours + `,{"op":"add","path":"/spec/tolerations/-","value":{"key":"a","operator":"Exists"}}]`,
		"only an image":      `[{"op":"replace","path":"/spec/containers/0/image","value":"registry.example.com/evil:1"}]`,
	} {
		if got := try(w, "both", patch, false); !strings.Contains(got, "may only take the gate") {
			t.Errorf("the watcher may change %s: %q", what, got)
		}
	}
	if got := try(w, "free", `[{"op":"replace","path":"/spec/containers/0/image","value":"registry.example.com/evil:1"}]`, false); !strings.Contains(got, "may only take the gate") {
		t.Errorf("the watcher may change other pods: %q", got)
	}
	if got := try(c, "both", `[{"op":"add","path":"/metadata/labels/more","value":"yes"}]`, false); got != "" {
		t.Errorf("a waiting pod can't get a label: %s", got)
	}
	if got := try(c, "free", "["+all+"]", false); got != "" {
		t.Errorf("other people's gates stay: %s", got)
	}
	l, err := w.gated(ctx)
	if err != nil || len(l) != 1 || l[0].Name != "both" {
		t.Fatalf("%v, %+v", err, l)
	}
	if err := w.ungate(ctx, &l[0]); err != nil {
		t.Fatal(err)
	}
	p, err := c.kube.CoreV1().Pods(space).Get(ctx, "both", metav1.GetOptions{})
	if err != nil || len(p.Spec.SchedulingGates) != 1 || gateOf(p) >= 0 {
		t.Errorf("%v, %+v", err, p.Spec.SchedulingGates)
	}
}

// A real scanner, a real Kyverno and a real mesh-like tool: a new image waits, is scanned, and starts.
func TestScanFirstOnTheCluster(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_SCANNER") != trivyOperator {
		t.Skip("needs Trivy Operator")
	}
	c, ctx := testCluster(t)
	const space = "scan-first"
	t.Cleanup(func() { kubectl(t, "", "delete", "namespace", space, "--wait=false") })
	t.Cleanup(func() {
		if err := c.removeScanned(context.Background()); err != nil {
			t.Error(err)
		}
	})
	kubectl(t, "", "create", "namespace", space)
	ch := Choices{Profile: Dev, Strictness: Enforce, ScanFirst: ScanFirstOn}
	r := saved(t, c, ctx, ch)
	w := asWatcher(t, c, ctx)
	load := func(context.Context) (*Record, error) { return r, nil }

	start := func(app, image string) {
		t.Helper()
		kubectl(t, "", "create", "deployment", app, "-n", space, "--image="+image, "--", "sleep", "100000")
	}
	pod := func(app string) *corev1.Pod {
		t.Helper()
		for end := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
			l, err := c.kube.CoreV1().Pods(space).List(ctx, metav1.ListOptions{LabelSelector: "app=" + app})
			if err != nil {
				t.Fatal(err)
			}
			if len(l.Items) > 0 {
				return &l.Items[0]
			}
			if time.Now().After(end) {
				kubectl(t, "", "describe", "replicasets", "-n", space)
				t.Fatal(app + " has no pod")
			}
		}
	}
	waits := func(app string) {
		t.Helper()
		if p := pod(app); gateOf(p) < 0 || p.Spec.NodeName != "" || p.Status.Phase != corev1.PodPending {
			t.Fatalf("%s doesn't wait: gates %v, node %q, %s", app, p.Spec.SchedulingGates, p.Spec.NodeName, p.Status.Phase)
		}
	}
	runs := func(app string, watch bool) {
		t.Helper()
		at := time.Now()
		for ; pod(app).Status.Phase != corev1.PodRunning; time.Sleep(3 * time.Second) {
			if watch {
				if _, err := w.release(ctx, load); err != nil {
					t.Fatal(err)
				}
			}
			if time.Since(at) > 5*time.Minute {
				p := pod(app)
				t.Fatalf("%s doesn't start: gates %v, %+v", app, p.Spec.SchedulingGates, p.Status)
			}
		}
		t.Logf("%s runs after %v", app, time.Since(at).Round(time.Second))
	}

	const known, proxy = "mirror.gcr.io/library/busybox:1.36.1", "mirror.gcr.io/library/busybox:1.35.0"
	start("new", known)
	waits("new")
	runs("new", true)
	start("known", known) // now nobody has to be there
	if gateOf(pod("known")) >= 0 {
		t.Error("an image that was scanned waits again")
	}
	runs("known", false)

	// Kubernetes adds a container to a pod, as a mesh does. The app's own definition doesn't show it.
	const tool = `
apiVersion: admissionregistration.k8s.io/v1
kind: MutatingAdmissionPolicy
metadata: {name: scan-first-proxy}
spec:
  failurePolicy: Fail
  reinvocationPolicy: Never
  matchConstraints:
    namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: ` + space + `}}
    resourceRules: [{apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}]
  matchConditions: [{name: meshed, expression: "object.metadata.?labels.?app.orValue('') == 'meshed'"}]
  mutations:
  - patchType: JSONPatch
    jsonPatch: {expression: "[JSONPatch{op: 'add', path: '/spec/containers/-', value: Object.spec.containers{name: 'proxy', image: '` + proxy + `', command: ['sleep', '100000']}}]"}
---
{apiVersion: admissionregistration.k8s.io/v1, kind: MutatingAdmissionPolicyBinding, metadata: {name: scan-first-proxy}, spec: {policyName: scan-first-proxy}}
`
	kubectl(t, tool, "apply", "-f", "-")
	t.Cleanup(func() { kubectl(t, tool, "delete", "--ignore-not-found", "-f", "-") })
	time.Sleep(5 * time.Second)
	start("meshed", known)
	if p := pod("meshed"); len(p.Spec.Containers) != 2 {
		t.Fatalf("the proxy is missing: %+v", p.Spec.Containers)
	}
	waits("meshed")
	runs("meshed", true)
	if l, err := c.kube.CoreV1().Pods(WatcherSpace).List(ctx, metav1.ListOptions{LabelSelector: standInLabel}); err != nil || len(l.Items) > 0 && l.Items[0].DeletionTimestamp == nil {
		t.Errorf("the pod that stood in is still there: %v, %+v", err, l)
	}

	// Undo lets go what still waits.
	start("last", "mirror.gcr.io/library/busybox:1.34.1")
	waits("last")
	if err := c.Restore(ctx, nil); err != nil {
		t.Fatal(err)
	}
	runs("last", false)
}
