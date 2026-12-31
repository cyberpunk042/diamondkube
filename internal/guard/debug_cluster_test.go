//go:build cluster

package guard

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// Someone who may debug an app can't use that to get more than the app itself could.
func TestDebugFollowsTheRules(t *testing.T) {
	c, ctx := testCluster(t)
	l, err := c.kube.CoreV1().Pods("frontend").List(ctx, metav1.ListOptions{LabelSelector: "app=storefront", FieldSelector: "status.phase=Running"})
	if err != nil || len(l.Items) == 0 {
		t.Fatalf("no storefront: %v", err)
	}
	pod := l.Items[0]
	resources, err := c.kube.Discovery().ServerResourcesForGroupVersion("v1")
	if err != nil {
		t.Fatal(err)
	}
	parts := map[string]string{"ephemeralcontainers": "ephemeralContainers"}
	if slices.ContainsFunc(resources.APIResources, func(r metav1.APIResource) bool { return r.Name == "pods/dynamic" }) {
		parts["dynamic"] = "containers" // from Kubernetes 1.38 on, when it's switched on
	}
	t.Logf("tries %v", parts)
	add := func(ctx context.Context, part string, container map[string]any) error {
		b, err := json.Marshal(map[string]any{"spec": map[string]any{parts[part]: []any{container}}})
		if err != nil {
			return err
		}
		_, err = c.kube.CoreV1().Pods(pod.Namespace).Patch(ctx, pod.Name, types.StrategicMergePatchType, b, metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}}, part)
		return err
	}
	good := func() map[string]any {
		x := compliantPod()["containers"].([]any)[0].(map[string]any)
		x["name"] = "added"
		delete(x, "resources") // Kubernetes doesn't allow them for debug containers
		return x
	}
	privileged, root := good(), good()
	securityContext(privileged)["privileged"], securityContext(privileged)["allowPrivilegeEscalation"] = true, true
	securityContext(root)["runAsNonRoot"] = false
	type attack struct {
		part, rule string
		container  map[string]any
	}
	attacks := []attack{{"ephemeralcontainers", "no-privileged", privileged}, {"ephemeralcontainers", "no-root", root}}
	if parts["dynamic"] != "" { // Kubernetes itself refuses a privileged one there
		attacks = append(attacks, attack{"dynamic", "no-root", root})
	}
	for _, a := range attacks {
		if err := add(ctx, a.part, a.container); err != nil {
			t.Fatalf("%s without rules: %v", a.part, err)
		}
	}
	apply(t, c, ctx, Choices{Profile: Production, Strictness: Enforce})
	for part := range parts {
		if err := add(ctx, part, good()); err != nil {
			t.Errorf("a good container by %s: %v", part, err)
		}
	}
	for _, a := range attacks {
		if err := add(ctx, a.part, a.container); err == nil || !strings.Contains(err.Error(), policyPrefix+a.rule+"-debug") {
			t.Errorf("%s by %s: %v", a.rule, a.part, err)
		}
	}
	if got, err := c.kube.CoreV1().Pods(pod.Namespace).Get(ctx, pod.Name, metav1.GetOptions{}); err != nil || len(got.Spec.EphemeralContainers) > 0 || got.Status.Phase != corev1.PodRunning {
		t.Errorf("the pod changed: %v", err)
	}
}
