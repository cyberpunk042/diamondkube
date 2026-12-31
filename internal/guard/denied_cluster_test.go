//go:build cluster

package guard

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// refusedBy waits until the proxies of a mesh told about a refused connection, and the apps behind it are found.
func refusedBy(t *testing.T, c *Cluster, ctx context.Context, since time.Time, read func(context.Context, time.Time) (bool, []knock, error), from, to string) {
	t.Helper()
	eventually(t, "the watcher hears that "+from+" may not reach "+to, func() (bool, string) {
		on, l, err := read(ctx, since)
		if err != nil || !on {
			return false, fmt.Sprint("the mesh says nothing: ", on, err)
		}
		b, err := c.phonebook(ctx)
		if err != nil {
			return false, err.Error()
		}
		var all []string
		for _, k := range b.of(l) {
			if strings.HasPrefix(k.from, from) && strings.HasPrefix(k.to, to) && !k.quiet {
				t.Logf("%s may not reach %s, says %s", k.from, k.to, k.by)
				return true, ""
			}
			all = append(all, k.from+" > "+k.to)
		}
		return false, fmt.Sprintf("%d refusals: %q", len(l), all)
	})
}

// An app whose pods are refused is found by its name. What Kubernetes refuses by itself only shows up in its numbers.
func TestRefusedPodsOnTheCluster(t *testing.T) {
	c, ctx := testCluster(t)
	watcher := readOnly(t, c) // with no more than the watcher's rights
	const ns = "refused-pods"
	kubectl(t, `
{apiVersion: v1, kind: Namespace, metadata: {name: refused-pods, labels: {pod-security.kubernetes.io/enforce: baseline}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: digger, namespace: refused-pods}
spec:
  selector: {matchLabels: {app: digger}}
  template:
    metadata: {labels: {app: digger}}
    spec: {containers: [{name: a, image: "registry.k8s.io/pause:3.10", securityContext: {privileged: true}}]}`, "apply", "-f", "-")
	t.Cleanup(func() { kubectl(t, "", "delete", "namespace", ns, "--wait=false") })
	n := &Notes{Started: time.Now().Add(-time.Minute)}
	n.fill()
	eventually(t, "the watcher tells that digger can't start", func() (bool, string) {
		l, err := watcher.Refusals(ctx)
		if err != nil {
			return false, err.Error()
		}
		n.turnedAway(time.Now(), "test", l)
		for _, m := range n.Waiting {
			if s := m.Text(); strings.Contains(s, "digger in "+ns+" can't start new pods") && strings.Contains(s, ruleByID("no-privileged").Title) {
				t.Log(s)
				return true, ""
			}
		}
		return false, fmt.Sprintf("%+v", l)
	})

	if !c.serves(lockGVR) {
		return
	}
	const name = policyPrefix + "no-privileged"
	if _, err := c.dyn.Resource(lockGVR).Get(ctx, name, metav1.GetOptions{}); err == nil {
		t.Skip("this cluster already has a policy of that name")
	}
	lock := fmt.Sprintf(`
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: %[1]s}
spec:
  matchConstraints: {resourceRules: [{apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}]}
  validations: [{expression: "!object.metadata.name.startsWith('counted')"}]
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: %[1]s}
spec: {policyName: %[1]s, validationActions: [Deny], matchResources: {namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: %[2]s}}}}`, name, ns)
	kubectl(t, lock, "apply", "-f", "-")
	t.Cleanup(func() { kubectl(t, lock, "delete", "--ignore-not-found", "-f", "-") })
	server, before, err := watcher.lockCounts(ctx)
	if err != nil || server == "" {
		t.Fatal(server, err)
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "counted"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "a", Image: "registry.k8s.io/pause:3.10"}}}}
	eventually(t, "Kubernetes counts what it refused", func() (bool, string) {
		if _, err := c.kube.CoreV1().Pods(ns).Create(ctx, pod, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}); err == nil || !strings.Contains(err.Error(), name) {
			return false, fmt.Sprint("not refused yet: ", err)
		}
		s, now, err := watcher.lockCounts(ctx)
		return err == nil && s == server && now["no-privileged"] > before["no-privileged"], fmt.Sprint(s, now, err)
	})
}
