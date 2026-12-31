package play_test

import (
	"net/http/httptest"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/yaml"

	"github.com/cyberpunk042/diamondkube/internal/play"
)

const waitingPolicies = `
apiVersion: policies.kyverno.io/v1
kind: MutatingPolicy
metadata: {name: hold}
spec:
  matchConstraints:
    namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: catalog}}
    resourceRules: [{apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}]
  variables: [{name: known, expression: "object.spec.containers.all(c, c.image == 'known:1')"}]
  mutations:
  - patchType: JSONPatch
    jsonPatch: {expression: "variables.known ? [] : [JSONPatch{op: 'add', path: '/spec/schedulingGates', value: [{'name': 'example.com/hold'}]}, JSONPatch{op: 'add', path: '/metadata/labels', value: {'held': 'yes'}}]"}
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: keep}
spec:
  matchConstraints: {resourceRules: [{apiGroups: [""], apiVersions: [v1], operations: [UPDATE], resources: [pods]}]}
  validations: [{expression: "request.userInfo.username == 'system:serviceaccount:catalog:opener' || oldObject.spec.?schedulingGates == object.spec.?schedulingGates", message: only the opener}]
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: keep}
spec: {policyName: keep, validationActions: [Deny]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: opener, namespace: catalog}
rules: [{apiGroups: [""], resources: [pods], verbs: [get, patch]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: opener, namespace: catalog}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: opener}
subjects: [{kind: ServiceAccount, name: opener, namespace: catalog}]
`

// Kyverno changes a new pod before anyone judges it, a pod with a gate gets no node, and a policy knows who asks.
func TestPodsWait(t *testing.T) {
	t.Parallel()
	c, err := play.New()
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(c)
	t.Cleanup(s.Close)
	cfg, err := clientcmd.RESTConfigFromKubeConfig(play.Kubeconfig(s.URL))
	if err != nil {
		t.Fatal(err)
	}
	ctx, admin, dyn := t.Context(), kubernetes.NewForConfigOrDie(cfg), dynamic.NewForConfigOrDie(cfg)
	apply := func(file string) error {
		for _, doc := range strings.Split(file, "\n---\n") {
			var o unstructured.Unstructured
			if err := yaml.Unmarshal([]byte(doc), &o.Object); err != nil {
				return err
			}
			gv, _ := schema.ParseGroupVersion(o.GetAPIVersion())
			plural := strings.ToLower(o.GetKind()) + "s"
			if strings.HasSuffix(plural, "ys") {
				plural = strings.TrimSuffix(plural, "ys") + "ies"
			}
			if _, err := dyn.Resource(gv.WithResource(plural)).Namespace(o.GetNamespace()).Create(ctx, &o, metav1.CreateOptions{}); err != nil {
				return err
			}
		}
		return nil
	}
	if err := apply(strings.TrimPrefix(waitingPolicies, "\n")); err != nil {
		t.Fatal(err)
	}
	hooks, err := admin.AdmissionregistrationV1().MutatingWebhookConfigurations().List(ctx, metav1.ListOptions{})
	if err != nil || len(hooks.Items) != 1 || len(hooks.Items[0].Webhooks) != 1 || *hooks.Items[0].Webhooks[0].ClientConfig.Service.Path != "/mpol/fail/hold" {
		t.Errorf("%v, %+v", err, hooks)
	}

	start := func(ns, name, image string) *corev1.Pod {
		t.Helper()
		p, err := admin.CoreV1().Pods(ns).Create(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "a", Image: image}}}}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	held := start("catalog", "new", "new:1")
	if len(held.Spec.SchedulingGates) != 1 || held.Labels["held"] != "yes" || held.Spec.NodeName != "" || held.Status.Phase != corev1.PodPending {
		t.Errorf("%+v", held)
	}
	for ns, image := range map[string]string{"catalog": "known:1", "payments": "new:1"} {
		if p := start(ns, "free", image); len(p.Spec.SchedulingGates) != 0 || p.Spec.NodeName == "" {
			t.Errorf("%s waits in %s: %+v", image, ns, p.Spec)
		}
	}
	pending, err := admin.CoreV1().Pods("").List(ctx, metav1.ListOptions{FieldSelector: "status.phase=Pending"})
	if err != nil || len(pending.Items) == 0 {
		t.Errorf("%v, %+v", err, pending)
	}

	open := []byte(`[{"op":"remove","path":"/spec/schedulingGates"}]`)
	if _, err := admin.CoreV1().Pods("catalog").Patch(ctx, "new", types.JSONPatchType, open, metav1.PatchOptions{}); err == nil || !strings.Contains(err.Error(), "only the opener") {
		t.Errorf("anyone can open it: %v", err)
	}
	as := func(name string) *kubernetes.Clientset {
		other := rest.CopyConfig(cfg)
		other.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:catalog:" + name}
		return kubernetes.NewForConfigOrDie(other)
	}
	if _, err := as("stranger").CoreV1().Pods("catalog").Patch(ctx, "new", types.JSONPatchType, open, metav1.PatchOptions{}); err == nil || !strings.Contains(err.Error(), "cannot patch") {
		t.Errorf("an account without rights: %v", err)
	}
	if p, err := as("opener").CoreV1().Pods("catalog").Patch(ctx, "new", types.JSONPatchType, open, metav1.PatchOptions{}); err != nil || len(p.Spec.SchedulingGates) != 0 {
		t.Errorf("%v, %+v", err, p)
	}

	// One that can't be worked out refuses, unless it may be ignored.
	broken := func(name, expression, fails string) {
		t.Helper()
		if err := apply("apiVersion: policies.kyverno.io/v1\nkind: MutatingPolicy\nmetadata: {name: " + name + "}\nspec:\n  failurePolicy: " + fails + `
  matchConstraints: {resourceRules: [{apiGroups: [""], apiVersions: [v1], operations: [CREATE], resources: [pods]}]}
  mutations: [{patchType: JSONPatch, jsonPatch: {expression: "` + expression + `"}}]`); err != nil {
			t.Fatal(err)
		}
	}
	broken("ignored", "[JSONPatch{op: 'remove', path: '/nothing/here'}]", "Ignore")
	start("payments", "still", "known:1")
	broken("refuses", "'no list'", "Fail")
	if _, err := admin.CoreV1().Pods("payments").Create(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "x"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "a", Image: "known:1"}}}}, metav1.CreateOptions{}); err == nil || !strings.Contains(err.Error(), "Policy refuses error") {
		t.Errorf("a broken policy: %v", err)
	}
}
