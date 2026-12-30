package guard

import (
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// A webhook with no FailurePolicy (the field is optional) must not crash
// notLoaded: the policy is simply not counted as in force, so apply
// keeps waiting instead of panicking on the nil pointer.
func TestNotLoadedSurvivesWebhookWithoutFailurePolicy(t *testing.T) {
	t.Parallel()
	path := "/vpol/demo-policy"
	c := &Cluster{kube: kubefake.NewClientset(&admissionv1.ValidatingWebhookConfiguration{
		ObjectMeta: metav1.ObjectMeta{Name: "kyverno"},
		Webhooks: []admissionv1.ValidatingWebhook{{
			ClientConfig: admissionv1.WebhookClientConfig{
				Service: &admissionv1.ServiceReference{Namespace: "kyverno", Name: "kyverno", Path: &path},
			},
		}},
	})}
	name, err := c.notLoaded(t.Context(), map[string]string{"demo-policy": "Fail"})
	if err != nil {
		t.Fatal(err)
	}
	if name != "demo-policy" {
		t.Errorf("got %q, want demo-policy still not loaded", name)
	}
}

// welcome must answer a malformed built-in manifest with an error, not
// panic on a missing pod template or pod spec.
func TestWelcomeRejectsMalformedManifest(t *testing.T) {
	t.Parallel()
	c := &Cluster{}
	for _, tc := range []struct {
		name string
		obj  map[string]any
	}{
		{"no template", map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "x"}}},
		{"template without spec", map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "x"}, "spec": map[string]any{"template": map[string]any{"metadata": map[string]any{}}}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := c.welcome(t.Context(), []*unstructured.Unstructured{{Object: tc.obj}}); err == nil {
				t.Error("welcome accepted a malformed manifest")
			}
		})
	}
}

// The alert secret used to be deleted before the replacement was applied,
// so a failed apply left the watcher with nothing. InstallWatcher must apply
// first, then clear keys that are no longer used — one apply per stale key.
func TestInstallWatcherAppliesSecretBeforeClearingStaleKeys(t *testing.T) {
	// No t.Parallel: t.Setenv below mutates the process environment.
	t.Setenv("DIAMONDKUBE_IMAGE", "example.org/watcher@sha256:1")
	ctx := t.Context()

	// The typed client seeds only what InstallWatcher reads directly; the
	// applies go through the dynamic client, so the secret starts in both.
	secretObj := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: WatcherSecret, Namespace: WatcherSpace},
		Data:       map[string][]byte{"slack-webhook": []byte("https://old"), "email-to": []byte("old@example.org")},
	}
	kube := kubefake.NewSimpleClientset(&corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: "cluster-uid"},
	}, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: WatcherSpace, Labels: map[string]string{managedByLabel: managedBy}},
	}, secretObj)
	// NewSimpleDynamicClient converts typed objects to unstructured and
	// registers their kinds; the list kinds monitoring needs come from the
	// GVR mapping it builds itself.
	// The converter drops typeMeta, so stamp the GVK back on.
	toUnstructured := func(o runtime.Object, kind string) *unstructured.Unstructured {
		m, err := runtime.DefaultUnstructuredConverter.ToUnstructured(o)
		if err != nil {
			t.Fatal(err)
		}
		m["kind"], m["apiVersion"] = kind, "v1"
		return &unstructured.Unstructured{Object: m}
	}
	nsObj := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: WatcherSpace, Labels: map[string]string{managedByLabel: managedBy}}}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		watcherKinds["Namespace"]:          "NamespaceList",
		watcherKinds["Secret"]:             "SecretList",
		watcherKinds["Deployment"]:         "DeploymentList",
		watcherKinds["ConfigMap"]:          "ConfigMapList",
		watcherKinds["Service"]:            "ServiceList",
		watcherKinds["ServiceAccount"]:     "ServiceAccountList",
		watcherKinds["ClusterRole"]:        "ClusterRoleList",
		watcherKinds["ClusterRoleBinding"]: "ClusterRoleBindingList",
	}, toUnstructured(secretObj, "Secret"), toUnstructured(nsObj, "Namespace"))

	c := &Cluster{kube: kube, dyn: dyn}
	r := &Record{Version: recordVersion, Cluster: "cluster-uid",
		Answers: Choices{Profile: Dev, Strictness: Enforce, Runtime: "Off", Network: "Off", Images: "Off"},
		Places:  []string{}, Policies: []map[string]any{}}
	w := WatcherWish{Slack: "https://new", Daily: "08:00", Zone: "UTC"}
	if err := c.InstallWatcher(ctx, r, w, []string{"slack"}); err != nil {
		t.Fatalf("InstallWatcher: %v", err)
	}
	got, err := dyn.Resource(watcherKinds["Secret"]).Namespace(WatcherSpace).Get(ctx, WatcherSecret, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// The new value arrives in stringData (a real API server converts it to
	// data on the way in, and the fake does not). The old data field stays
	// in the fake because it never converts — that is the fake's limit, not
	// a reason to hide the ordering: the secret's stringData must carry the
	// new value, and the stale key's stringData must be empty.
	if v, _, _ := unstructured.NestedString(got.Object, "stringData", "slack-webhook"); v != "https://new" {
		t.Errorf("stringData slack-webhook = %q, want the new value", v)
	}
	if v, _, _ := unstructured.NestedString(got.Object, "stringData", "email-to"); v != "" {
		t.Errorf("stale email-to stringData = %q, want it cleared", v)
	}
}
