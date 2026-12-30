package guard

import (
	"testing"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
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
