package guard

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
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

// The watcher must never be left without its secret: the new values come first, and only then the old keys go.
// If the new ones can't be written, the old ones stay.
func TestWatcherKeepsItsSecret(t *testing.T) {
	t.Setenv("DIAMONDKUBE_IMAGE", "example.org/watcher@sha256:1")
	for _, refuse := range []bool{false, true} {
		kube := kubefake.NewClientset(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: "cluster-uid"}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: WatcherSpace, Labels: map[string]string{managedByLabel: managedBy}}},
			&corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: WatcherSecret, Namespace: WatcherSpace}, Data: map[string][]byte{"slack-webhook": []byte("https://old"), "email-to": []byte("old@example.org")}})
		dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
		// The fake can't apply, so this stands in for the API server. It refuses what a real one refuses.
		written := false
		dyn.PrependReactor("patch", "*", func(a clienttesting.Action) (bool, runtime.Object, error) {
			p := a.(clienttesting.PatchAction)
			if p.GetPatchType() != types.ApplyPatchType {
				return true, nil, errors.New("force: Forbidden: may not be specified for non-apply patch")
			}
			if a.GetResource().Resource == "secrets" {
				if refuse {
					return true, nil, errors.New("not now")
				}
				if len(kube.Actions()) == 0 || slices.ContainsFunc(kube.Actions(), func(a clienttesting.Action) bool { return a.GetVerb() == "delete" || a.GetVerb() == "patch" }) {
					t.Error("something was removed before the new values were there")
				}
				written = strings.Contains(string(p.GetPatch()), "https://new")
			}
			return true, &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "ConfigMap"}}, nil
		})
		c := &Cluster{kube: kube, dyn: dyn}
		r := &Record{Version: recordVersion, Cluster: "cluster-uid", Answers: Choices{Profile: Dev, Strictness: Enforce, Runtime: "Off", Network: "Off", Images: "Off"}, Places: []string{}}
		err := c.InstallWatcher(t.Context(), r, WatcherWish{Slack: "https://new", Daily: "08:00", Zone: "UTC"}, []string{"slack"})
		if (err != nil) != refuse || written == refuse {
			t.Fatalf("refused %v: %v, written %v", refuse, err, written)
		}
		s, err := kube.CoreV1().Secrets(WatcherSpace).Get(t.Context(), WatcherSecret, metav1.GetOptions{})
		if err != nil {
			t.Fatal("the secret is gone:", err)
		}
		if _, there := s.Data["email-to"]; there != refuse || s.Data["slack-webhook"] == nil {
			t.Errorf("refused %v: %v", refuse, s.Data)
		}
	}
}

// A failed apply must be able to restore after its original context has ended.
func TestRestoreAfterFailure(t *testing.T) {
	t.Parallel()
	type key struct{}
	parent := context.WithValue(t.Context(), key{}, "apply")
	for _, name := range []string{"cancelled", "expired"} {
		t.Run(name, func(t *testing.T) {
			var ctx context.Context
			var cancel context.CancelFunc
			if name == "cancelled" {
				ctx, cancel = context.WithCancel(parent)
			} else {
				ctx, cancel = context.WithDeadline(parent, time.Now().Add(-time.Second))
			}
			defer cancel()
			if name == "cancelled" {
				cancel()
			}
			if ctx.Err() == nil {
				t.Fatal("apply context must have ended")
			}
			before := Snapshot{{}}
			restoreErr := errors.New("restore failed")
			var recovery context.Context
			start := time.Now()
			err := restoreAfterFailure(ctx, before, func(ctx context.Context, got Snapshot) error {
				recovery = ctx
				if ctx.Err() != nil {
					t.Errorf("rollback inherited apply cancellation: %v", ctx.Err())
				}
				if ctx.Value(key{}) != "apply" {
					t.Error("rollback lost the apply context values")
				}
				if deadline, ok := ctx.Deadline(); !ok || deadline.Before(start.Add(20*time.Minute)) || deadline.After(time.Now().Add(20*time.Minute)) {
					t.Errorf("rollback deadline is not independently bounded: %v", deadline)
				}
				if len(got) != 1 || got[0] != before[0] {
					t.Error("rollback received the wrong snapshot")
				}
				return restoreErr
			})
			if !errors.Is(err, restoreErr) {
				t.Errorf("got %v, want restore error", err)
			}
			if recovery == nil || recovery.Err() != context.Canceled {
				t.Error("rollback did not release its context")
			}
		})
	}
}
