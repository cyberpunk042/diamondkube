package guard

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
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

// A failed change must restore the active admission list only if no other actor changed it.
func TestRefusedListRecovery(t *testing.T) {
	t.Parallel()
	testImageListRecovery(t, RefusedList, refusedListKind)
}

// The scanned list follows the identical recovery contract, including competing watcher writes.
func TestScannedListRecovery(t *testing.T) {
	t.Parallel()
	testImageListRecovery(t, ScannedList, scannedListKind)
}

// testImageListRecovery exercises the same write and rollback cases for each managed list.
func testImageListRecovery(t *testing.T, list string, kind imageListKind) {
	t.Helper()
	keys := kind.keys()
	for _, name := range []string{"success", "early failure", "policy failure", "cancelled", "changed", "replaced", "conflict during restore", "restore failed", "unconfirmed write", "new list", "unowned"} {
		t.Run(name, func(t *testing.T) {
			old := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Namespace:       WatcherSpace,
					Name:            list,
					UID:             "original",
					ResourceVersion: "1",
					Labels:          map[string]string{managedByLabel: managedBy, listLabel: string(kind)},
					Annotations:     map[string]string{"other": "annotation"},
				},
				Data: map[string]string{keys[0]: "old list", keys[1]: "old details", "other": "keep"},
			}
			if name == "unowned" {
				delete(old.Labels, managedByLabel)
			}
			wanted := &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{
					Namespace: WatcherSpace,
					Name:      list,
					Labels:    map[string]string{managedByLabel: managedBy, listLabel: string(kind)},
				},
				Data: map[string]string{keys[0]: "new list", keys[1]: "new details", keys[2]: "new time"},
			}
			objects := []runtime.Object{old}
			if name == "new list" {
				objects = nil
			}
			kube := kubefake.NewClientset(objects...)
			c := &Cluster{kube: kube}
			resource := schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}
			writes := 0
			// The fake API does not advance resource versions. Model the API server's
			// compare-and-swap and also simulate an error after a write was accepted.
			kube.PrependReactor("update", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
				next := a.(clienttesting.UpdateAction).GetObject().(*corev1.ConfigMap).DeepCopy()
				obj, err := kube.Tracker().Get(resource, next.Namespace, next.Name)
				if err != nil {
					return true, nil, err
				}
				current := obj.(*corev1.ConfigMap)
				if next.UID != current.UID || next.ResourceVersion != current.ResourceVersion {
					return true, nil, errors.New("resource changed")
				}
				if writes == 1 && name == "restore failed" {
					return true, nil, errors.New("restore refused")
				}
				if writes == 1 && name == "conflict during restore" {
					current = current.DeepCopy()
					current.ResourceVersion = "concurrent"
					current.Data[keys[0]] = "new scanner evidence"
					if err := kube.Tracker().Update(resource, current, current.Namespace); err != nil {
						return true, nil, err
					}
					return true, nil, errors.New("resource changed")
				}
				writes++
				next.ResourceVersion = fmt.Sprint(writes + 1)
				if err := kube.Tracker().Update(resource, next, next.Namespace); err != nil {
					return true, nil, err
				}
				if name == "unconfirmed write" {
					return true, nil, errors.New("response lost")
				}
				return true, next, nil
			})
			baseline := listBaseline(kind, old)
			if name == "new list" {
				baseline = listBaseline(kind, nil)
			}
			change, err := c.writeImageList(t.Context(), wanted, kind, baseline)
			if name == "unowned" {
				if err == nil || change != nil || writes != 0 {
					t.Fatalf("unowned list was not refused: %v, %v, %d writes", change, err, writes)
				}
				return
			}
			if (err != nil) != (name == "unconfirmed write") || change == nil {
				t.Fatalf("write: %v, change %v", err, change)
			}
			// A different writer may update or replace the object before recovery starts.
			if name == "changed" || name == "replaced" {
				obj, err := kube.Tracker().Get(resource, WatcherSpace, list)
				if err != nil {
					t.Fatal(err)
				}
				next := obj.(*corev1.ConfigMap).DeepCopy()
				next.Data[keys[0]] = "new scanner evidence"
				if name == "changed" {
					next.ResourceVersion = "concurrent"
				} else {
					next.UID = "replacement"
				}
				if err := kube.Tracker().Update(resource, next, WatcherSpace); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if name == "cancelled" {
				cancel()
			}
			cause := errors.New("apply failed")
			if name == "success" {
				cause = nil
			}
			gotErr := c.finishImageListChanges(ctx, cause, change)
			if !errors.Is(gotErr, cause) {
				t.Fatalf("original failure was lost: %v", gotErr)
			}
			wantIncomplete := slices.Contains([]string{"changed", "replaced", "conflict during restore", "restore failed", "unconfirmed write", "new list"}, name)
			if (gotErr != nil && strings.Contains(gotErr.Error(), "recovery incomplete")) != wantIncomplete {
				t.Errorf("unexpected recovery result: %v", gotErr)
			}
			got, err := kube.CoreV1().ConfigMaps(WatcherSpace).Get(t.Context(), list, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			switch name {
			case "early failure", "policy failure", "cancelled":
				if !maps.Equal(got.Data, old.Data) || !maps.Equal(got.Annotations, old.Annotations) || writes != 2 {
					t.Errorf("previous data not restored: %v, %d writes", got.Data, writes)
				}
			case "changed", "replaced", "conflict during restore":
				if got.Data[keys[0]] != "new scanner evidence" || writes != 1 {
					t.Errorf("concurrent data overwritten: %v, %d writes", got.Data, writes)
				}
			default:
				if got.Data[keys[0]] != wanted.Data[keys[0]] || got.Data[keys[1]] != wanted.Data[keys[1]] || got.Data[keys[2]] != wanted.Data[keys[2]] {
					t.Errorf("new data not retained: %v", got.Data)
				}
			}
			if name != "new list" && (got.Data["other"] != "keep" || got.Annotations["other"] != "annotation") {
				t.Error("unrelated data or metadata was changed")
			}
		})
	}
}

// Both lists are recovered in reverse order, even when one or both recoveries fail.
func TestImageListRecoveryTogether(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"success", "both restored", "scanned recovery fails", "both fail"} {
		t.Run(name, func(t *testing.T) {
			var changes []*imageListChange
			var objects []runtime.Object
			for _, kind := range []imageListKind{refusedListKind, scannedListKind} {
				before := &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Namespace:       WatcherSpace,
						Name:            string(kind),
						UID:             types.UID(kind),
						ResourceVersion: "1",
						Labels:          map[string]string{managedByLabel: managedBy, listLabel: string(kind)},
					},
					Data: map[string]string{kind.keys()[0]: "old"},
				}
				after := before.DeepCopy()
				after.ResourceVersion = "2"
				after.Data[kind.keys()[0]] = "new"
				changes = append(changes, &imageListChange{kind: kind, before: before, after: after})
				objects = append(objects, after.DeepCopy())
			}
			kube := kubefake.NewClientset(objects...)
			c := &Cluster{kube: kube}
			var order []string
			scannedErr, refusedErr := errors.New("scanner won"), errors.New("refusal changed")
			kube.PrependReactor("update", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
				m := a.(clienttesting.UpdateAction).GetObject().(*corev1.ConfigMap)
				order = append(order, m.Name)
				if m.Name == string(scannedListKind) && (name == "scanned recovery fails" || name == "both fail") {
					return true, nil, scannedErr
				}
				if m.Name == string(refusedListKind) && name == "both fail" {
					return true, nil, refusedErr
				}
				return false, nil, nil
			})
			cause := errors.New("apply failed")
			if name == "success" {
				cause = nil
			}
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			err := c.finishImageListChanges(ctx, cause, changes...)
			if !errors.Is(err, cause) {
				t.Fatalf("original error lost: %v", err)
			}
			scannedFails := name == "scanned recovery fails" || name == "both fail"
			if errors.Is(err, scannedErr) != scannedFails || errors.Is(err, refusedErr) != (name == "both fail") {
				t.Errorf("recovery errors lost or unexpected: %v", err)
			}
			if scannedFails && !strings.Contains(err.Error(), "scanned-image list recovery incomplete") ||
				name == "both fail" && !strings.Contains(err.Error(), "refused-image list recovery incomplete") {
				t.Errorf("recovery errors lack list names: %v", err)
			}
			if cause == nil {
				if len(order) != 0 {
					t.Errorf("recovered successful writes: %v", order)
				}
			} else if !slices.Equal(order, []string{string(scannedListKind), string(refusedListKind)}) {
				t.Errorf("recovery order: %v", order)
			}
			for _, change := range changes {
				got, err := kube.CoreV1().ConfigMaps(WatcherSpace).Get(t.Context(), change.after.Name, metav1.GetOptions{})
				if err != nil {
					t.Fatal(err)
				}
				want := change.before.Data
				if cause == nil || name == "both fail" || change.kind == scannedListKind && scannedFails {
					want = change.after.Data
				}
				if !maps.Equal(got.Data, want) {
					t.Errorf("%s: got %v, want %v", change.kind, got.Data, want)
				}
			}
		})
	}
}

// A write derived from an older planning read must not overwrite either list, even if the change
// happens between the final GET and the server's Create or Update.
func TestImageListPlanningBaseline(t *testing.T) {
	t.Parallel()
	for _, kind := range []imageListKind{refusedListKind, scannedListKind} {
		t.Run(kind.name(), func(t *testing.T) {
			for _, scenario := range []string{"unchanged", "modified", "replaced", "deleted", "created", "absent", "wrong namespace", "wrong name", "update conflict", "update deleted", "create conflict"} {
				t.Run(scenario, func(t *testing.T) {
					absent := listBaseline(kind, nil)
					key := kind.keys()[0]
					old := &corev1.ConfigMap{
						ObjectMeta: metav1.ObjectMeta{
							Namespace:       absent.namespace,
							Name:            absent.name,
							UID:             "original",
							ResourceVersion: "1",
							Labels:          map[string]string{managedByLabel: managedBy, listLabel: string(kind)},
						},
						Data: map[string]string{key: "old evidence"},
					}
					baseline := listBaseline(kind, old)
					current := old.DeepCopy()
					wanted := old.DeepCopy()
					wanted.UID, wanted.ResourceVersion = "", ""
					wanted.Data[key] = "planned evidence"
					switch scenario {
					case "modified", "replaced":
						current.Data[key] = "new evidence"
						if scenario == "modified" {
							current.ResourceVersion = "2"
						} else {
							// Use the same version to prove UID is checked separately.
							current.UID = "replacement"
						}
					case "deleted", "absent", "create conflict":
						current = nil
						if scenario != "deleted" {
							baseline = absent
						}
					case "created":
						baseline = absent
						current.Data[key] = "new evidence"
					case "wrong namespace":
						baseline.namespace = "different"
					case "wrong name":
						baseline.name = "different"
					}
					var objects []runtime.Object
					if current != nil {
						objects = append(objects, current)
					}
					kube := kubefake.NewClientset(objects...)
					c := &Cluster{kube: kube}
					resource := schema.GroupVersionResource{Version: "v1", Resource: "configmaps"}
					if scenario == "update conflict" || scenario == "update deleted" {
						kube.PrependReactor("update", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
							if scenario == "update deleted" {
								if err := kube.Tracker().Delete(resource, old.Namespace, old.Name); err != nil {
									return true, nil, err
								}
								return true, nil, apierrors.NewNotFound(resource.GroupResource(), old.Name)
							}
							concurrent := old.DeepCopy()
							concurrent.ResourceVersion = "2"
							concurrent.Data[key] = "new evidence"
							if err := kube.Tracker().Update(resource, concurrent, concurrent.Namespace); err != nil {
								return true, nil, err
							}
							return true, nil, apierrors.NewConflict(resource.GroupResource(), old.Name, errors.New("new evidence"))
						})
					}
					if scenario == "create conflict" {
						kube.PrependReactor("create", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
							concurrent := old.DeepCopy()
							concurrent.Data[key] = "new evidence"
							if err := kube.Tracker().Create(resource, concurrent, concurrent.Namespace); err != nil {
								return true, nil, err
							}
							return true, nil, apierrors.NewAlreadyExists(resource.GroupResource(), old.Name)
						})
					}
					change, err := c.writeImageList(t.Context(), wanted, kind, baseline)
					ok := scenario == "unchanged" || scenario == "absent"
					if ok {
						if err != nil || change == nil || change.after == nil {
							t.Fatalf("unchanged baseline not accepted: %v, %v", change, err)
						}
					} else if !errors.Is(err, ErrChanged) || change != nil {
						t.Fatalf("stale baseline not rejected without a recovery record: %v, %v", change, err)
					}
					var writes int
					for _, action := range kube.Actions() {
						if action.Matches("update", "configmaps") || action.Matches("create", "configmaps") {
							writes++
						}
					}
					wantWrites := 0
					if ok || scenario == "update conflict" || scenario == "update deleted" || scenario == "create conflict" {
						wantWrites = 1
					}
					if writes != wantWrites {
						t.Errorf("got %d write attempts, want %d", writes, wantWrites)
					}
					got, err := kube.CoreV1().ConfigMaps(old.Namespace).Get(t.Context(), old.Name, metav1.GetOptions{})
					if scenario == "deleted" || scenario == "update deleted" {
						if !apierrors.IsNotFound(err) {
							t.Errorf("deleted list was recreated: %v, %v", got, err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					wantData := "old evidence"
					if ok {
						wantData = "planned evidence"
					} else if scenario == "modified" || scenario == "replaced" || scenario == "created" || scenario == "update conflict" || scenario == "create conflict" {
						wantData = "new evidence"
					}
					if got.Data[key] != wantData {
						t.Errorf("got %q, want %q", got.Data[key], wantData)
					}
				})
			}
		})
	}
}

// Resource versions represent concurrency state, not the plan's policy content.
func TestImageListBaselineDoesNotAffectDigest(t *testing.T) {
	t.Parallel()
	ch := Choices{Profile: Dev, Strictness: Enforce, Exploited: ExploitedNow, ScanFirst: ScanFirstOn}
	f := Facts{
		refusedBaseline: listBaseline(refusedListKind, nil),
		scannedBaseline: listBaseline(scannedListKind, nil),
	}
	before, err := BuildPlan(nil, ch, f)
	if err != nil {
		t.Fatal(err)
	}
	f.refusedBaseline.exists, f.refusedBaseline.uid, f.refusedBaseline.version = true, "refused", "1"
	f.scannedBaseline.exists, f.scannedBaseline.uid, f.scannedBaseline.version = true, "scanned", "2"
	after, err := BuildPlan(nil, ch, f)
	if err != nil {
		t.Fatal(err)
	}
	if before.Digest != after.Digest || before.YAML != after.YAML {
		t.Fatal("list baseline changed the public plan")
	}
}

// A real Restore holds the guard before its first API read. Other operations, even Apply, must
// return without touching the clients; a distinct Cluster is free to change independently.
func TestMutationGuardRejectsOverlappingOperations(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	kube := server.client()
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	c := &Cluster{kube: kube, dyn: dyn}
	entered, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	failure := errors.New("stop after the first read")
	dyn.PrependReactor("get", "namespaces", func(clienttesting.Action) (bool, runtime.Object, error) {
		close(entered)
		<-release
		return true, nil, failure
	})
	result := make(chan error, 1)
	go func() { result <- c.Restore(t.Context(), nil) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("Restore did not reach its first read")
	}
	calls := []struct {
		name string
		run  func(context.Context) error
	}{
		{"Apply", func(ctx context.Context) error {
			_, _, err := c.Apply(ctx, Choices{}, "", func(Event) {})
			return err
		}},
		{"Restore", func(ctx context.Context) error { return c.Restore(ctx, nil) }},
		{"RemoveAll", c.RemoveAll},
		{"PutBack", func(ctx context.Context) error { return c.PutBack(ctx, &Review{}, func(string) {}) }},
	}
	for _, call := range calls {
		rejected := make(chan error, 1)
		go func() { rejected <- call.run(t.Context()) }()
		select {
		case err := <-rejected:
			if !errors.Is(err, ErrBusy) {
				t.Errorf("%s: got %v, want ErrBusy", call.name, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s waited instead of rejecting overlap", call.name)
		}
	}
	otherDyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	otherDyn.PrependReactor("get", "namespaces", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, failure
	})
	same := &Cluster{kube: server.client(), dyn: otherDyn}
	if err := same.Restore(t.Context(), nil); !errors.Is(err, ErrBusy) {
		t.Errorf("independent client of the same cluster was not blocked: %v", err)
	}
	if len(otherDyn.Actions()) != 0 {
		t.Error("contending client reached policy reads")
	}
	other := &Cluster{kube: (&leaseTestAPI{}).client(), dyn: otherDyn}
	if err := other.Restore(t.Context(), nil); !errors.Is(err, failure) {
		t.Errorf("other instance was blocked: %v", err)
	}
	close(release)
	if err := <-result; !errors.Is(err, failure) {
		t.Fatalf("first Restore: %v", err)
	}
	if len(dyn.Actions()) != 1 || len(kube.Actions()) != 12 {
		t.Error("rejected operations reached the cluster")
	}
	// Cancellation before acquisition must not touch the API or leave the lock held.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, call := range calls {
		if err := call.run(ctx); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: got %v, want context.Canceled", call.name, err)
		}
	}
	if len(dyn.Actions()) != 1 || len(kube.Actions()) != 12 {
		t.Error("cancelled operations reached the cluster")
	}
	if err := c.beginMutation(t.Context()); err != nil {
		t.Fatalf("guard not released after failure or cancellation: %v", err)
	}
	c.mutation.Unlock()
}

// RemoveAll must retain the guard while deleting both image lists, not only while restoring policies.
func TestRemoveAllHoldsMutationGuardThroughCleanup(t *testing.T) {
	t.Parallel()
	kube := (&leaseTestAPI{}).client(
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: WatcherSpace, Name: RefusedList, UID: "refused", ResourceVersion: "1"}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: WatcherSpace, Name: ScannedList, UID: "scanned", ResourceVersion: "1"}},
	)
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		networkGVR: "NetworkPolicyList",
	})
	c := &Cluster{kube: kube, dyn: dyn}
	var deleted []string
	kube.PrependReactor("delete", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
		deleted = append(deleted, a.(clienttesting.DeleteAction).GetName())
		if err := c.beginMutation(t.Context()); !errors.Is(err, ErrBusy) {
			if err == nil {
				c.mutation.Unlock()
			}
			t.Errorf("mutation guard not held during list cleanup: %v", err)
		}
		return false, nil, nil
	})
	if err := c.RemoveAll(t.Context()); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(deleted, []string{RefusedList, ScannedList}) {
		t.Errorf("list cleanup incomplete: %v", deleted)
	}
	if err := c.beginMutation(t.Context()); err != nil {
		t.Fatalf("guard not released after successful RemoveAll: %v", err)
	}
	c.mutation.Unlock()
}

// Repair is itself a mutation and must retain the guard even when putting a policy back fails.
func TestPutBackHoldsMutationGuard(t *testing.T) {
	t.Parallel()
	dyn := dynamicfake.NewSimpleDynamicClient(runtime.NewScheme())
	c := &Cluster{kube: (&leaseTestAPI{}).client(), dyn: dyn}
	failure := errors.New("repair failed")
	dyn.PrependReactor("get", "networkpolicies", func(clienttesting.Action) (bool, runtime.Object, error) {
		if err := c.beginMutation(t.Context()); !errors.Is(err, ErrBusy) {
			if err == nil {
				c.mutation.Unlock()
			}
			t.Errorf("mutation guard not held during repair: %v", err)
		}
		return true, nil, failure
	})
	o := &unstructured.Unstructured{}
	o.SetAPIVersion(networkGVR.GroupVersion().String())
	o.SetKind("NetworkPolicy")
	o.SetNamespace("catalog")
	o.SetName("diamondkube-test")
	if err := c.PutBack(t.Context(), &Review{Notices: []Notice{{policy: o}}}, func(string) {}); !errors.Is(err, failure) {
		t.Fatalf("repair: %v", err)
	}
	if err := c.beginMutation(t.Context()); err != nil {
		t.Fatalf("guard not released after failed repair: %v", err)
	}
	c.mutation.Unlock()
}
