package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
)

// checkpointPolicy produces a policy with real-looking metadata and a recognizable value
// that must never appear in the persistent fingerprint record.
func checkpointPolicy(name string) *unstructured.Unstructured {
	o := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata":   map[string]any{"name": name, "namespace": "catalog", "uid": "uid-" + name, "resourceVersion": "7"},
		"spec":       map[string]any{"privateValue": "never-store-this-value"},
		"status":     map[string]any{"state": "old"},
	}}
	o.SetLabels(map[string]string{managedByLabel: managedBy})
	return o
}

func TestMutationCheckpointFingerprint(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	c := &Cluster{kube: server.client()}
	lease, err := c.AcquireMutationLease(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	intent, err := c.beginMutationJournal(t.Context(), lease, "apply")
	if err != nil {
		t.Fatal(err)
	}
	a, b := checkpointPolicy("a"), checkpointPolicy("b")
	first, err := policyObservations(Snapshot{a, b})
	if err != nil {
		t.Fatal(err)
	}
	second, err := policyObservations(Snapshot{b, a, a})
	if err != nil {
		t.Fatal(err)
	}
	cp, err := buildMutationCheckpoint(intent, "managed-policy-observation", "plan", first, nil)
	if err != nil {
		t.Fatal(err)
	}
	reordered, err := buildMutationCheckpoint(intent, "managed-policy-observation", "plan", second, nil)
	if err != nil || cp.Digest != reordered.Digest || reordered.Count != 2 {
		t.Fatalf("non-deterministic inventory: %+v %v", reordered, err)
	}
	a.Object["status"] = map[string]any{"state": "new"}
	a.SetResourceVersion("8")
	changed, err := observedPolicy(a, true)
	if err != nil || changed.Content != first[0].Content || changed.Version == first[0].Version {
		t.Fatalf("status changes affected content fingerprint: %+v %v", changed, err)
	}
	a.Object["spec"] = map[string]any{"privateValue": "different"}
	changed, err = observedPolicy(a, true)
	if err != nil || changed.Content == first[0].Content {
		t.Fatalf("spec change was invisible: %+v %v", changed, err)
	}
	if err := c.persistMutationCheckpoint(t.Context(), intent, cp.Scope, cp.PlanDigest, first, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.persistMutationCheckpoint(t.Context(), intent, cp.Scope, cp.PlanDigest, first, nil); !apierrors.IsAlreadyExists(err) {
		t.Fatalf("duplicate checkpoint was not rejected: %v", err)
	}
	if err := lease.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	reader := &Cluster{kube: server.client()}
	got, err := reader.readMutationCheckpoint(t.Context(), intent)
	if err != nil || got == nil || got.Digest != cp.Digest || got.IntentUID != intent.uid || got.Count != 2 {
		t.Fatalf("persistent checkpoint: %+v %v", got, err)
	}
	name := journalName(lease.holder, lease.uid, "before")
	raw := server.journal.maps[name].Data[mutationCheckpointKey]
	if strings.Contains(raw, "never-store-this-value") || strings.Contains(raw, "privateValue") {
		t.Fatal("checkpoint leaked raw policy content")
	}
	server.journal.maps[name].Data[mutationCheckpointKey] = strings.Replace(raw, got.Digest, strings.Repeat("0", 64), 1)
	if cp, err := reader.readMutationCheckpoint(t.Context(), intent); err == nil || cp != nil {
		t.Fatalf("corrupt checkpoint accepted: %+v %v", cp, err)
	}
}

// A large inventory keeps the full count and fingerprint but never a misleading partial list.
func TestMutationCheckpointBound(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	c := &Cluster{kube: server.client()}
	lease, err := c.AcquireMutationLease(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	intent, err := c.beginMutationJournal(t.Context(), lease, "restore")
	if err != nil {
		t.Fatal(err)
	}
	var observed []policyObservation
	for i := range 6000 {
		o, err := observedPolicy(checkpointPolicy(fmt.Sprintf("policy-%05d", i)), true)
		if err != nil {
			t.Fatal(err)
		}
		observed = append(observed, o)
	}
	digest, err := inventoryFingerprint(observed)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := buildMutationCheckpoint(intent, "managed-policy-observation", "", observed, nil)
	if err != nil || cp.InventoryRetained || len(cp.Policies) != 0 || cp.Count != len(observed) || cp.Digest != digest {
		t.Fatalf("oversized checkpoint was truncated incorrectly: count=%d retained=%v err=%v", cp.Count, cp.InventoryRetained, err)
	}
	b, err := json.Marshal(cp)
	if err != nil || len(b) > mutationCheckpointMax {
		t.Fatalf("checkpoint exceeds bound: %d %v", len(b), err)
	}
}

// An unconfirmed checkpoint must stop policy writes. The lifecycle still records an uncertain result.
func TestMutationCheckpointBlocksRestore(t *testing.T) {
	t.Parallel()
	for _, lost := range []bool{false, true} {
		t.Run(fmt.Sprint(lost), func(t *testing.T) {
			server := &leaseTestAPI{}
			kube := server.client()
			dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
				networkGVR: "NetworkPolicyList",
			})
			c := &Cluster{kube: kube, dyn: dyn}
			failure := errors.New("checkpoint write failed")
			kube.PrependReactor("create", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
				m := a.(clienttesting.CreateAction).GetObject().(*corev1.ConfigMap)
				if !strings.HasSuffix(m.Name, "-before") {
					return false, nil, nil
				}
				if lost {
					if _, _, err := server.journal.create(a); err != nil {
						return true, nil, err
					}
				}
				return true, nil, failure
			})
			if err := c.Restore(t.Context(), Snapshot{checkpointPolicy("new")}); !errors.Is(err, failure) {
				t.Fatalf("restore did not report checkpoint failure: %v", err)
			}
			for _, a := range dyn.Actions() {
				if a.GetVerb() != "get" && a.GetVerb() != "list" {
					t.Fatalf("unconfirmed checkpoint reached a policy mutation: %v", a)
				}
			}
			want := 2
			if lost {
				want++
			}
			if server.current != nil || len(server.journal.maps) != want {
				t.Fatalf("unexpected lifecycle records: %v, lock: %v", server.journal.maps, server.current)
			}
		})
	}
}

// The actual demo HTTP API persists the third immutable record before a public policy mutation.
func TestPretendMutationCheckpoint(t *testing.T) {
	t.Parallel()
	c, _ := pretend(t)
	var holder string
	var uid types.UID
	if err := c.WithMutationOperation(t.Context(), "restore", func(m *Mutation) error {
		info, err := c.InspectMutationLease(t.Context())
		if err != nil {
			return err
		}
		holder, uid = info.Holder, types.UID(info.UID)
		return m.Restore(t.Context(), nil)
	}); err != nil {
		t.Fatal(err)
	}
	intent, result, err := c.readMutationJournal(t.Context(), holder, uid)
	if err != nil || intent == nil || result == nil || result.entry.Stage != "completed" {
		t.Fatalf("journal: %+v %+v %v", intent, result, err)
	}
	cp, err := c.readMutationCheckpoint(t.Context(), intent)
	if err != nil || cp == nil || cp.IntentUID != intent.uid || cp.Scope != "managed-policy-observation" {
		t.Fatalf("checkpoint: %+v %v", cp, err)
	}
}
