package guard

import (
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
)

// Resolution is tied to the reviewed evidence and the exact Lease. Even an uncertain
// append or deletion must not lead to an automatic retry or a policy write.
func TestMutationResolution(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"success", "stale evidence", "changed policy", "stale lease", "unconfirmed read", "denied append", "lost append", "changed lease after append", "changed checkpoint after append", "denied delete", "duplicate"} {
		t.Run(scenario, func(t *testing.T) {
			server := &leaseTestAPI{}
			kube := server.client()
			writer := &Cluster{kube: kube}
			lease, err := writer.AcquireMutationLease(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			intent, err := writer.beginMutationJournal(t.Context(), lease, "put-back")
			if err != nil {
				t.Fatal(err)
			}
			o := checkpointPolicy("repair")
			before, err := observedPolicy(o, false)
			if err != nil {
				t.Fatal(err)
			}
			if err := writer.persistMutationCheckpoint(t.Context(), intent, "repair-target-observation", "", []policyObservation{before}, nil); err != nil {
				t.Fatal(err)
			}
			dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
				networkGVR: "NetworkPolicyList",
			}, o)
			c := &Cluster{kube: kube, dyn: dyn}
			failure := errors.New("injected failure")
			if scenario == "unconfirmed read" {
				dyn.PrependReactor("get", "networkpolicies", func(a clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, apierrors.NewForbidden(networkGVR.GroupResource(), "repair", failure)
				})
			}
			report, err := c.ReconcileMutation(t.Context(), lease.holder, string(lease.uid))
			if err != nil || !validFingerprint(report.EvidenceDigest) {
				t.Fatalf("reconcile: %+v %v", report, err)
			}
			again, err := c.ReconcileMutation(t.Context(), lease.holder, string(lease.uid))
			if err != nil || again.EvidenceDigest != report.EvidenceDigest {
				t.Fatalf("unstable evidence digest: %+v %v", again, err)
			}
			digest, version := report.EvidenceDigest, lease.version
			switch scenario {
			case "stale evidence":
				digest = strings.Repeat("0", 64)
			case "changed policy":
				dyn.PrependReactor("get", "networkpolicies", func(a clienttesting.Action) (bool, runtime.Object, error) {
					changed := o.DeepCopy()
					changed.SetResourceVersion("8")
					return true, changed, nil
				})
			case "stale lease":
				version = "other"
			case "denied append", "lost append", "changed lease after append", "changed checkpoint after append":
				kube.PrependReactor("create", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
					m := a.(clienttesting.CreateAction).GetObject().(*corev1.ConfigMap)
					if !strings.HasSuffix(m.Name, "-resolution") {
						return false, nil, nil
					}
					if scenario == "denied append" {
						return true, nil, failure
					}
					_, obj, err := server.journal.create(a)
					if err != nil {
						return true, nil, err
					}
					switch scenario {
					case "lost append":
						return true, nil, failure
					case "changed lease after append":
						server.current.ResourceVersion = "new-version"
					case "changed checkpoint after append":
						server.journal.maps[journalName(lease.holder, lease.uid, "before")].UID = "replaced-checkpoint"
					}
					return true, obj, nil
				})
			case "denied delete":
				kube.PrependReactor("delete", "leases", func(a clienttesting.Action) (bool, runtime.Object, error) {
					return true, nil, failure
				})
			case "duplicate":
				if err := c.createMutationResolution(t.Context(), report); err != nil {
					t.Fatal(err)
				}
			}
			kube.ClearActions()
			dyn.ClearActions()
			err = c.ResolveMutation(t.Context(), lease.holder, string(lease.uid), version, digest, true)
			if (err == nil) != (scenario == "success") {
				t.Fatalf("unexpected resolution error: %v", err)
			}
			retained := scenario == "success" || scenario == "lost append" || scenario == "changed lease after append" ||
				scenario == "changed checkpoint after append" || scenario == "denied delete" || scenario == "duplicate"
			name := journalName(lease.holder, lease.uid, "resolution")
			if (server.journal.maps[name] != nil) != retained || (server.current == nil) != (scenario == "success") {
				t.Fatalf("unexpected journal or Lease state: %v, %v", server.journal.maps, server.current)
			}
			creates, deletes := 0, 0
			for _, a := range kube.Actions() {
				if a.Matches("create", "configmaps") {
					creates++
					continue
				}
				if a.Matches("delete", "leases") {
					deletes++
					continue
				}
				if a.GetVerb() != "get" && a.GetVerb() != "list" {
					t.Fatalf("unexpected action: %v", a)
				}
			}
			wantCreate := retained && scenario != "duplicate" || scenario == "denied append"
			wantDelete := scenario == "success" || scenario == "denied delete"
			if creates > 1 || deletes > 1 || (creates == 1) != wantCreate || (deletes == 1) != wantDelete {
				t.Fatalf("unexpected writes: creates=%d deletes=%d", creates, deletes)
			}
			for _, a := range dyn.Actions() {
				if a.GetVerb() != "get" && a.GetVerb() != "list" {
					t.Fatalf("resolution attempted policy write: %v", a)
				}
			}
			if scenario == "success" {
				after, err := (&Cluster{kube: server.client(), dyn: dyn}).ReconcileMutation(t.Context(), lease.holder, string(lease.uid))
				if err != nil || after.Resolution == nil || after.Resolution.EvidenceDigest != digest ||
					after.Lease.Exists || after.Outcome != "not-recorded" {
					t.Fatalf("lost resolution after release: %+v %v", after, err)
				}
			}
		})
	}
}

// An incomplete managed or repair inventory cannot be approved by digest alone.
func TestMutationResolutionEligibility(t *testing.T) {
	t.Parallel()
	for _, r := range []*MutationReconciliation{
		{Scope: "repair-target-observation", InventoryRetained: false},
		{Scope: "managed-policy-observation", InventoryRetained: true, InventoryStatus: "unconfirmed"},
		{Scope: "repair-target-observation", InventoryRetained: true, Policies: []PolicyReconciliation{{Status: "terminating", Live: &policyObservation{}}}},
		{Scope: "repair-target-observation", InventoryRetained: true, ImageLists: []ListReconciliation{{Status: "unconfirmed"}}},
	} {
		if err := resolutionEligible(r); err == nil {
			t.Fatalf("incomplete evidence accepted: %+v", r)
		}
	}
}

// A corrupted immutable resolution cannot be treated as evidence.
func TestMutationResolutionRejectsCorruption(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	c := &Cluster{kube: server.client()}
	lease, err := c.AcquireMutationLease(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	intent, err := c.beginMutationJournal(t.Context(), lease, "put-back")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.persistMutationCheckpoint(t.Context(), intent, "repair-target-observation", "", nil, nil); err != nil {
		t.Fatal(err)
	}
	r, err := c.ReconcileMutation(t.Context(), lease.holder, string(lease.uid))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.createMutationResolution(t.Context(), r); err != nil {
		t.Fatal(err)
	}
	m := server.journal.maps[journalName(lease.holder, lease.uid, "resolution")]
	m.Data[mutationResolutionKey] = strings.Replace(m.Data[mutationResolutionKey], r.CheckpointUID, "foreign-checkpoint", 1)
	if got, err := c.ReconcileMutation(t.Context(), lease.holder, string(lease.uid)); err == nil || got != nil {
		t.Fatalf("corrupt resolution accepted: %+v %v", got, err)
	}
}
