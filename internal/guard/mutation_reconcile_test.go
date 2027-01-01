package guard

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynamicfake "k8s.io/client-go/dynamic/fake"
	clienttesting "k8s.io/client-go/testing"
)

// A new observer can compare an interrupted operation without modifying any cluster object.
func TestMutationReconciliation(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	writer := &Cluster{kube: server.client()}
	lease, err := writer.AcquireMutationLease(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	intent, err := writer.beginMutationJournal(t.Context(), lease, "apply")
	if err != nil {
		t.Fatal(err)
	}
	var before Snapshot
	var live []runtime.Object
	for _, name := range []string{"same", "version", "content", "replaced", "missing", "denied", "endpoint"} {
		o := checkpointPolicy(name)
		before = append(before, o)
		now := o.DeepCopy()
		switch name {
		case "version":
			now.SetResourceVersion("8")
		case "content":
			now.SetLabels(nil)
		case "replaced":
			now.SetUID("different")
		case "missing", "denied", "endpoint":
			continue
		}
		live = append(live, now)
	}
	live = append(live, checkpointPolicy("new"))
	observed, err := policyObservations(before)
	if err != nil {
		t.Fatal(err)
	}
	lists := []imageListBaseline{
		{namespace: "catalog", name: "images", exists: true, uid: "list-uid", version: "1"},
		{namespace: "catalog", name: "absent"},
	}
	if err := writer.persistMutationCheckpoint(t.Context(), intent, "managed-policy-observation", "", observed, lists); err != nil {
		t.Fatal(err)
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		networkGVR: "NetworkPolicyList",
	}, live...)
	dyn.PrependReactor("get", "networkpolicies", func(a clienttesting.Action) (bool, runtime.Object, error) {
		switch a.(clienttesting.GetAction).GetName() {
		case "denied":
			return true, nil, apierrors.NewForbidden(networkGVR.GroupResource(), "denied", errors.New("denied"))
		case "endpoint":
			return true, nil, apierrors.NewGenericServerResponse(404, "get", networkGVR.GroupResource(), "", "endpoint missing", 0, false)
		}
		return false, nil, nil
	})
	kube := server.client()
	kube.Resources = []*metav1.APIResourceList{{GroupVersion: networkGVR.GroupVersion().String(), APIResources: []metav1.APIResource{{Name: networkGVR.Resource, Kind: "NetworkPolicy", Namespaced: true}}}}
	if err := kube.Tracker().Add(&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{
		Namespace: "catalog", Name: "images", UID: "list-uid", ResourceVersion: "2",
	}, Data: map[string]string{"images": "private-image"}}); err != nil {
		t.Fatal(err)
	}
	reader := &Cluster{kube: kube, dyn: dyn}
	report, err := reader.ReconcileMutation(t.Context(), lease.holder, string(lease.uid))
	if err != nil {
		t.Fatal(err)
	}
	if report.Outcome != "not-recorded" || report.InventoryStatus != "observed-different" || !report.Lease.Exists {
		t.Fatalf("unexpected lifecycle or inventory: %+v", report)
	}
	want := map[string]string{"same": "observed-match", "version": "version-changed", "content": "content-changed",
		"replaced": "replaced", "missing": "missing", "denied": "unconfirmed", "endpoint": "unconfirmed", "new": "newly-observed"}
	for _, p := range report.Policies {
		name := ""
		if p.Before != nil {
			name = p.Before.Name
		} else if p.Live != nil {
			name = p.Live.Name
		}
		if want[name] != p.Status {
			t.Fatalf("unexpected observation %s: %+v", name, p)
		}
		delete(want, name)
	}
	if len(want) != 0 || len(report.ImageLists) != 2 || report.ImageLists[0].Status != "version-changed" || report.ImageLists[1].Status != "still-absent" {
		t.Fatalf("missing observations: %v, lists: %+v", want, report.ImageLists)
	}
	b, err := json.Marshal(report)
	if err != nil || strings.Contains(string(b), "never-store-this-value") || strings.Contains(string(b), "private-image") {
		t.Fatalf("report leaked resource bodies: %v", err)
	}
	for _, a := range append(kube.Actions(), dyn.Actions()...) {
		if a.GetVerb() != "get" && a.GetVerb() != "list" {
			t.Fatalf("reconciliation issued a write: %v", a)
		}
	}
	if server.current == nil || len(server.journal.maps) != 2 {
		t.Fatal("reconciliation altered the interrupted operation")
	}
}

// Missing evidence must not be interpreted as a known empty before-state.
func TestMutationReconciliationMissingCheckpoint(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	c := &Cluster{kube: server.client()}
	lease, err := c.AcquireMutationLease(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.beginMutationJournal(t.Context(), lease, "restore"); err != nil {
		t.Fatal(err)
	}
	if report, err := c.ReconcileMutation(t.Context(), lease.holder, string(lease.uid)); report != nil || err == nil {
		t.Fatalf("missing checkpoint accepted: %+v %v", report, err)
	}
}

// Repair scope compares a named absent target without enumerating unrelated resources.
func TestMutationReconciliationRepairTarget(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	writer := &Cluster{kube: server.client()}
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
	if _, err := writer.finishMutationJournal(t.Context(), intent, true); err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	dyn := dynamicfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		networkGVR: "NetworkPolicyList",
	}, o)
	reader := &Cluster{kube: server.client(), dyn: dyn}
	r, err := reader.ReconcileMutation(t.Context(), lease.holder, string(lease.uid))
	if err != nil || r.Outcome != "completed" || r.Lease.Exists || r.InventoryStatus != "not-applicable" ||
		len(r.Policies) != 1 || r.Policies[0].Status != "appeared" {
		t.Fatalf("unexpected repair report: %+v %v", r, err)
	}
	if len(dyn.Actions()) != 1 || dyn.Actions()[0].GetVerb() != "get" {
		t.Fatalf("repair report did more than a named read: %v", dyn.Actions())
	}
}
