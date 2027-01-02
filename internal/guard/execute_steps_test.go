package guard

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
)

func TestExecuteApprovedStepsLifecycle(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 23, 0, 0, 0, time.UTC)
	const clusterID = "cluster-steps"
	intentD := strings.Repeat("e", 64)

	pCreate := threeWayNP(policyPrefix+"create", nil, map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "a"}}})
	pUpdateWant := threeWayNP(policyPrefix+"update", nil, map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "want"}}})
	pUpdateLive := threeWayNP(policyPrefix+"update", nil, map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "drifted"}}})
	pUpdateLive.SetUID("uid-upd")
	pUpdateLive.SetResourceVersion("10")
	pDelete := threeWayNP(policyPrefix+"retire", nil, nil)
	pDelete.SetUID("uid-del")
	pDelete.SetResourceVersion("7")

	kube := (&leaseTestAPI{}).client(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: clusterID}})
	kube.Resources = []*metav1.APIResourceList{{
		GroupVersion: networkGVR.GroupVersion().String(),
		APIResources: []metav1.APIResource{{Name: networkGVR.Resource}},
	}}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		networkGVR: "NetworkPolicyList",
	}, pUpdateLive, pDelete)
	c := &Cluster{kube: kube, dyn: dyn}

	desired := &Plan{policies: []*unstructured.Unstructured{pCreate, pUpdateWant}}
	applied := &Record{Policies: []map[string]any{pCreate.Object, pUpdateWant.Object, pDelete.Object}}
	obs, err := c.ObserveThreeWay(t.Context(), desired, applied)
	if err != nil {
		t.Fatal(err)
	}
	report, err := ReconcileThreeWay(desired, applied, obs)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildRemediationPlan(report, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Steps) != 3 {
		t.Fatalf("expected 3 steps (create, update, delete), got %+v", plan.Steps)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	appr, err := NewPlanApproval(plan, clusterID, "alice", []string{"shop"}, true, time.Hour, "converge", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := appr.Sign(priv); err != nil {
		t.Fatal(err)
	}
	policy := AuthorizationPolicy{
		AuthorizedApprovers: []string{"alice"},
		RequireSignature:    true,
		TrustedApprovers:    []ed25519.PublicKey{pub},
	}

	// Tampered Desired payload MUST be rejected before touching the cluster.
	badDesired := pCreate.DeepCopy()
	badDesired.Object["spec"] = map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "evil"}}}
	if _, err := c.ExecuteApprovedSteps(t.Context(), ExecuteStepsRequest{
		IntentDigest: intentD,
		Desired:      &Plan{policies: []*unstructured.Unstructured{badDesired, pUpdateWant}},
		Applied:      applied,
		Plan:         plan,
		Approval:     appr,
		Policy:       policy,
		Now:          func() time.Time { return now },
	}); err == nil || !strings.Contains(err.Error(), "digest mismatch") {
		t.Fatalf("expected desired payload mismatch rejection, got %v", err)
	}

	// Execute exact create + update + delete with live Precheck, checkpoint, Verify, evidence & provenance.
	tmp := t.TempDir()
	evDir := filepath.Join(tmp, EvidenceFolder)
	provDir := filepath.Join(tmp, ProvenanceFolder)
	res, err := c.ExecuteApprovedSteps(t.Context(), ExecuteStepsRequest{
		IntentDigest:  intentD,
		Desired:       desired,
		Applied:       applied,
		Plan:          plan,
		Approval:      appr,
		Policy:        policy,
		ProviderReady: map[string]bool{"network": true},
		EvidenceDir:   evDir,
		ProvenanceDir: provDir,
		Proofs: func(context.Context) ([]Proof, error) {
			return []Proof{{Name: "network ingress blocked", Outcome: "blocked"}}, nil
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Executed || !res.Verified || res.PostReport == nil || res.PostReport.Status != ThreeWayConverged {
		t.Fatalf("expected executed, verified, converged: %+v", res)
	}
	if res.Evidence.VerificationLevel != AssuranceVerified || res.Evidence.JournalRef == "" || res.Provenance == nil {
		t.Fatalf("unexpected evidence/provenance: ev=%+v prov=%+v", res.Evidence, res.Provenance)
	}
	// Verify retired object is gone, created object exists, and updated object matches desired.
	if _, err := c.client(pDelete).Get(t.Context(), pDelete.GetName(), metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("retired policy still present: %v", err)
	}
	gotCreate, err := c.client(pCreate).Get(t.Context(), pCreate.GetName(), metav1.GetOptions{})
	if err != nil || gotCreate == nil {
		t.Fatalf("created policy missing: %v", err)
	}
	gotUpdate, err := c.client(pUpdateWant).Get(t.Context(), pUpdateWant.GetName(), metav1.GetOptions{})
	if err != nil {
		t.Fatalf("updated policy missing: %v", err)
	}
	wantD, _ := policyContentDigest(pUpdateWant)
	gotD, _ := policyContentDigest(gotUpdate)
	if gotD != wantD {
		t.Fatalf("updated policy digest mismatch: got %s want %s", gotD, wantD)
	}
}
