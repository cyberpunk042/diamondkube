package guard

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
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

// TestExecuteApprovedStepsAdversarial exercises concurrent writers, replaced UIDs,
// mid-flight ResourceVersion bumps, GitOps takeovers, checkpoint failures, proof outages,
// and allowed-proof assurance downgrades.
func TestExecuteApprovedStepsAdversarial(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 23, 30, 0, 0, time.UTC)
	const clusterID = "cluster-adv"
	intentD := strings.Repeat("f", 64)

	newFixture := func() (*Cluster, *Plan, *Record, *RemediationPlan, *PlanApproval, AuthorizationPolicy, *unstructured.Unstructured, *kubefake.Clientset, *dynfake.FakeDynamicClient) {
		want := threeWayNP(policyPrefix+"adv", nil, map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "want"}}})
		live := threeWayNP(policyPrefix+"adv", nil, map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "drifted"}}})
		live.SetUID("uid-adv")
		live.SetResourceVersion("10")
		kube := (&leaseTestAPI{}).client(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: clusterID}})
		kube.Resources = []*metav1.APIResourceList{{
			GroupVersion: networkGVR.GroupVersion().String(),
			APIResources: []metav1.APIResource{{Name: networkGVR.Resource}},
		}}
		dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
			networkGVR: "NetworkPolicyList",
		}, live)
		c := &Cluster{kube: kube, dyn: dyn}
		desired := &Plan{policies: []*unstructured.Unstructured{want}}
		applied := &Record{Policies: []map[string]any{want.Object}}
		obs, err := c.ObserveThreeWay(t.Context(), desired, applied)
		if err != nil {
			t.Fatal(err)
		}
		rep, err := ReconcileThreeWay(desired, applied, obs)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := BuildRemediationPlan(rep, IntentRemediationApprovalRequired)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		appr, err := NewPlanApproval(plan, clusterID, "alice", []string{"shop"}, true, time.Hour, "adv", now)
		if err != nil {
			t.Fatal(err)
		}
		if err := appr.Sign(priv); err != nil {
			t.Fatal(err)
		}
		policy := AuthorizationPolicy{AuthorizedApprovers: []string{"alice"}, RequireSignature: true, TrustedApprovers: []ed25519.PublicKey{pub}}
		return c, desired, applied, plan, appr, policy, live, kube, dyn
	}

	countWrites := func(dyn *dynfake.FakeDynamicClient) int {
		n := 0
		for _, a := range dyn.Actions() {
			if a.GetVerb() == "create" || a.GetVerb() == "update" || a.GetVerb() == "delete" || a.GetVerb() == "patch" {
				n++
			}
		}
		return n
	}

	t.Run("lease contention blocks writes", func(t *testing.T) {
		c, desired, applied, plan, appr, policy, _, _, dyn := newFixture()
		other := &Cluster{kube: c.kube}
		lease, err := other.AcquireMutationLease(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lease.Release(t.Context()) }()
		res, err := c.ExecuteApprovedSteps(t.Context(), ExecuteStepsRequest{
			IntentDigest: intentD, Desired: desired, Applied: applied, Plan: plan, Approval: appr, Policy: policy,
			Now: func() time.Time { return now },
		})
		if !errors.Is(err, ErrBusy) || res.Executed || res.Evidence.MutationOutcome != "uncertain" || countWrites(dyn) != 0 {
			t.Fatalf("expected ErrBusy with zero writes: res=%+v err=%v writes=%d", res, err, countWrites(dyn))
		}
	})

	t.Run("replaced UID blocks in precheck", func(t *testing.T) {
		c, desired, applied, plan, appr, policy, live, _, dyn := newFixture()
		replaced := live.DeepCopy()
		replaced.SetUID("uid-new")
		if err := dyn.Tracker().Update(networkGVR.GroupVersion().WithResource(networkGVR.Resource), replaced, "shop"); err != nil {
			t.Fatal(err)
		}
		dyn.ClearActions()
		res, err := c.ExecuteApprovedSteps(t.Context(), ExecuteStepsRequest{
			IntentDigest: intentD, Desired: desired, Applied: applied, Plan: plan, Approval: appr, Policy: policy,
			Now: func() time.Time { return now },
		})
		if err == nil || !strings.Contains(err.Error(), "observedUID") || res.Evidence.MutationOutcome != "skipped" ||
			res.Evidence.Reconciliation != ThreeWayConflictDetected || countWrites(dyn) != 0 {
			t.Fatalf("expected UID conflict refusal with zero writes: res=%+v err=%v writes=%d", res, err, countWrites(dyn))
		}
	})

	t.Run("mid-flight version bump blocks update", func(t *testing.T) {
		c, desired, applied, plan, appr, policy, live, _, dyn := newFixture()
		var gets atomic.Int32
		dyn.PrependReactor("get", "networkpolicies", func(clienttesting.Action) (bool, runtime.Object, error) {
			// Call 1: Precheck; Call 2: before-state checkpoint; Call 3+: final update re-read.
			if gets.Add(1) >= 3 {
				bumped := live.DeepCopy()
				bumped.SetResourceVersion("11")
				return true, bumped, nil
			}
			return false, nil, nil
		})
		res, err := c.ExecuteApprovedSteps(t.Context(), ExecuteStepsRequest{
			IntentDigest: intentD, Desired: desired, Applied: applied, Plan: plan, Approval: appr, Policy: policy,
			Now: func() time.Time { return now },
		})
		if err == nil || !strings.Contains(err.Error(), "identity/version changed") || res.Executed || countWrites(dyn) != 0 {
			t.Fatalf("expected mid-flight version bump refusal: res=%+v err=%v writes=%d", res, err, countWrites(dyn))
		}
	})

	t.Run("mid-flight GitOps takeover blocks update", func(t *testing.T) {
		c, desired, applied, plan, appr, policy, live, _, dyn := newFixture()
		var gets atomic.Int32
		dyn.PrependReactor("get", "networkpolicies", func(clienttesting.Action) (bool, runtime.Object, error) {
			if gets.Add(1) >= 3 {
				owned := live.DeepCopy()
				owned.SetAnnotations(map[string]string{"argocd.argoproj.io/tracking-id": "app:net:shop/adv"})
				return true, owned, nil
			}
			return false, nil, nil
		})
		res, err := c.ExecuteApprovedSteps(t.Context(), ExecuteStepsRequest{
			IntentDigest: intentD, Desired: desired, Applied: applied, Plan: plan, Approval: appr, Policy: policy,
			Now: func() time.Time { return now },
		})
		if err == nil || !strings.Contains(err.Error(), "ownership changed") || res.Executed || countWrites(dyn) != 0 {
			t.Fatalf("expected GitOps takeover refusal: res=%+v err=%v writes=%d", res, err, countWrites(dyn))
		}
	})

	t.Run("checkpoint write failure aborts before policy write", func(t *testing.T) {
		c, desired, applied, plan, appr, policy, _, kube, dyn := newFixture()
		kube.PrependReactor("create", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
			cm := a.(clienttesting.CreateAction).GetObject().(*corev1.ConfigMap)
			if _, ok := cm.Data[mutationCheckpointKey]; ok {
				return true, nil, errors.New("checkpoint storage unavailable")
			}
			return false, nil, nil
		})
		res, err := c.ExecuteApprovedSteps(t.Context(), ExecuteStepsRequest{
			IntentDigest: intentD, Desired: desired, Applied: applied, Plan: plan, Approval: appr, Policy: policy,
			Now: func() time.Time { return now },
		})
		if err == nil || !strings.Contains(err.Error(), "checkpoint") || res.Executed || countWrites(dyn) != 0 {
			t.Fatalf("expected checkpoint failure refusal with zero writes: res=%+v err=%v writes=%d", res, err, countWrites(dyn))
		}
	})

	t.Run("proof outage records unknown assurance", func(t *testing.T) {
		c, desired, applied, plan, appr, policy, _, _, _ := newFixture()
		res, err := c.ExecuteApprovedSteps(t.Context(), ExecuteStepsRequest{
			IntentDigest: intentD, Desired: desired, Applied: applied, Plan: plan, Approval: appr, Policy: policy,
			ProviderReady: map[string]bool{"network": true},
			Proofs:        func(context.Context) ([]Proof, error) { return nil, errors.New("proof runner down") },
			Now:           func() time.Time { return now },
		})
		if err == nil || !strings.Contains(err.Error(), "proof runner down") || !res.Executed || res.Verified ||
			res.Evidence.VerificationLevel != AssuranceUnknown {
			t.Fatalf("expected unknown assurance on proof outage: res=%+v err=%v", res, err)
		}
	})

	t.Run("allowed proof downgrades assurance to unknown", func(t *testing.T) {
		c, desired, applied, plan, appr, policy, _, _, _ := newFixture()
		res, err := c.ExecuteApprovedSteps(t.Context(), ExecuteStepsRequest{
			IntentDigest: intentD, Desired: desired, Applied: applied, Plan: plan, Approval: appr, Policy: policy,
			ProviderReady: map[string]bool{"network": true},
			Proofs: func(context.Context) ([]Proof, error) {
				return []Proof{{Name: "network ingress allowed", Outcome: "allowed"}}, nil
			},
			Now: func() time.Time { return now },
		})
		if err != nil || !res.Executed || !res.Verified || res.Evidence.VerificationLevel != AssuranceUnknown {
			t.Fatalf("expected allowed proof to downgrade assurance to unknown: res=%+v err=%v", res, err)
		}
	})
}
