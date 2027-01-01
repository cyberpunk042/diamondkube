package guard

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestExecuteApprovedPlan(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 20, 0, 0, 0, time.UTC)
	const clusterID = "cluster-exec"
	intentDigest := strings.Repeat("d", 64)
	kube := (&leaseTestAPI{}).client(&corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: clusterID},
	})
	c := &Cluster{kube: kube}

	modPlan, err := BuildRemediationPlan(&ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items:  []ThreeWayItem{{Key: "NetworkPolicy/payments/diamondkube-deny", Status: ThreeWayDriftDetected, Action: "update"}},
	}, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	emptyPlan, err := BuildRemediationPlan(&ThreeWayReport{Status: ThreeWayConverged}, IntentRemediationObserve)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Denied without approval: Apply never runs, evidence still sealed.
	called := 0
	res, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest: intentDigest,
		Plan:         modPlan,
		Apply:        func(context.Context, *Mutation) error { called++; return nil },
		Now:          func() time.Time { return now },
	})
	if err == nil || !strings.Contains(err.Error(), "not authorized") || called != 0 || res.Executed {
		t.Fatalf("expected denied execution, got res=%+v err=%v called=%d", res, err, called)
	}
	if res.Evidence == nil || res.Evidence.Verify() != nil || res.Evidence.MutationOutcome != "skipped" {
		t.Fatalf("missing/invalid denied evidence: %+v", res.Evidence)
	}

	// 2. Converged no-op plan skips mutation and chains evidence cleanly.
	noop, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest:     intentDigest,
		Plan:             emptyPlan,
		PreviousEvidence: res.Evidence.Digest,
		Now:              func() time.Time { return now },
	})
	if err != nil || noop.Executed || noop.Evidence.PreviousDigest != res.Evidence.Digest || noop.Evidence.Reconciliation != ThreeWayConverged {
		t.Fatalf("unexpected no-op result: %+v err=%v", noop, err)
	}

	// 3. Approved plan executes inside WithMutationOperation, verifies, and seals verified evidence.
	approval, err := NewPlanApproval(modPlan, clusterID, "alice", []string{"payments"}, false, time.Hour, "restore", now)
	if err != nil {
		t.Fatal(err)
	}
	ready := true
	fresh := now
	okRes, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest:     intentDigest,
		Plan:             modPlan,
		Approval:         approval,
		Policy:           AuthorizationPolicy{AuthorizedApprovers: []string{"alice"}, Executor: "bot", RequireSeparation: true},
		PreviousEvidence: noop.Evidence.Digest,
		Apply:            func(context.Context, *Mutation) error { called++; return nil },
		Verify: func(context.Context) (*ThreeWayReport, *EffectivePosture, error) {
			return &ThreeWayReport{Status: ThreeWayConverged},
				EvaluateEffectiveSecurity([]ControlEvidence{{Control: "network", Configured: true, ProviderReady: &ready, ProofOutcome: "blocked", ProofAt: &fresh}}, now),
				nil
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !okRes.Executed || called != 1 || okRes.Evidence.VerificationLevel != AssuranceVerified ||
		okRes.Evidence.MutationOutcome != "completed" || okRes.Evidence.ApprovalDigest != approval.Digest {
		t.Fatalf("unexpected approved execution: %+v called=%d", okRes, called)
	}
	if err := okRes.Evidence.Verify(); err != nil {
		t.Fatalf("evidence verify failed: %v", err)
	}

	// 4. Failed Apply seals uncertain evidence and returns the error.
	boom := errors.New("apply boom")
	failRes, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest: intentDigest,
		Plan:         modPlan,
		Approval:     approval,
		Apply:        func(context.Context, *Mutation) error { return boom },
		Now:          func() time.Time { return now },
	})
	if !errors.Is(err, boom) || failRes.Executed || failRes.Evidence.MutationOutcome != "uncertain" || failRes.Evidence.Verify() != nil {
		t.Fatalf("unexpected failed execution: %+v err=%v", failRes, err)
	}

	// 5. Validation errors.
	if _, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{IntentDigest: "bad", Plan: modPlan}); err == nil {
		t.Fatal("expected invalid intent digest rejection")
	}
	if _, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{IntentDigest: intentDigest}); err == nil {
		t.Fatal("expected nil plan rejection")
	}
}
