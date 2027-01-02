//go:build cluster

package guard

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestControlPlaneOnCluster verifies three-way reconciliation, live precondition binding,
// approved execution with journal-linked evidence persistence, and effective assurance
// collection against a real Kubernetes API server.
func TestControlPlaneOnCluster(t *testing.T) {
	c, ctx := testCluster(t)
	ch := Choices{Profile: Production, Strictness: Enforce}
	desired, _, _ := apply(t, c, ctx, ch)

	// Compile an intent digest for binding evidence bundles.
	intent, err := ParseSecurityIntent([]byte(`apiVersion: diamondkube.io/v1alpha1
kind: SecurityIntent
metadata:
  name: cluster-control-plane
spec:
  protection:
    admission: strict
    network: default-deny
  remediation:
    mode: approval-required
`))
	if err != nil {
		t.Fatal(err)
	}
	intentDigest, err := intent.Digest()
	if err != nil {
		t.Fatal(err)
	}

	// Build a Record matching what was just applied and verify three-way convergence.
	rawPolicies := make([]map[string]any, 0, len(desired.policies))
	for _, p := range desired.policies {
		rawPolicies = append(rawPolicies, p.Object)
	}
	clusterID, err := c.clusterID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	applied := &Record{Version: 1, Cluster: clusterID, Answers: ch, Policies: rawPolicies}
	observed, err := c.ObserveThreeWay(ctx, desired, applied)
	if err != nil {
		t.Fatal(err)
	}
	report, err := ReconcileThreeWay(desired, applied, observed)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != ThreeWayConverged {
		t.Fatalf("expected converged report right after Apply, got:\n%s", report.Text())
	}

	// Verify live UID and ResourceVersion are populated on observed objects.
	foundID := false
	for _, obs := range observed {
		if obs.Exists && obs.Managed && obs.UID != "" && obs.ResourceVersion != "" {
			foundID = true
			break
		}
	}
	if !foundID {
		t.Fatalf("expected live UID and ResourceVersion in observed policies: %d entries", len(observed))
	}

	// Run ExecuteApprovedPlan on the converged plan with live Precheck and EvidenceDir.
	plan, err := BuildRemediationPlan(report, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPlanPreconditions(plan, report); err != nil {
		t.Fatalf("VerifyPlanPreconditions failed on matching report: %v", err)
	}
	evDir := filepath.Join(t.TempDir(), EvidenceFolder)
	res, err := c.ExecuteApprovedPlan(ctx, ExecuteRequest{
		IntentDigest: intentDigest,
		Plan:         plan,
		EvidenceDir:  evDir,
		Precheck:     func(context.Context) (*ThreeWayReport, error) { return report, nil },
		Now:          func() time.Time { return time.Now().UTC() },
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.EvidenceEntry == nil || res.EvidenceEntry.Seq != 1 || res.Evidence.Reconciliation != ThreeWayConverged {
		t.Fatalf("unexpected control-plane execution result: %+v", res)
	}

	// Prove admission controls and verify CollectControlEvidence earns verified assurance.
	proofs, err := c.Prove(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	posture := EvaluateEffectiveSecurity(CollectControlEvidence(EvidenceSnapshot{
		Report:        report,
		ProviderReady: map[string]bool{"admission": true},
		Proofs:        proofs,
		ProofAt:       &now,
	}), now)
	if !strings.Contains(posture.Text(), "admission") {
		t.Fatalf("expected admission domain in collected posture:\n%s", posture.Text())
	}
	chain, err := LoadEvidenceChain(evDir)
	if err != nil || len(chain) != 1 {
		t.Fatalf("evidence chain reload failed: len=%d err=%v", len(chain), err)
	}
}
