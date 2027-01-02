//go:build cluster

package guard

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// TestControlPlaneOnCluster exercises a real non-empty, Ed25519-signed governed mutation
// against a Kubernetes API server: apply baseline, induce live drift, detect it via
// three-way reconciliation, reject unsigned approval and stale precheck, execute the
// approved restore under the mutation Lease with live Precheck and post-execution Verify,
// and confirm chained evidence, signed anchor, provenance, and live assurance collection.
func TestControlPlaneOnCluster(t *testing.T) {
	c, ctx := testCluster(t)
	ch := Choices{Profile: Production, Strictness: Enforce}
	desired, _, _ := apply(t, c, ctx, ch)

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

	rawPolicies := make([]map[string]any, 0, len(desired.policies))
	var target *unstructured.Unstructured
	for _, p := range desired.policies {
		rawPolicies = append(rawPolicies, p.Object)
		if target == nil && p.GetNamespace() != "" {
			target = p
		}
	}
	if target == nil {
		t.Fatal("expected at least one namespaced policy in applied baseline")
	}
	clusterID, err := c.clusterID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	applied := &Record{Version: 1, Cluster: clusterID, Answers: ch, Policies: rawPolicies}

	// Induce real live drift by deleting one managed policy directly.
	if err := c.client(target).Delete(ctx, target.GetName(), metav1.DeleteOptions{}); err != nil {
		t.Fatalf("induce drift on %s: %v", key(target), err)
	}
	observeLive := func(octx context.Context) (*ThreeWayReport, error) {
		obs, err := c.ObserveThreeWay(octx, desired, applied)
		if err != nil {
			return nil, err
		}
		return ReconcileThreeWay(desired, applied, obs)
	}
	drifted, err := observeLive(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if drifted.Status != ThreeWayDriftDetected {
		t.Fatalf("expected drift-detected after deleting %s, got:\n%s", key(target), drifted.Text())
	}

	plan, err := BuildRemediationPlan(drifted, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Steps) == 0 {
		t.Fatal("expected non-empty remediation plan for real drift")
	}
	if err := plan.PermitsAction(key(target), "create"); err != nil {
		t.Fatalf("plan should permit recreating deleted %s: %v", key(target), err)
	}

	// Generate Ed25519 key pair and sign a plan approval.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	appr, err := NewPlanApproval(plan, clusterID, "operator", []string{target.GetNamespace()}, true, time.Hour, "restore drifted policy", now)
	if err != nil {
		t.Fatal(err)
	}
	policy := AuthorizationPolicy{
		AuthorizedApprovers: []string{"operator"},
		RequireSignature:    true,
		TrustedApprovers:    []ed25519.PublicKey{pub},
	}
	tmp := t.TempDir()
	evDir := filepath.Join(tmp, EvidenceFolder)
	provDir := filepath.Join(tmp, ProvenanceFolder)

	// 1. Unsigned approval MUST fail closed before acquiring the Lease.
	if _, err := c.ExecuteApprovedPlan(ctx, ExecuteRequest{
		IntentDigest:  intentDigest,
		Plan:          plan,
		Approval:      appr,
		Policy:        policy,
		EvidenceDir:   evDir,
		ProvenanceDir: provDir,
		Precheck:      observeLive,
		Apply:         func(context.Context, *Mutation) error { t.Fatal("Apply ran on unsigned approval"); return nil },
		Now:           func() time.Time { return now },
	}); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Fatalf("expected unsigned approval refusal, got %v", err)
	}

	if err := appr.Sign(priv); err != nil {
		t.Fatal(err)
	}

	// 2. Stale Precheck MUST fail closed before running Apply.
	staleReport := &ThreeWayReport{Status: ThreeWayConverged}
	if _, err := c.ExecuteApprovedPlan(ctx, ExecuteRequest{
		IntentDigest:  intentDigest,
		Plan:          plan,
		Approval:      appr,
		Policy:        policy,
		EvidenceDir:   evDir,
		ProvenanceDir: provDir,
		Precheck:      func(context.Context) (*ThreeWayReport, error) { return staleReport, nil },
		Apply:         func(context.Context, *Mutation) error { t.Fatal("Apply ran on stale precheck"); return nil },
		Now:           func() time.Time { return now.Add(time.Second) },
	}); err == nil || !strings.Contains(err.Error(), "precondition failed") {
		t.Fatalf("expected stale precheck refusal, got %v", err)
	}

	// 3. Real non-empty signed remediation executes under the Lease, verifies convergence,
	//    and persists linked evidence + provenance.
	proofs := []Proof{}
	res, err := c.ExecuteApprovedPlan(ctx, ExecuteRequest{
		IntentDigest:  intentDigest,
		Plan:          plan,
		Approval:      appr,
		Policy:        policy,
		EvidenceDir:   evDir,
		ProvenanceDir: provDir,
		Precheck:      observeLive,
		Apply: func(actx context.Context, m *Mutation) error {
			return m.Restore(actx, desired.policies)
		},
		Verify: func(vctx context.Context) (*ThreeWayReport, *EffectivePosture, error) {
			post, err := observeLive(vctx)
			if err != nil {
				return nil, nil, err
			}
			var pErr error
			proofs, pErr = c.Prove(vctx)
			if pErr != nil {
				return post, nil, pErr
			}
			at := time.Now().UTC()
			posture := EvaluateEffectiveSecurity(CollectControlEvidence(EvidenceSnapshot{
				Report:        post,
				ProviderReady: map[string]bool{"admission": true},
				Proofs:        proofs,
				ProofAt:       &at,
			}), at)
			return post, posture, nil
		},
		Now: func() time.Time { return now.Add(2 * time.Second) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Executed || !res.Verified || res.PostReport == nil || res.PostReport.Status != ThreeWayConverged {
		t.Fatalf("expected executed, verified, converged result: %+v", res)
	}
	if res.Evidence == nil || res.Evidence.JournalRef == "" || res.Provenance == nil || res.Provenance.EvidenceDigest != res.Evidence.Digest {
		t.Fatalf("missing journal/evidence/provenance links: %+v", res)
	}

	chain, err := LoadEvidenceChain(evDir)
	if err != nil || len(chain) != 3 {
		t.Fatalf("expected 3 chained evidence bundles (unsigned, stale, executed), got len=%d err=%v", len(chain), err)
	}
	anchor, err := AnchorEvidenceChain(chain, priv, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	if err := anchor.VerifyChain(chain, []ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("evidence anchor failed live chain verification: %v", err)
	}
	provChain, err := LoadProvenanceChain(provDir)
	if err != nil || len(provChain) != 3 {
		t.Fatalf("expected 3 chained provenance records, got len=%d err=%v", len(provChain), err)
	}
}
