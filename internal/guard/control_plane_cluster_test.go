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

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	kwait "k8s.io/apimachinery/pkg/util/wait"
)

// TestControlPlaneOnCluster exercises a real non-empty, Ed25519-signed governed mutation
// against a Kubernetes API server: apply baseline, induce live drift, detect it via
// three-way reconciliation, reject unsigned approval and stale precheck, execute the
// approved restore under the mutation Lease with live Precheck and post-execution Verify,
// and confirm chained evidence, signed anchor, provenance, and live assurance collection.
func TestControlPlaneOnCluster(t *testing.T) {
	c, ctx := testCluster(t)
	ch := Choices{Profile: Production, Strictness: Enforce}
	planned, _, _ := apply(t, c, ctx, ch)
	// Reconcile against the saved baseline, which includes API-server defaults.
	applied, err := c.record(ctx, planned)
	if err != nil {
		t.Fatal(err)
	}
	desired, err := BuildPlanFromRecord(applied)
	if err != nil {
		t.Fatal(err)
	}

	intent, err := ParseSecurityIntent([]byte(`apiVersion: diamondkube.io/v1alpha1
kind: SecurityIntent
metadata:
  name: cluster-control-plane
spec:
  protection:
    admission: strict
    network: "off"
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

	// The admission-only fixture installs cluster-scoped ValidatingPolicies.
	// A real restore must therefore be authorized with cluster-wide approval.
	var target *unstructured.Unstructured
	for _, p := range desired.policies {
		if p.GetKind() == "ValidatingPolicy" && p.GetNamespace() == "" {
			target = p
			break
		}
	}
	if target == nil {
		t.Fatal("expected a cluster-scoped ValidatingPolicy in the applied baseline")
	}
	clusterID := applied.Cluster

	observeLive := func(octx context.Context) (*ThreeWayReport, error) {
		obs, err := c.ObserveThreeWay(octx, desired, applied)
		if err != nil {
			return nil, err
		}
		return ReconcileThreeWay(desired, applied, obs)
	}
	baseline, err := observeLive(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if baseline.Status != ThreeWayConverged {
		t.Fatalf("applied baseline must converge before inducing drift:\n%s", baseline.Text())
	}
	// Induce real live drift by deleting exactly one managed policy and wait for
	// its absence; a terminating resource is not an authorized create target.
	if err := c.client(target).Delete(ctx, target.GetName(), metav1.DeleteOptions{}); err != nil {
		t.Fatalf("induce drift on %s: %v", key(target), err)
	}
	if err := kwait.PollUntilContextTimeout(ctx, 200*time.Millisecond, 30*time.Second, true, func(ctx context.Context) (bool, error) {
		_, err := c.client(target).Get(ctx, target.GetName(), metav1.GetOptions{})
		if apierrors.IsNotFound(err) {
			return true, nil
		}
		return false, err
	}); err != nil {
		t.Fatalf("wait for deleted policy %s: %v", key(target), err)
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
	if len(plan.Steps) != 1 {
		t.Fatalf("expected exactly one remediation step, got:\n%s", plan.Text())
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
	appr, err := NewPlanApproval(plan, clusterID, "operator", nil, true, time.Hour, "restore drifted policy", now)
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

	// 3. Real non-empty signed remediation executes ONLY the exact approved steps under the Lease,
	//    records a before-state checkpoint, verifies convergence, and persists linked evidence + provenance.
	res, err := c.ExecuteApprovedSteps(ctx, ExecuteStepsRequest{
		IntentDigest:  intentDigest,
		Desired:       desired,
		Applied:       applied,
		Plan:          plan,
		Approval:      appr,
		Policy:        policy,
		ProviderReady: map[string]bool{"admission": true},
		EvidenceDir:   evDir,
		ProvenanceDir: provDir,
		Proofs: func(ctx context.Context) ([]Proof, error) {
			if err := c.waitReady(ctx, []*unstructured.Unstructured{target}); err != nil {
				return nil, err
			}
			return c.Prove(ctx)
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
