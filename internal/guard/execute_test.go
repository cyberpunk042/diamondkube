package guard

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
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
	modReport := &ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items:  []ThreeWayItem{{Key: "NetworkPolicy/payments/diamondkube-deny", Status: ThreeWayDriftDetected, Action: "update"}},
	}
	matchPrecheck := func(context.Context) (*ThreeWayReport, error) { return modReport, nil }
	ready := true
	fresh := now
	provChainDir := filepath.Join(t.TempDir(), ProvenanceFolder)
	okRes, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest:     intentDigest,
		Plan:             modPlan,
		Approval:         approval,
		Policy:           AuthorizationPolicy{AuthorizedApprovers: []string{"alice"}, Executor: "bot", RequireSeparation: true},
		PreviousEvidence: noop.Evidence.Digest,
		ProvenanceDir:    provChainDir,
		Compiled:         &CompiledIntent{CompilerVersion: 1, Capabilities: IntentCapabilities{Network: "kubernetes"}},
		Precheck:         matchPrecheck,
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
	if !okRes.Executed || !okRes.Verified || called != 1 || okRes.Evidence.VerificationLevel != AssuranceVerified ||
		okRes.Evidence.MutationOutcome != "completed" || okRes.Evidence.ApprovalDigest != approval.Digest {
		t.Fatalf("unexpected approved execution: %+v called=%d", okRes, called)
	}
	if okRes.Provenance == nil || okRes.Provenance.EvidenceDigest != okRes.Evidence.Digest || okRes.Provenance.Approver != "alice" {
		t.Fatalf("missing or invalid provenance record: %+v", okRes.Provenance)
	}
	if err := okRes.Evidence.Verify(); err != nil {
		t.Fatalf("evidence verify failed: %v", err)
	}
	if ch, err := LoadProvenanceChain(provChainDir); err != nil || len(ch) != 1 {
		t.Fatalf("provenance chain reload failed: len=%d err=%v", len(ch), err)
	}

	// Missing Precheck on non-empty plan MUST fail closed before running Apply.
	if _, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest: intentDigest,
		Plan:         modPlan,
		Approval:     approval,
		Apply:        func(context.Context, *Mutation) error { called++; return nil },
		Now:          func() time.Time { return now },
	}); err == nil || !strings.Contains(err.Error(), "Precheck") || called != 1 {
		t.Fatalf("expected missing Precheck refusal, err=%v called=%d", err, called)
	}

	// Omitting Verify MUST report unknown assurance (never operational) and Verified=false.
	unverRes, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest: intentDigest,
		Plan:         modPlan,
		Approval:     approval,
		Precheck:     matchPrecheck,
		Apply:        func(context.Context, *Mutation) error { return nil },
		Now:          func() time.Time { return now },
	})
	if err != nil || unverRes.Verified || unverRes.Evidence.VerificationLevel != AssuranceUnknown || unverRes.Evidence.Reconciliation != ThreeWayUnknownState {
		t.Fatalf("expected unknown assurance without Verify hook: res=%+v err=%v", unverRes, err)
	}

	// 4. Failed Apply seals uncertain evidence and returns the error.
	boom := errors.New("apply boom")
	failRes, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest: intentDigest,
		Plan:         modPlan,
		Approval:     approval,
		Precheck:     matchPrecheck,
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

	// 6. EvidenceDir auto-chains, persists denied/approved/failed bundles, and links JournalRef.
	evDir := filepath.Join(t.TempDir(), EvidenceFolder)
	var mutRef string
	dRes, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest: intentDigest,
		Plan:         modPlan,
		EvidenceDir:  evDir,
		Now:          func() time.Time { return now },
	})
	if err == nil || dRes.EvidenceEntry == nil || dRes.EvidenceEntry.Seq != 1 || dRes.Evidence.JournalRef != "" {
		t.Fatalf("unexpected denied persisted evidence: res=%+v err=%v", dRes, err)
	}
	aRes, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest: intentDigest,
		Plan:         modPlan,
		Approval:     approval,
		EvidenceDir:  evDir,
		Precheck:     matchPrecheck,
		Apply: func(_ context.Context, m *Mutation) error {
			mutRef = m.JournalRef()
			return nil
		},
		Now: func() time.Time { return now.Add(time.Minute) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if mutRef == "" || !strings.Contains(mutRef, "/") || aRes.Evidence.JournalRef != mutRef ||
		aRes.EvidenceEntry == nil || aRes.EvidenceEntry.Seq != 2 || aRes.Evidence.PreviousDigest != dRes.Evidence.Digest {
		t.Fatalf("unexpected approved persisted evidence: ref=%q res=%+v", mutRef, aRes)
	}
	if (*Mutation)(nil).JournalRef() != "" {
		t.Fatal("nil Mutation should return empty JournalRef")
	}
	// Pre-flight rejects stale PreviousEvidence before running Apply.
	staleCalls := 0
	if _, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest:     intentDigest,
		Plan:             modPlan,
		Approval:         approval,
		PreviousEvidence: dRes.Evidence.Digest,
		EvidenceDir:      evDir,
		Apply:            func(context.Context, *Mutation) error { staleCalls++; return nil },
		Now:              func() time.Time { return now.Add(2 * time.Minute) },
	}); err == nil || !strings.Contains(err.Error(), "PreviousEvidence") || staleCalls != 0 {
		t.Fatalf("expected stale PreviousEvidence refusal before Apply, err=%v calls=%d", err, staleCalls)
	}
	chain, err := LoadEvidenceChain(evDir)
	if err != nil || len(chain) != 2 || chain[1].JournalRef != mutRef {
		t.Fatalf("reloaded chain mismatch: len=%d err=%v", len(chain), err)
	}
	// Corrupted store fails closed before running Apply.
	if err := os.WriteFile(filepath.Join(evDir, "stray.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	corruptCalls := 0
	if _, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest: intentDigest,
		Plan:         modPlan,
		Approval:     approval,
		EvidenceDir:  evDir,
		Apply:        func(context.Context, *Mutation) error { corruptCalls++; return nil },
		Now:          func() time.Time { return now.Add(2 * time.Minute) },
	}); err == nil || corruptCalls != 0 {
		t.Fatalf("expected corrupted store refusal before Apply, err=%v calls=%d", err, corruptCalls)
	}

	// 7. Live Precheck blocks Apply on changed UID/version, extra drift, or read error.
	boundReport := &ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items: []ThreeWayItem{{
			Key:             "NetworkPolicy/payments/diamondkube-deny",
			Status:          ThreeWayDriftDetected,
			Action:          "update",
			DesiredSHA256:   strings.Repeat("1", 64),
			AppliedSHA256:   strings.Repeat("2", 64),
			ObservedSHA256:  strings.Repeat("3", 64),
			ObservedUID:     "uid-1",
			ObservedVersion: "10",
		}},
	}
	boundPlan, err := BuildRemediationPlan(boundReport, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	boundAppr, err := NewPlanApproval(boundPlan, clusterID, "alice", []string{"payments"}, false, time.Hour, "bound", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPlanPreconditions(boundPlan, boundReport); err != nil {
		t.Fatalf("matching precheck failed: %v", err)
	}

	changedVersion := &ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items: []ThreeWayItem{{
			Key:             boundReport.Items[0].Key,
			Status:          ThreeWayDriftDetected,
			Action:          "update",
			DesiredSHA256:   boundReport.Items[0].DesiredSHA256,
			AppliedSHA256:   boundReport.Items[0].AppliedSHA256,
			ObservedSHA256:  boundReport.Items[0].ObservedSHA256,
			ObservedUID:     "uid-1",
			ObservedVersion: "11",
		}},
	}
	preCalls := 0
	preRes, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest: intentDigest,
		Plan:         boundPlan,
		Approval:     boundAppr,
		Precheck:     func(context.Context) (*ThreeWayReport, error) { return changedVersion, nil },
		Apply:        func(context.Context, *Mutation) error { preCalls++; return nil },
		Now:          func() time.Time { return now },
	})
	if err == nil || !strings.Contains(err.Error(), "observedVersion") || preCalls != 0 ||
		preRes.Executed || preRes.Evidence.MutationOutcome != "skipped" ||
		preRes.Evidence.Reconciliation != ThreeWayConflictDetected || preRes.Evidence.JournalRef == "" {
		t.Fatalf("expected precondition conflict refusal with journal ref, res=%+v err=%v calls=%d", preRes, err, preCalls)
	}

	extraDrift := &ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items: append(append([]ThreeWayItem{}, boundReport.Items...), ThreeWayItem{
			Key: "NetworkPolicy/orders/diamondkube-extra", Status: ThreeWayDriftDetected, Action: "create",
		}),
	}
	if err := VerifyPlanPreconditions(boundPlan, extraDrift); err == nil || !strings.Contains(err.Error(), "unreviewed") {
		t.Fatalf("expected unreviewed drift rejection, got %v", err)
	}

	readErrRes, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest: intentDigest,
		Plan:         boundPlan,
		Approval:     boundAppr,
		Precheck:     func(context.Context) (*ThreeWayReport, error) { return nil, errors.New("api down") },
		Apply:        func(context.Context, *Mutation) error { preCalls++; return nil },
		Now:          func() time.Time { return now },
	})
	if err == nil || !strings.Contains(err.Error(), "precondition read failed") || preCalls != 0 ||
		readErrRes.Evidence.Reconciliation != ThreeWayUnknownState || readErrRes.Evidence.MutationOutcome != "skipped" {
		t.Fatalf("expected precondition read error handling, res=%+v err=%v", readErrRes, err)
	}
}

func TestExecuteApprovedPlanQuorumAndExceptionBlocking(t *testing.T) {
	const clusterID = "uid-quorum"
	c := &Cluster{
		kube: (&leaseTestAPI{}).client(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: clusterID}},
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "payments"}},
		),
	}
	now := time.Date(2027, 1, 2, 14, 0, 0, 0, time.UTC)
	intentDigest := strings.Repeat("d", 64)
	report := &ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items:  []ThreeWayItem{{Key: "NetworkPolicy/payments/diamondkube-deny", Status: ThreeWayDriftDetected, Action: "update"}},
	}
	plan, err := BuildRemediationPlan(report, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	pubA, privA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB, privB, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	appA, err := NewPlanApproval(plan, clusterID, "alice", []string{"payments"}, false, time.Hour, "chg", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := appA.Sign(privA); err != nil {
		t.Fatal(err)
	}
	appB, err := NewPlanApproval(plan, clusterID, "bob", []string{"payments"}, false, time.Hour, "chg", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := appB.Sign(privB); err != nil {
		t.Fatal(err)
	}

	calls := 0
	// Missing second approver blocks before Apply.
	denied, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest: intentDigest,
		Plan:         plan,
		Approval:     appA,
		Policy:       AuthorizationPolicy{RequireSignature: true, MinApprovers: 2, TrustedApprovers: []ed25519.PublicKey{pubA, pubB}},
		Precheck:     func(context.Context) (*ThreeWayReport, error) { return report, nil },
		Apply:        func(context.Context, *Mutation) error { calls++; return nil },
		Now:          func() time.Time { return now },
	})
	if err == nil || !strings.Contains(err.Error(), "quorum not met") || denied.Executed || denied.Authorization.Allowed || calls != 0 {
		t.Fatalf("expected quorum denial before Apply: res=%+v err=%v calls=%d", denied, err, calls)
	}

	// Expired exception blocks execution even with valid 2-of-2 quorum, and is sealed in Evidence.
	past := now.Add(-time.Hour)
	expired := &SecurityException{
		APIVersion: SecurityExceptionAPIVersion,
		Kind:       SecurityExceptionKind,
		Metadata:   IntentMetadata{Name: "ex-old"},
		Spec: SecurityExceptionSpec{
			Workload: "payments/api", Control: "non-root", Justification: "legacy", Owner: "team",
			ExpiresAt: &past, ApprovalRequired: true, ApprovedBy: "lead",
		},
	}
	exBlocked, err := c.ExecuteApprovedPlan(t.Context(), ExecuteRequest{
		IntentDigest:   intentDigest,
		Plan:           plan,
		Approval:       appA,
		ExtraApprovals: []*PlanApproval{appB},
		Policy: AuthorizationPolicy{
			RequireSignature:       true,
			MinApprovers:           2,
			TrustedApprovers:       []ed25519.PublicKey{pubA, pubB},
			Exceptions:             []*SecurityException{expired},
			RequireValidExceptions: true,
		},
		Precheck: func(context.Context) (*ThreeWayReport, error) { return report, nil },
		Apply:    func(context.Context, *Mutation) error { calls++; return nil },
		Now:      func() time.Time { return now },
	})
	if err == nil || !strings.Contains(err.Error(), "ex-old") || exBlocked.Executed || exBlocked.Authorization.Allowed || calls != 0 || len(exBlocked.Evidence.Exceptions) != 1 {
		t.Fatalf("expected exception blocking with sealed evidence: res=%+v err=%v calls=%d", exBlocked, err, calls)
	}
}
