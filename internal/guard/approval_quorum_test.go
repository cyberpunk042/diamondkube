package guard

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"
)

func TestAuthorizeRemediationQuorumAndExceptions(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	plan, err := BuildRemediationPlan(&ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items:  []ThreeWayItem{{Key: "ValidatingPolicy/diamondkube-no-root", Status: ThreeWayDriftDetected, Action: "update"}},
	}, IntentRemediationApprovalRequired)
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

	appAlice, err := NewPlanApproval(plan, "prod-1", "alice", nil, true, time.Hour, "chg-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := appAlice.Sign(privA); err != nil {
		t.Fatal(err)
	}
	// Second approval with different name but SAME signing key must NOT satisfy quorum.
	appBobSameKey, err := NewPlanApproval(plan, "prod-1", "bob", nil, true, time.Hour, "chg-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := appBobSameKey.Sign(privA); err != nil {
		t.Fatal(err)
	}
	// Valid second approver with distinct key.
	appBob, err := NewPlanApproval(plan, "prod-1", "bob", nil, true, time.Hour, "chg-1", now)
	if err != nil {
		t.Fatal(err)
	}
	if err := appBob.Sign(privB); err != nil {
		t.Fatal(err)
	}

	policy := AuthorizationPolicy{
		RequireSignature: true,
		MinApprovers:     2,
		TrustedApprovers: []ed25519.PublicKey{pubA, pubB},
	}

	// Single-approval helper must refuse when MinApprovers > 1.
	single, err := AuthorizeRemediation(plan, "prod-1", appAlice, now.Add(time.Minute), policy)
	if err != nil || single.Allowed || !strings.Contains(single.Reason, "AuthorizeRemediationWithQuorum") {
		t.Fatalf("expected single authorize refusal under quorum policy: %+v err=%v", single, err)
	}

	// Duplicate signer key must NOT satisfy quorum.
	dupKey, err := AuthorizeRemediationWithQuorum(plan, "prod-1", []*PlanApproval{appAlice, appBobSameKey}, now.Add(time.Minute), policy)
	if err != nil || dupKey.Allowed {
		t.Fatalf("duplicate signing key must not satisfy quorum: %+v err=%v", dupKey, err)
	}

	// Distinct approvers with distinct trusted keys succeed.
	ok, err := AuthorizeRemediationWithQuorum(plan, "prod-1", []*PlanApproval{appAlice, appBob}, now.Add(time.Minute), policy)
	if err != nil || !ok.Allowed || len(ok.Approvers) != 2 || len(ok.ApprovalDigests) != 2 {
		t.Fatalf("expected valid 2-of-2 quorum: %+v err=%v", ok, err)
	}

	// Expired managed exception blocks execution when RequireValidExceptions is true.
	past := now.Add(-time.Hour)
	expired := &SecurityException{
		APIVersion: SecurityExceptionAPIVersion,
		Kind:       SecurityExceptionKind,
		Metadata:   IntentMetadata{Name: "legacy-ex"},
		Spec: SecurityExceptionSpec{
			Workload:         "payments/api",
			Control:          "non-root",
			Justification:    "legacy binary",
			Owner:            "payments",
			ExpiresAt:        &past,
			ApprovalRequired: true,
			ApprovedBy:       "lead",
		},
	}
	policy.Exceptions = []*SecurityException{expired}
	policy.RequireValidExceptions = true
	blocked, err := AuthorizeRemediationWithQuorum(plan, "prod-1", []*PlanApproval{appAlice, appBob}, now.Add(time.Minute), policy)
	if err != nil || blocked.Allowed || !strings.Contains(blocked.Reason, "legacy-ex") || len(blocked.Exceptions) != 1 {
		t.Fatalf("expected expired exception to block authorization: %+v err=%v", blocked, err)
	}
}
