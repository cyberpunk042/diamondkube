package guard

import (
	"strings"
	"testing"
	"time"
)

func TestEvidenceBundleSealChainAndVerify(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 19, 30, 0, 0, time.UTC)
	intentD := strings.Repeat("1", 64)
	planD := strings.Repeat("2", 64)
	apprD := strings.Repeat("3", 64)

	first, err := SealEvidence(EvidenceBundle{
		Cluster:           "cluster-prod",
		At:                now,
		IntentDigest:      intentD,
		Reconciliation:    ThreeWayDriftDetected,
		PlanDigest:        planD,
		ApprovalDigest:    apprD,
		MutationOutcome:   "completed",
		JournalRef:        "holder-1/uid-1",
		VerificationLevel: AssuranceVerified,
		Exceptions:        []ExceptionEvaluation{{Name: "legacy-non-root", Status: ExceptionActive, Usable: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := first.Verify(); err != nil {
		t.Fatalf("first bundle failed verify: %v", err)
	}

	second, err := SealEvidence(EvidenceBundle{
		Cluster:           "cluster-prod",
		At:                now.Add(time.Minute),
		PreviousDigest:    first.Digest,
		IntentDigest:      intentD,
		Reconciliation:    ThreeWayConverged,
		MutationOutcome:   "skipped",
		VerificationLevel: AssuranceVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	if second.PreviousDigest != first.Digest || second.Digest == first.Digest {
		t.Fatalf("unexpected chain link: first=%+v second=%+v", first, second)
	}
	if err := second.Verify(); err != nil {
		t.Fatalf("second bundle failed verify: %v", err)
	}

	// Tampering any field must fail Verify.
	tampered := *first
	tampered.VerificationLevel = AssuranceObserved
	if err := tampered.Verify(); err == nil || !strings.Contains(err.Error(), "digest") {
		t.Fatalf("tampered bundle passed verify: %v", err)
	}

	// Invalid fields fail SealEvidence.
	for _, tc := range []struct {
		name string
		in   EvidenceBundle
		want string
	}{
		{"missing cluster", EvidenceBundle{IntentDigest: intentD, Reconciliation: ThreeWayConverged, VerificationLevel: AssuranceVerified}, "cluster"},
		{"bad intent digest", EvidenceBundle{Cluster: "c", IntentDigest: "bad", Reconciliation: ThreeWayConverged, VerificationLevel: AssuranceVerified}, "intent SHA-256"},
		{"bad plan digest", EvidenceBundle{Cluster: "c", IntentDigest: intentD, PlanDigest: "bad", Reconciliation: ThreeWayConverged, VerificationLevel: AssuranceVerified}, "planDigest"},
		{"bad reconciliation", EvidenceBundle{Cluster: "c", IntentDigest: intentD, Reconciliation: "maybe", VerificationLevel: AssuranceVerified}, "reconciliation"},
		{"bad outcome", EvidenceBundle{Cluster: "c", IntentDigest: intentD, Reconciliation: ThreeWayConverged, MutationOutcome: "ok", VerificationLevel: AssuranceVerified}, "mutation outcome"},
		{"bad level", EvidenceBundle{Cluster: "c", IntentDigest: intentD, Reconciliation: ThreeWayConverged, VerificationLevel: "perfect"}, "verification level"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := SealEvidence(tc.in); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
	var nilBundle *EvidenceBundle
	if err := nilBundle.Verify(); err == nil {
		t.Fatal("expected nil bundle rejection")
	}
}
