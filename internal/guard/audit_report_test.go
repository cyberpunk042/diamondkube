package guard

import (
	"strings"
	"testing"
	"time"
)

func TestBuildAuditReport(t *testing.T) {
	t.Parallel()
	t0 := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	d1 := strings.Repeat("1", 64)
	d2 := strings.Repeat("2", 64)
	d3 := strings.Repeat("3", 64)

	rollout, err := NewRolloutState(d1, []RolloutTarget{
		{Cluster: "dev-1", Stage: RolloutDev, Status: TargetSucceeded, Verified: true},
	}, t0.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	comp, err := EvaluateCompliancePack(BaselineCompliancePack(), nil)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := BuildAuditReport(AuditReportInput{
		Cluster:      "prod-1",
		IntentDigest: d1,
		GeneratedAt:  t0.Add(4 * time.Minute),
		Revisions: []RevisionSummary{
			{Seq: 1, At: t0, Digest: d1, Policies: 5, Note: "initial"},
		},
		Evidence: []*EvidenceBundle{
			{Digest: d2, At: t0.Add(2 * time.Minute), Reconciliation: ThreeWayConverged, VerificationLevel: AssuranceVerified, MutationOutcome: "completed"},
		},
		Provenance: []*ProvenanceRecord{
			{Seq: 1, At: t0.Add(time.Minute), Digest: d3, VerificationLevel: AssuranceVerified, Approver: "alice", JournalRef: "kube-system/j1"},
		},
		Rollout:    rollout,
		Compliance: comp,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.EvidenceValid || !rep.ProvenanceValid || rep.RolloutStatus != "complete" {
		t.Fatalf("unexpected audit flags: %+v", rep)
	}
	if len(rep.Timeline) != 4 {
		t.Fatalf("expected 4 timeline entries, got %d", len(rep.Timeline))
	}
	wantOrder := []string{"revision", "provenance", "evidence", "rollout"}
	for i, want := range wantOrder {
		if rep.Timeline[i].Kind != want {
			t.Errorf("timeline[%d]: got %q, want %q", i, rep.Timeline[i].Kind, want)
		}
	}
	for _, s := range []string{rep.Text(), rep.Markdown()} {
		if !strings.Contains(s, "not a certification") || !strings.Contains(s, "alice") {
			t.Errorf("audit output missing expected details:\n%s", s)
		}
	}

	// Chain errors are surfaced explicitly with valid=false.
	bad, err := BuildAuditReport(AuditReportInput{
		EvidenceErr:   "corrupted bundle",
		ProvenanceErr: "missing seq 2",
	})
	if err != nil || bad.EvidenceValid || bad.ProvenanceValid {
		t.Fatalf("expected invalid chain flags: %+v err=%v", bad, err)
	}
}
