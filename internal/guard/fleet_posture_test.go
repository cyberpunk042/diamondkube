package guard

import (
	"strings"
	"testing"
	"time"
)

func TestAggregateFleetPosture(t *testing.T) {
	t.Parallel()
	intentD := strings.Repeat("a", 64)
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)

	okComp, err := EvaluateCompliancePack(BaselineCompliancePack(), &EffectivePosture{
		LowestLevel: AssuranceVerified,
		Controls: []EffectiveControl{
			{Control: "admission", Level: AssuranceVerified, Effective: true},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	weakComp, err := EvaluateCompliancePack(BaselineCompliancePack(), &EffectivePosture{
		LowestLevel: AssuranceConfigured,
		Controls: []EffectiveControl{
			{Control: "admission", Level: AssuranceConfigured, Effective: false},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	rep, err := AggregateFleetPosture([]FleetClusterSnapshot{
		{Context: "prod-1", Reconciliation: ThreeWayConverged, LowestLevel: AssuranceVerified, Compliance: okComp},
		{Context: "staging-1", Reconciliation: ThreeWayDriftDetected, DriftCount: 2, LowestLevel: AssuranceConfigured, Gaps: 1, Compliance: weakComp},
		{Context: "dead-1", Problem: "connection refused"},
	}, intentD, now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Total != 3 || rep.Reachable != 2 || rep.Unreachable != 1 || rep.Converged != 1 || rep.Drifted != 1 {
		t.Fatalf("unexpected counts: %+v", rep)
	}
	if rep.LowestLevel != AssuranceConfigured || len(rep.Weakest) != 1 || rep.Weakest[0] != "staging-1" {
		t.Fatalf("unexpected weakest summary: lowest=%q weakest=%v", rep.LowestLevel, rep.Weakest)
	}
	if rep.Disclaimer == "" || !strings.Contains(rep.Text(), "not a certification") {
		t.Fatalf("expected non-certification disclaimer in report:\n%s", rep.Text())
	}
	foundAdm := false
	for _, c := range rep.Controls {
		if c.ID == "DK-ADM-1" {
			foundAdm = true
			if c.Counts[ComplianceVerified] != 1 || c.Counts[CompliancePartial] != 1 {
				t.Fatalf("unexpected aggregated DK-ADM-1 counts: %+v", c.Counts)
			}
		}
	}
	if !foundAdm {
		t.Fatalf("expected aggregated DK-ADM-1 control in %+v", rep.Controls)
	}

	// All-unreachable fleet stays unknown.
	down, err := AggregateFleetPosture([]FleetClusterSnapshot{{Context: "x", Problem: "timeout"}}, "", now)
	if err != nil || down.LowestLevel != AssuranceUnknown || down.Reachable != 0 || down.Unreachable != 1 {
		t.Fatalf("unexpected all-down posture: %+v err=%v", down, err)
	}

	// Invalid intent digest rejected.
	if _, err := AggregateFleetPosture(nil, "bad", now); err == nil {
		t.Fatal("expected invalid intentDigest error")
	}
}
