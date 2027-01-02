package guard

import (
	"slices"
	"testing"
)

func TestBuildSecurityGraphAndBlastRadius(t *testing.T) {
	t.Parallel()
	paths := &Paths{
		Outside: []string{"shop/Deployment/web"},
		Found: []Path{{
			Prize: "data",
			Text:  "database access",
			Steps: []PathStep{
				{App: "shop/Deployment/web", How: "ingress"},
				{App: "shop/StatefulSet/db", How: "tcp/5432"},
			},
		}},
	}
	report := &ThreeWayReport{
		Status: ThreeWayConverged,
		Items: []ThreeWayItem{
			{Key: "NetworkPolicy/shop/diamondkube-deny", Status: ThreeWayConverged, Action: "none"},
			{Key: "ValidatingPolicy/diamondkube-no-root", Status: ThreeWayConverged, Action: "none"},
		},
	}
	posture := &EffectivePosture{
		LowestLevel: AssuranceVerified,
		Controls: []EffectiveControl{
			{Control: "network", Level: AssuranceVerified, Effective: true},
			{Control: "admission", Level: AssuranceVerified, Effective: true},
		},
	}
	g := BuildSecurityGraph(GraphInput{Paths: paths, Report: report, Posture: posture})
	if g.Summary.Workloads != 2 || g.Summary.Policies != 2 || g.Summary.Exposed != 1 || g.Summary.AttackPaths != 1 {
		t.Fatalf("unexpected graph summary: %+v", g.Summary)
	}
	radius := g.BlastRadius("exposure:internet")
	for _, want := range []string{"workload:shop/Deployment/web", "workload:shop/StatefulSet/db", "prize:data:database access"} {
		if !slices.Contains(radius, want) {
			t.Errorf("blast radius from internet missing %q: %v", want, radius)
		}
	}
	if empty := (*SecurityGraph)(nil).BlastRadius("x"); empty != nil {
		t.Fatalf("nil graph BlastRadius should be nil: %v", empty)
	}
}
