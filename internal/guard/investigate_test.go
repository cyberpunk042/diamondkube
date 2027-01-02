package guard

import (
	"strings"
	"testing"
)

func TestBuildInvestigationBrief(t *testing.T) {
	t.Parallel()
	graph := BuildSecurityGraph(GraphInput{
		Paths: &Paths{Outside: []string{"shop/Deployment/web"}},
		Vulns: &Vulnerabilities{
			Apps: []AppRisk{{
				Namespace: "shop", Kind: "Deployment", Name: "web",
				Images: []AppImage{{Image: "web:1", Holes: []Hole{{ID: "CVE-2026-9999", Name: "RCE"}}}},
			}},
		},
	})
	report := &ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items: []ThreeWayItem{
			{Key: "NetworkPolicy/shop/diamondkube-deny", Status: ThreeWayDriftDetected, Action: "update"},
			{Key: "ValidatingPolicy/ok", Status: ThreeWayConverged, Action: "none"},
		},
	}
	posture := &EffectivePosture{LowestLevel: AssuranceConfigured}
	exceptions := []ExceptionEvaluation{
		{Name: "old-ex", Status: ExceptionExpired, Usable: false, Findings: []string{"expired"}},
		{Name: "ok-ex", Status: ExceptionActive, Usable: true},
	}
	brief := BuildInvestigationBrief(graph, report, posture, exceptions)
	if len(brief.CriticalWorkloads) != 1 || brief.CriticalWorkloads[0] != "workload:shop/Deployment/web" {
		t.Fatalf("unexpected critical workloads: %v", brief.CriticalWorkloads)
	}
	if len(brief.Findings) != 4 || brief.Findings[0].Priority != 1 || brief.Findings[0].Category != "critical-workload" {
		t.Fatalf("unexpected findings: %+v", brief.Findings)
	}
	if !strings.Contains(brief.Text(), "untrusted cluster labels/names") {
		t.Errorf("missing untrusted-input note:\n%s", brief.Text())
	}

	empty := BuildInvestigationBrief(nil, nil, nil, nil)
	if len(empty.Unknowns) != 3 {
		t.Fatalf("expected 3 unknowns when all inputs nil: %+v", empty.Unknowns)
	}
}
