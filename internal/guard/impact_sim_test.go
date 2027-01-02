package guard

import (
	"slices"
	"strings"
	"testing"
)

func TestSimulatePlanImpact(t *testing.T) {
	t.Parallel()
	graph := BuildSecurityGraph(GraphInput{
		Paths: &Paths{Outside: []string{"shop/Deployment/web"}},
		Cloud: &Cloud{
			Name: "AWS",
			Access: []CloudAccess{{
				Cloud:     "AWS",
				Namespace: "shop",
				Account:   "web-sa",
				Apps:      []string{"web"},
				Way:       "IRSA",
				Identity:  "arn:aws:iam::123:role/web",
				Dangerous: []string{"s3:*"},
			}},
		},
		Vulns: &Vulnerabilities{
			Apps: []AppRisk{{
				Namespace: "shop",
				Kind:      "Deployment",
				Name:      "web",
				Images: []AppImage{{
					Image: "shop/web:1",
					Holes: []Hole{{ID: "CVE-2026-0001", Name: "RCE"}},
				}},
			}},
		},
		AI: &AI{
			Apps: []AIApp{{
				Namespace: "shop",
				Kind:      "Deployment",
				Name:      "agent",
				Role:      "Agent",
				Three:     true,
			}},
		},
	})
	plan := &RemediationPlan{
		Steps: []RemediationStep{
			{Key: "NetworkPolicy/shop/diamondkube-deny", Action: "delete"},
			{Key: "ValidatingPolicy/diamondkube-no-root", Action: "update"},
		},
	}
	sim := SimulatePlanImpact(plan, graph)
	if sim.TotalWorkloads != 2 || sim.ExposedWorkloads != 1 || sim.VulnerableWorkloads != 1 || sim.CloudIdentities != 1 || sim.AILethalWorkloads != 1 {
		t.Fatalf("unexpected simulation summary: %+v", sim)
	}
	if !slices.Contains(sim.Effects[0].RiskNotes, "deleting policy may expose internet-reachable workloads") {
		t.Errorf("expected delete exposure warning: %+v", sim.Effects[0].RiskNotes)
	}
	if !slices.Contains(sim.Effects[1].RiskNotes, "cluster-wide policy change affects all namespaces") {
		t.Errorf("expected cluster-wide warning: %+v", sim.Effects[1].RiskNotes)
	}
	if !strings.Contains(sim.Text(), "decision support only") {
		t.Errorf("missing disclaimer in simulation text:\n%s", sim.Text())
	}

	// Nil graph reports explicit unknown effect instead of silently returning zero impact.
	missing := SimulatePlanImpact(plan, nil)
	if len(missing.UnknownEffects) == 0 {
		t.Fatal("expected unknown effect when graph is nil")
	}
}
