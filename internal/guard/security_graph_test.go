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

	// Enriched multi-domain graph resolves bare app names onto existing workload nodes.
	deep := BuildSecurityGraph(GraphInput{
		Paths: paths,
		Rights: []Rights{{
			Namespace: "shop",
			Account:   "web-sa",
			Apps:      []string{"web"},
			Dangerous: []string{"secrets:get"},
		}},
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
					Holes: []Hole{{ID: "CVE-2026-0001", Name: "RCE", Package: "openssl", Ransom: true}},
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
	if deep.Summary.Identities != 1 || deep.Summary.CloudRoles != 1 || deep.Summary.Vulnerabilities != 1 || deep.Summary.AIApps != 1 || deep.Summary.AILethalTrifecta != 1 {
		t.Fatalf("unexpected enriched summary: %+v", deep.Summary)
	}
	inc := deep.Incoming("prize:cloud:AWS:s3:*")
	if !slices.Contains(inc, "workload:shop/Deployment/web") || !slices.Contains(inc, "identity:shop/web-sa") {
		t.Fatalf("expected reverse reachability from cloud permission to web workload: %v", inc)
	}
	crit := deep.CriticalWorkloads()
	if !slices.Contains(crit, "workload:shop/Deployment/web") || !slices.Contains(crit, "workload:shop/Deployment/agent") {
		t.Fatalf("expected web and agent in CriticalWorkloads: %v", crit)
	}
}
