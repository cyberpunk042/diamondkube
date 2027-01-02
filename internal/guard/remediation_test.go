package guard

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBuildRemediationPlanRiskAndDecisions(t *testing.T) {
	t.Parallel()
	report := &ThreeWayReport{
		Status: ThreeWayUnknownState,
		Items: []ThreeWayItem{
			{Key: "NetworkPolicy/shop/diamondkube-sync", Status: ThreeWayConverged, Action: "none"},
			{Key: "ConfigMap/diamondkube/diamondkube-alerts-cfg", Status: ThreeWayDriftDetected, Action: "create", Reason: "missing"},
			{Key: "NetworkPolicy/shop/diamondkube-deny", Status: ThreeWayDriftDetected, Action: "update", Reason: "drifted"},
			{Key: "NetworkPolicy/orders/diamondkube-new", Status: ThreeWayDesiredChanged, Action: "create", Reason: "new"},
			{Key: "ValidatingPolicy/diamondkube-no-root", Status: ThreeWayDesiredChanged, Action: "update", Reason: "updated"},
			{Key: "NetworkPolicy/shop/diamondkube-conflict", Status: ThreeWayConflictDetected, Action: "review", Reason: "conflict"},
		},
	}

	// Controlled mode allows auto-eligible only for Low risk, and stops on Unknown.
	ctrl, err := BuildRemediationPlan(report, IntentRemediationControlled)
	if err != nil {
		t.Fatal(err)
	}
	if ctrl.OverallRisk != RiskUnknown || ctrl.Decision != DecisionStop {
		t.Fatalf("expected unknown/stop overall, got risk=%s decision=%s", ctrl.OverallRisk, ctrl.Decision)
	}
	if len(ctrl.Steps) != 5 {
		t.Fatalf("expected 5 non-converged steps, got %d", len(ctrl.Steps))
	}
	// Highest risk must be sorted first.
	if ctrl.Steps[0].Risk != RiskUnknown || ctrl.Steps[1].Risk != RiskCritical {
		t.Fatalf("unexpected step ordering: %+v", ctrl.Steps)
	}
	byKey := map[string]RemediationStep{}
	for _, s := range ctrl.Steps {
		byKey[s.Key] = s
	}
	for k, want := range map[string]string{
		"ConfigMap/diamondkube/diamondkube-alerts-cfg": RiskLow + ":" + DecisionAutoEligible,
		"NetworkPolicy/shop/diamondkube-deny":          RiskModerate + ":" + DecisionApprovalRequired,
		"NetworkPolicy/orders/diamondkube-new":         RiskHigh + ":" + DecisionApprovalRequired,
		"ValidatingPolicy/diamondkube-no-root":         RiskCritical + ":" + DecisionElevatedApproval,
		"NetworkPolicy/shop/diamondkube-conflict":      RiskUnknown + ":" + DecisionStop,
	} {
		got := byKey[k].Risk + ":" + byKey[k].Decision
		if got != want {
			t.Errorf("%s: got %q, want %q", k, got, want)
		}
	}

	// Observe mode must stop every actionable step.
	obs, err := BuildRemediationPlan(report, "")
	if err != nil {
		t.Fatal(err)
	}
	if obs.Mode != IntentRemediationObserve || obs.Decision != DecisionStop {
		t.Fatalf("unexpected observe plan: %+v", obs)
	}
	for _, s := range obs.Steps {
		if s.Decision != DecisionStop {
			t.Errorf("observe mode allowed %s: %s", s.Key, s.Decision)
		}
	}
	if obs.Digest == "" || obs.Digest == ctrl.Digest {
		t.Fatalf("expected distinct non-empty digests: obs=%q ctrl=%q", obs.Digest, ctrl.Digest)
	}
	if text := ctrl.Text(); !strings.Contains(text, RiskCritical) || !strings.Contains(text, DecisionAutoEligible) {
		t.Fatalf("unexpected text:\n%s", text)
	}

	// Approval-required mode prevents auto-eligible even on Low risk.
	lowOnly := &ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items:  []ThreeWayItem{{Key: "ConfigMap/diamondkube/diamondkube-alerts-cfg", Status: ThreeWayDriftDetected, Action: "create"}},
	}
	appr, err := BuildRemediationPlan(lowOnly, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	if appr.OverallRisk != RiskLow || appr.Decision != DecisionApprovalRequired {
		t.Fatalf("approval-required mode should require approval on low risk: %+v", appr)
	}

	// Empty / converged report produces DecisionNone.
	empty, err := BuildRemediationPlan(&ThreeWayReport{Status: ThreeWayConverged}, IntentRemediationControlled)
	if err != nil || empty.Decision != DecisionNone || len(empty.Steps) != 0 {
		t.Fatalf("unexpected empty plan: %+v err=%v", empty, err)
	}

	// Same input yields identical digest.
	again, err := BuildRemediationPlan(report, IntentRemediationControlled)
	if err != nil || again.Digest != ctrl.Digest {
		t.Fatalf("digest not deterministic: %s vs %s (err=%v)", again.Digest, ctrl.Digest, err)
	}

	if _, err := BuildRemediationPlan(nil, IntentRemediationObserve); err == nil {
		t.Fatal("expected nil report rejection")
	}
	if _, err := BuildRemediationPlan(&ThreeWayReport{Status: ThreeWayConverged}, "yolo"); err == nil {
		t.Fatal("expected invalid mode rejection")
	}

	// Changing any bound payload digest or live object identity/version MUST change Plan.Digest.
	baseItem := ThreeWayItem{
		Key:             "NetworkPolicy/shop/diamondkube-deny",
		Status:          ThreeWayDriftDetected,
		Action:          "update",
		DesiredSHA256:   strings.Repeat("1", 64),
		AppliedSHA256:   strings.Repeat("2", 64),
		ObservedSHA256:  strings.Repeat("3", 64),
		ObservedUID:     "uid-1",
		ObservedVersion: "10",
	}
	basePlan, err := BuildRemediationPlan(&ThreeWayReport{Status: ThreeWayDriftDetected, Items: []ThreeWayItem{baseItem}}, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	if s := basePlan.Steps[0]; s.DesiredSHA256 != baseItem.DesiredSHA256 || s.ObservedUID != "uid-1" || s.ObservedVersion != "10" {
		t.Fatalf("step did not preserve bound fields: %+v", s)
	}
	for _, mut := range []struct {
		name string
		edit func(*ThreeWayItem)
	}{
		{"desired digest", func(i *ThreeWayItem) { i.DesiredSHA256 = strings.Repeat("9", 64) }},
		{"applied digest", func(i *ThreeWayItem) { i.AppliedSHA256 = strings.Repeat("9", 64) }},
		{"observed digest", func(i *ThreeWayItem) { i.ObservedSHA256 = strings.Repeat("9", 64) }},
		{"observed UID", func(i *ThreeWayItem) { i.ObservedUID = "uid-2" }},
		{"observed version", func(i *ThreeWayItem) { i.ObservedVersion = "11" }},
		{"gitops owner", func(i *ThreeWayItem) { i.GitOpsOwner = "argocd" }},
	} {
		t.Run(mut.name, func(t *testing.T) {
			it := baseItem
			mut.edit(&it)
			p, err := BuildRemediationPlan(&ThreeWayReport{Status: ThreeWayDriftDetected, Items: []ThreeWayItem{it}}, IntentRemediationApprovalRequired)
			if err != nil {
				t.Fatal(err)
			}
			if p.Digest == basePlan.Digest {
				t.Fatalf("mutating %s did not change plan digest (%s)", mut.name, p.Digest)
			}
		})
	}

	// ParseRemediationPlan round-trips valid plans and rejects tampered digests or unknown fields.
	rawPlan, err := json.Marshal(basePlan)
	if err != nil {
		t.Fatal(err)
	}
	parsedPlan, err := ParseRemediationPlan(rawPlan)
	if err != nil || parsedPlan.Digest != basePlan.Digest {
		t.Fatalf("ParseRemediationPlan valid failed: %+v err=%v", parsedPlan, err)
	}
	tampered := *basePlan
	tampered.Mode = IntentRemediationObserve
	rawTampered, _ := json.Marshal(tampered)
	if _, err := ParseRemediationPlan(rawTampered); err == nil {
		t.Fatal("expected tampered plan digest rejection")
	}
	if _, err := ParseRemediationPlan([]byte(`{"extra":true,"digest":"` + basePlan.Digest + `"}`)); err == nil {
		t.Fatal("expected unknown field rejection")
	}

	// PermitsAction enforces exact key, action, and non-GitOps ownership.
	if err := basePlan.PermitsAction(baseItem.Key, "update"); err != nil {
		t.Fatalf("expected update permitted: %v", err)
	}
	if err := basePlan.PermitsAction(baseItem.Key, "delete"); err == nil {
		t.Fatal("expected mismatched action rejected")
	}
	if err := basePlan.PermitsAction("NetworkPolicy/other/x", "update"); err == nil {
		t.Fatal("expected unlisted key rejected")
	}
	gitOpsPlan, err := BuildRemediationPlan(&ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items:  []ThreeWayItem{{Key: baseItem.Key, Status: ThreeWayDesiredChanged, Action: "propose-git", GitOpsOwner: "argocd"}},
	}, IntentRemediationControlled)
	if err != nil {
		t.Fatal(err)
	}
	if err := gitOpsPlan.PermitsAction(baseItem.Key, "propose-git"); err == nil {
		t.Fatal("expected GitOps-owned step forbidden for direct execution")
	}
}
