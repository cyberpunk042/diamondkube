package guard

import (
	"strings"
	"testing"
	"time"
)

func TestEvaluateEffectiveSecurity(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 19, 0, 0, 0, time.UTC)
	ready := true
	notReady := false
	fresh := now.Add(-time.Hour)
	stale := now.Add(-48 * time.Hour)

	posture := EvaluateEffectiveSecurity([]ControlEvidence{
		{Control: "admission", Configured: true, ProviderReady: &ready, ProofOutcome: "blocked", ProofAt: &fresh},
		{Control: "network", Configured: true, ProviderReady: &ready, Observed: true, ProofOutcome: "blocked", ProofAt: &stale},
		{Control: "runtime", Configured: true, ProviderReady: &ready},
		{Control: "identity", Configured: true}, // unknown provider readiness
		{Control: "supply-chain", Configured: true, ProviderReady: &notReady},
		{Control: "egress", Configured: true, ProviderReady: &ready, ProofOutcome: "allowed", ProofAt: &fresh},
		{Control: "audit", Configured: false},
	}, now)

	if posture.LowestLevel != AssuranceUnknown {
		t.Fatalf("lowest level = %q, want unknown", posture.LowestLevel)
	}
	byCtrl := map[string]EffectiveControl{}
	for _, c := range posture.Controls {
		byCtrl[c.Control] = c
	}
	want := map[string]struct {
		level     string
		effective bool
	}{
		"admission":    {AssuranceVerified, true},
		"network":      {AssuranceObserved, true},
		"runtime":      {AssuranceOperational, true},
		"identity":     {AssuranceConfigured, false},
		"supply-chain": {AssuranceUnknown, false},
		"egress":       {AssuranceUnknown, false},
		"audit":        {AssuranceUnknown, false},
	}
	for name, w := range want {
		got := byCtrl[name]
		if got.Level != w.level || got.Effective != w.effective {
			t.Errorf("%s: got %+v, want level=%s effective=%v", name, got, w.level, w.effective)
		}
	}
	if !strings.Contains(byCtrl["network"].Reason, "stale") {
		t.Errorf("expected stale proof note on network: %+v", byCtrl["network"])
	}
	if text := posture.Text(); !strings.Contains(text, AssuranceVerified) || !strings.Contains(text, AssuranceConfigured) {
		t.Fatalf("unexpected text:\n%s", text)
	}

	// Empty evidence is unknown, never safe.
	if empty := EvaluateEffectiveSecurity(nil, now); empty.LowestLevel != AssuranceUnknown {
		t.Fatalf("empty evidence = %+v, want unknown", empty)
	}
	// All verified yields lowest=verified.
	allV := EvaluateEffectiveSecurity([]ControlEvidence{
		{Control: "a", Configured: true, ProviderReady: &ready, ProofOutcome: "blocked", ProofAt: &fresh},
		{Control: "b", Configured: true, ProviderReady: &ready, ProofOutcome: "blocked", ProofAt: &fresh},
	}, now)
	if allV.LowestLevel != AssuranceVerified || allV.Counts[AssuranceVerified] != 2 {
		t.Fatalf("expected all verified, got %+v", allV)
	}
}

func TestCollectControlEvidence(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 19, 30, 0, 0, time.UTC)
	report := &ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items: []ThreeWayItem{
			{Key: "ValidatingPolicy/diamondkube-no-root", Status: ThreeWayConverged, Action: "none"},
			{Key: "NetworkPolicy/shop/diamondkube-deny", Status: ThreeWayConverged, Action: "none"},
			{Key: "AuthorizationPolicy/shop/diamondkube-mesh", Status: ThreeWayDriftDetected, Action: "update"},
			{Key: "KubeArmorPolicy/shop/diamondkube-run", Status: ThreeWayDriftDetected, Action: "create"},
			{Key: "ImageValidatingPolicy/diamondkube-sign", Status: ThreeWayConverged, Action: "none"},
			{Key: "ConfigMap/diamondkube/diamondkube-notes", Status: ThreeWayConverged, Action: "none"},
		},
	}
	proofs := []Proof{
		{Rule: "no-root", Name: "run as root", Outcome: "blocked"},
		{Name: "network ingress blocked", Outcome: "blocked"},
		{Name: "mesh unauthorized caller", Outcome: "allowed"},
		{Rule: "check-image", Name: "unsigned image", Outcome: "reported"},
		{Name: "unrelated test", Outcome: "allowed"},
	}
	collected := CollectControlEvidence(EvidenceSnapshot{
		Report:        report,
		ProviderReady: map[string]bool{"admission": true, "network": true, "identity": true, "supplyChain": true},
		Proofs:        proofs,
		ProofAt:       &now,
	})
	posture := EvaluateEffectiveSecurity(collected, now)
	byCtrl := map[string]EffectiveControl{}
	for _, c := range posture.Controls {
		byCtrl[c.Control] = c
	}
	if byCtrl["admission"].Level != AssuranceVerified {
		t.Errorf("admission: got %+v, want verified", byCtrl["admission"])
	}
	if byCtrl["network"].Level != AssuranceVerified {
		t.Errorf("network: got %+v, want verified", byCtrl["network"])
	}
	if byCtrl["identity"].Level != AssuranceUnknown {
		t.Errorf("identity (allowed proof): got %+v, want unknown", byCtrl["identity"])
	}
	if byCtrl["runtime"].Level != AssuranceUnknown {
		t.Errorf("runtime (missing create): got %+v, want unknown", byCtrl["runtime"])
	}
	if byCtrl["supplyChain"].Level != AssuranceObserved {
		t.Errorf("supplyChain (reported proof, converged): got %+v, want observed", byCtrl["supplyChain"])
	}
	if len(byCtrl) != 5 {
		t.Fatalf("expected 5 control domains, got %+v", byCtrl)
	}
	// Unknown provider readiness must stay configured, never operational.
	noReady := EvaluateEffectiveSecurity(CollectControlEvidence(EvidenceSnapshot{
		Report: &ThreeWayReport{Items: []ThreeWayItem{{Key: "ValidatingPolicy/x", Status: ThreeWayConverged}}},
	}), now)
	if noReady.LowestLevel != AssuranceConfigured {
		t.Fatalf("unknown readiness should stay configured, got %+v", noReady)
	}
}
