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
