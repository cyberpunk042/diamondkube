package guard

import (
	"testing"
	"time"
)

func TestEvaluateProviders(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 20, 0, 0, 0, time.UTC)
	caps := IntentCapabilities{
		Network: "cilium",
		Mesh:    "istio",
		Runtime: "Tetragon",
		Scanner: "Trivy",
	}
	report := &ThreeWayReport{
		Status: ThreeWayConverged,
		Items: []ThreeWayItem{
			{Key: "ValidatingPolicy/diamondkube-no-root", Status: ThreeWayConverged, Action: "none"},
			{Key: "CiliumNetworkPolicy/shop/diamondkube-deny", Status: ThreeWayConverged, Action: "none"},
			{Key: "AuthorizationPolicy/shop/diamondkube-mesh", Status: ThreeWayConverged, Action: "none"},
		},
	}
	proofs := []Proof{
		{Rule: "no-root", Name: "run as root", Outcome: "blocked"},
		{Name: "network ingress blocked", Outcome: "blocked"},
	}
	statuses := EvaluateProviders(caps, report, map[string]bool{
		"admission": true,
		"network":   true,
	}, proofs, &now, now)
	byName := map[string]ProviderStatus{}
	for _, s := range statuses {
		byName[s.Name] = s
	}
	if len(byName) != len(DefaultProviders()) {
		t.Fatalf("expected %d providers, got %d", len(DefaultProviders()), len(byName))
	}
	if s := byName["kyverno"]; !s.Available || !s.Configured || s.Level != AssuranceVerified || !s.Effective {
		t.Errorf("unexpected kyverno status: %+v", s)
	}
	if s := byName["cilium"]; !s.Available || !s.Configured || s.Level != AssuranceVerified {
		t.Errorf("unexpected cilium status: %+v", s)
	}
	if s := byName["calico"]; s.Available || s.Level != AssuranceUnknown {
		t.Errorf("calico should be unavailable: %+v", s)
	}
	if s := byName["istio"]; !s.Available || !s.Configured || s.Level != AssuranceConfigured {
		t.Errorf("istio without readiness should stay configured: %+v", s)
	}
	if s := byName["linkerd"]; s.Available {
		t.Errorf("linkerd should be unavailable: %+v", s)
	}
	if s := byName["tetragon"]; !s.Available || s.Configured || s.Level != AssuranceUnknown {
		t.Errorf("tetragon with no policies should be unknown: %+v", s)
	}
	if s := byName["kubearmor"]; s.Available {
		t.Errorf("kubearmor should be unavailable: %+v", s)
	}
	if s := byName["trivy"]; !s.Available {
		t.Errorf("trivy should be available: %+v", s)
	}
}
