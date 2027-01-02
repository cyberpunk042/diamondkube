package guard

import (
	"slices"
	"strings"
	"time"
)

// ProviderAdapter describes one security enforcement provider supported by DiamondKube's
// control plane without rewriting provider-specific policy compilers.
type ProviderAdapter struct {
	Name      string
	Domain    string
	Available func(IntentCapabilities) bool
}

// ProviderStatus reports discovery, configuration, and effective assurance for one provider.
type ProviderStatus struct {
	Name       string `json:"name"`
	Domain     string `json:"domain"`
	Available  bool   `json:"available"`
	Configured bool   `json:"configured"`
	Level      string `json:"level"`
	Effective  bool   `json:"effective"`
	Reason     string `json:"reason"`
}

// DefaultProviders returns the ordered registry of supported security providers across
// admission, network, identity, runtime, and supply-chain domains.
func DefaultProviders() []ProviderAdapter {
	return []ProviderAdapter{
		{Name: "kyverno", Domain: "admission", Available: func(IntentCapabilities) bool { return true }},
		{Name: "kubernetes-networkpolicy", Domain: "network", Available: func(c IntentCapabilities) bool { return c.Network != "" }},
		{Name: "calico", Domain: "network", Available: func(c IntentCapabilities) bool { return c.Network == "calico" }},
		{Name: "cilium", Domain: "network", Available: func(c IntentCapabilities) bool { return c.Network == "cilium" }},
		{Name: "istio", Domain: "identity", Available: func(c IntentCapabilities) bool { return c.Mesh == "istio" }},
		{Name: "linkerd", Domain: "identity", Available: func(c IntentCapabilities) bool { return c.Mesh == "linkerd" }},
		{Name: "kubearmor", Domain: "runtime", Available: func(c IntentCapabilities) bool { return strings.EqualFold(c.Runtime, "kubearmor") }},
		{Name: "tetragon", Domain: "runtime", Available: func(c IntentCapabilities) bool { return strings.EqualFold(c.Runtime, "tetragon") }},
		{Name: "trivy", Domain: "supplyChain", Available: func(c IntentCapabilities) bool { return strings.EqualFold(c.Scanner, "trivy") }},
	}
}

// EvaluateProviders summarizes availability and effective protection across all registered
// providers by reusing CollectControlEvidence and EvaluateEffectiveSecurity.
func EvaluateProviders(caps IntentCapabilities, report *ThreeWayReport, ready map[string]bool, proofs []Proof, proofAt *time.Time, now time.Time) []ProviderStatus {
	collected := CollectControlEvidence(EvidenceSnapshot{
		Report:        report,
		ProviderReady: ready,
		Proofs:        proofs,
		ProofAt:       proofAt,
	})
	posture := EvaluateEffectiveSecurity(collected, now)
	byDomain := make(map[string]EffectiveControl, len(posture.Controls))
	for _, ctrl := range posture.Controls {
		byDomain[ctrl.Control] = ctrl
	}
	confByDomain := make(map[string]bool, len(collected))
	for _, ev := range collected {
		confByDomain[ev.Control] = ev.Configured
	}
	providers := DefaultProviders()
	out := make([]ProviderStatus, 0, len(providers))
	for _, p := range providers {
		avail := p.Available != nil && p.Available(caps)
		status := ProviderStatus{
			Name:      p.Name,
			Domain:    p.Domain,
			Available: avail,
			Level:     AssuranceUnknown,
			Reason:    "provider not detected in cluster capabilities",
		}
		if avail {
			if ctrl, ok := byDomain[p.Domain]; ok {
				status.Configured = confByDomain[p.Domain]
				status.Level = ctrl.Level
				status.Effective = ctrl.Effective
				status.Reason = ctrl.Reason
			} else {
				status.Reason = "provider detected, no control evidence collected"
			}
		}
		out = append(out, status)
	}
	slices.SortFunc(out, func(a, b ProviderStatus) int {
		if c := strings.Compare(a.Domain, b.Domain); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}
