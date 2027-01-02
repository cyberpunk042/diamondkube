package guard

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Assurance tiers distinguishing configured rules from independently verified protection.
const (
	AssuranceUnknown     = "unknown"
	AssuranceConfigured  = "configured"
	AssuranceOperational = "operational"
	AssuranceObserved    = "observed"
	AssuranceVerified    = "verified"

	defaultMaxProofAge = 24 * time.Hour
)

// ControlEvidence holds the observed configuration, provider health, runtime observation and
// attack-proof evidence for one security control.
type ControlEvidence struct {
	Control       string        `json:"control"`
	Configured    bool          `json:"configured"`
	ProviderReady *bool         `json:"providerReady,omitempty"` // nil means unknown
	Observed      bool          `json:"observed,omitempty"`
	ProofOutcome  string        `json:"proofOutcome,omitempty"` // blocked, allowed, reported, invalid, or not-tested
	ProofAt       *time.Time    `json:"proofAt,omitempty"`
	MaxProofAge   time.Duration `json:"maxProofAge,omitempty"`
}

// EffectiveControl reports the earned assurance level for one security control.
type EffectiveControl struct {
	Control   string `json:"control"`
	Level     string `json:"level"`
	Effective bool   `json:"effective"`
	Reason    string `json:"reason"`
}

// EffectivePosture summarizes effective protection across a set of security controls.
type EffectivePosture struct {
	Controls    []EffectiveControl `json:"controls"`
	LowestLevel string             `json:"lowestLevel"`
	Counts      map[string]int     `json:"counts"`
}

// Text formats the effective security posture for terminal output.
func (p *EffectivePosture) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Effective security posture: lowest=%s (%d controls).\n", p.LowestLevel, len(p.Controls))
	for _, c := range p.Controls {
		fmt.Fprintf(&b, "  %-14s %-12s %s\n", c.Control, c.Level, c.Reason)
	}
	return b.String()
}

// assuranceRank orders assurance tiers from weakest to strongest.
func assuranceRank(level string) int {
	switch level {
	case AssuranceUnknown:
		return 0
	case AssuranceConfigured:
		return 1
	case AssuranceOperational:
		return 2
	case AssuranceObserved:
		return 3
	case AssuranceVerified:
		return 4
	default:
		return 0
	}
}

// evaluateControl derives the single highest assurance tier supported by ev at now.
func evaluateControl(ev ControlEvidence, now time.Time) EffectiveControl {
	out := EffectiveControl{Control: ev.Control}
	switch {
	case ev.ProofOutcome == "allowed":
		out.Level, out.Reason = AssuranceUnknown, "live proof allowed the disallowed action"
	case !ev.Configured:
		out.Level, out.Reason = AssuranceUnknown, "control is not configured"
	case ev.ProviderReady != nil && !*ev.ProviderReady:
		out.Level, out.Reason = AssuranceUnknown, "enforcing provider is not ready"
	case ev.ProviderReady == nil:
		out.Level, out.Reason = AssuranceConfigured, "policy is configured, but provider readiness is unknown"
	default:
		maxAge := ev.MaxProofAge
		if maxAge <= 0 {
			maxAge = defaultMaxProofAge
		}
		proofFresh := ev.ProofAt != nil && !ev.ProofAt.After(now) && now.Sub(*ev.ProofAt) <= maxAge
		switch {
		case ev.ProofOutcome == "blocked" && proofFresh:
			out.Level, out.Effective, out.Reason = AssuranceVerified, true, "independent proof blocked the disallowed action"
		case ev.Observed:
			out.Level, out.Effective, out.Reason = AssuranceObserved, true, "provider is ready and enforcement behavior was observed"
			if ev.ProofOutcome == "blocked" && !proofFresh {
				out.Reason = "provider is ready and observed; last proof is missing or stale"
			}
		default:
			out.Level, out.Effective, out.Reason = AssuranceOperational, true, "provider is ready and enforcing the configured policy"
			if ev.ProofOutcome == "blocked" && !proofFresh {
				out.Reason = "provider is ready; last proof is missing or stale"
			}
		}
	}
	return out
}

// EvidenceSnapshot supplies real reconciliation, readiness and proof observations
// for conversion into ControlEvidence records.
type EvidenceSnapshot struct {
	Report        *ThreeWayReport
	ProviderReady map[string]bool
	Proofs        []Proof
	ProofAt       *time.Time
}

// domainForPolicyKey maps a Kubernetes resource kind prefix to one of the five control domains.
func domainForPolicyKey(k string) string {
	switch kindOfKey(k) {
	case "ValidatingPolicy", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding", "MutatingAdmissionPolicy", "GeneratingPolicy":
		return "admission"
	case "ImageValidatingPolicy":
		return "supplyChain"
	case "NetworkPolicy", "CiliumNetworkPolicy", "CiliumClusterwideNetworkPolicy", "GlobalNetworkPolicy", "StagedGlobalNetworkPolicy", "StagedKubernetesNetworkPolicy":
		return "network"
	case "AuthorizationPolicy", "PeerAuthentication", "Server", "MeshTLSAuthentication":
		return "identity"
	case "KubeArmorPolicy", "KubeArmorClusterPolicy", "TracingPolicy", "TracingPolicyNamespaced":
		return "runtime"
	default:
		return ""
	}
}

// domainForProof maps a live Proof result to its control domain, or "" if unrecognized.
func domainForProof(p Proof) string {
	name := strings.ToLower(p.Name)
	rule := strings.ToLower(p.Rule)
	if rule != "" {
		if strings.Contains(rule, "image") || strings.Contains(name, "unsigned") || strings.Contains(name, "image") {
			return "supplyChain"
		}
		return "admission"
	}
	switch {
	case strings.Contains(name, "mesh") || strings.Contains(name, "istio") || strings.Contains(name, "linkerd") || strings.Contains(name, "mtls") || strings.Contains(name, "identity"):
		return "identity"
	case strings.Contains(name, "runtime") || strings.Contains(name, "kubearmor") || strings.Contains(name, "tetragon"):
		return "runtime"
	case strings.Contains(name, "image") || strings.Contains(name, "unsigned") || strings.Contains(name, "signature") || strings.Contains(name, "sign"):
		return "supplyChain"
	case strings.Contains(name, "network") || strings.Contains(name, "egress") || strings.Contains(name, "ingress") || strings.Contains(name, "namespace") || strings.Contains(name, "reach") || strings.Contains(name, "port"):
		return "network"
	default:
		return ""
	}
}

// CollectControlEvidence deterministically derives ControlEvidence per observed control domain
// from a ThreeWayReport, optional provider readiness map, and live Proof outcomes.
// Unknown readiness stays nil (configured), and any allowed proof forces unknown.
func CollectControlEvidence(in EvidenceSnapshot) []ControlEvidence {
	type agg struct {
		configured bool
		allConv    bool
		sawItem    bool
		proofs     []string
	}
	domains := map[string]*agg{}
	get := func(d string) *agg {
		if domains[d] == nil {
			domains[d] = &agg{allConv: true}
		}
		return domains[d]
	}
	if in.Report != nil {
		for _, it := range in.Report.Items {
			d := domainForPolicyKey(it.Key)
			if d == "" {
				continue
			}
			a := get(d)
			a.sawItem = true
			if it.Status == ThreeWayConverged {
				a.configured = true
			} else {
				a.allConv = false
				if it.Status == ThreeWayDriftDetected && it.Action == "update" {
					a.configured = true
				}
			}
		}
	}
	for d := range in.ProviderReady {
		get(d)
	}
	for _, p := range in.Proofs {
		if d := domainForProof(p); d != "" {
			get(d).proofs = append(get(d).proofs, p.Outcome)
		}
	}
	keys := make([]string, 0, len(domains))
	for k := range domains {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	out := make([]ControlEvidence, 0, len(keys))
	for _, d := range keys {
		a := domains[d]
		ev := ControlEvidence{
			Control:    d,
			Configured: a.configured,
			Observed:   a.sawItem && a.configured && a.allConv,
		}
		if ready, ok := in.ProviderReady[d]; ok {
			r := ready
			ev.ProviderReady = &r
		}
		if len(a.proofs) > 0 {
			ev.ProofAt = in.ProofAt
			allBlocked := true
			hasAllowed, hasReported := false, false
			for _, o := range a.proofs {
				if o == "allowed" {
					hasAllowed = true
				}
				if o == "reported" {
					hasReported = true
				}
				if o != "blocked" {
					allBlocked = false
				}
			}
			switch {
			case hasAllowed:
				ev.ProofOutcome = "allowed"
			case allBlocked:
				ev.ProofOutcome = "blocked"
			case hasReported:
				ev.ProofOutcome = "reported"
			default:
				ev.ProofOutcome = "invalid"
			}
		}
		out = append(out, ev)
	}
	return out
}

// EvaluateEffectiveSecurity deterministically assesses configured vs operational vs observed
// vs verified vs unknown protection across all supplied control evidence.
func EvaluateEffectiveSecurity(evidence []ControlEvidence, now time.Time) *EffectivePosture {
	posture := &EffectivePosture{
		Controls: make([]EffectiveControl, 0, len(evidence)),
		Counts:   map[string]int{},
	}
	if len(evidence) == 0 {
		posture.LowestLevel = AssuranceUnknown
		return posture
	}
	lowest := AssuranceVerified
	for _, ev := range evidence {
		ctrl := evaluateControl(ev, now)
		posture.Controls = append(posture.Controls, ctrl)
		posture.Counts[ctrl.Level]++
		if assuranceRank(ctrl.Level) < assuranceRank(lowest) {
			lowest = ctrl.Level
		}
	}
	slices.SortFunc(posture.Controls, func(a, b EffectiveControl) int {
		return strings.Compare(a.Control, b.Control)
	})
	posture.LowestLevel = lowest
	return posture
}
