package guard

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

// Compliance evidence statuses distinguishing verified technical proof from administrative review.
// DiamondKube provides supporting evidence, never a compliance certification.
const (
	ComplianceVerified       = "technically-verified"
	CompliancePartial        = "partially-supported"
	ComplianceAdministrative = "administratively-dependent"
	ComplianceNotEvaluated   = "not-evaluated"
	ComplianceNotApplicable  = "not-applicable"

	complianceDisclaimer = "Evidence supporting compliance review only; not a certification."
)

// ComplianceControl maps one framework or organizational requirement to a control domain
// and minimum required assurance tier.
type ComplianceControl struct {
	ID             string `json:"id"`
	Title          string `json:"title"`
	Domain         string `json:"domain,omitempty"`
	MinLevel       string `json:"minLevel,omitempty"`
	Administrative bool   `json:"administrative,omitempty"`
	NotApplicable  bool   `json:"notApplicable,omitempty"`
}

// CompliancePack is a versioned, declarative mapping of controls for evidence evaluation.
type CompliancePack struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name string `json:"name"`
	} `json:"metadata"`
	Spec struct {
		Version  string              `json:"version"`
		Controls []ComplianceControl `json:"controls"`
	} `json:"spec"`
}

// ComplianceResult records the evaluated evidence status for one control.
type ComplianceResult struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	Domain string `json:"domain,omitempty"`
	Status string `json:"status"`
	Level  string `json:"level,omitempty"`
	Reason string `json:"reason"`
}

// ComplianceReport summarizes evaluated compliance-supporting evidence for a pack.
type ComplianceReport struct {
	Pack       string             `json:"pack"`
	Version    string             `json:"version"`
	Disclaimer string             `json:"disclaimer"`
	Counts     map[string]int     `json:"counts"`
	Results    []ComplianceResult `json:"results"`
}

// Text formats the compliance evidence summary for terminal review.
func (r *ComplianceReport) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Compliance pack %s (v%s): %d controls\n", r.Pack, r.Version, len(r.Results))
	for _, res := range r.Results {
		fmt.Fprintf(&b, "  %-10s %-26s %s (%s)\n", res.ID, res.Status, res.Title, res.Reason)
	}
	fmt.Fprintf(&b, "Note: %s\n", r.Disclaimer)
	return b.String()
}

// BaselineCompliancePack returns a built-in pack covering DiamondKube's five core control domains.
func BaselineCompliancePack() *CompliancePack {
	p := &CompliancePack{
		APIVersion: IntentAPIVersion,
		Kind:       "CompliancePack",
	}
	p.Metadata.Name = "diamondkube-baseline"
	p.Spec.Version = "1"
	p.Spec.Controls = []ComplianceControl{
		{ID: "DK-ADM-1", Title: "Admission policies block unsafe workloads", Domain: "admission", MinLevel: AssuranceVerified},
		{ID: "DK-NET-1", Title: "Network policies restrict lateral traffic", Domain: "network", MinLevel: AssuranceVerified},
		{ID: "DK-IDN-1", Title: "Workload identity controls restrict callers", Domain: "identity", MinLevel: AssuranceOperational},
		{ID: "DK-RUN-1", Title: "Runtime guards restrict running containers", Domain: "runtime", MinLevel: AssuranceOperational},
		{ID: "DK-SUP-1", Title: "Supply-chain policies verify image trust", Domain: "supplyChain", MinLevel: AssuranceObserved},
		{ID: "DK-GOV-1", Title: "Human review and incident response procedures", Administrative: true},
	}
	return p
}

// Validate checks CompliancePack schema version, identity, and control definitions.
func (p *CompliancePack) Validate() error {
	if p == nil {
		return errors.New("compliance pack is required")
	}
	if p.APIVersion != IntentAPIVersion || p.Kind != "CompliancePack" {
		return fmt.Errorf("unsupported compliance pack %s/%s", p.APIVersion, p.Kind)
	}
	if strings.TrimSpace(p.Metadata.Name) == "" || strings.TrimSpace(p.Spec.Version) == "" {
		return errors.New("compliance pack requires metadata.name and spec.version")
	}
	if len(p.Spec.Controls) == 0 {
		return errors.New("compliance pack requires at least one control")
	}
	seen := map[string]bool{}
	validLevels := []string{AssuranceConfigured, AssuranceOperational, AssuranceObserved, AssuranceVerified}
	for _, c := range p.Spec.Controls {
		if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.Title) == "" {
			return errors.New("compliance control requires id and title")
		}
		if seen[c.ID] {
			return fmt.Errorf("duplicate compliance control id %q", c.ID)
		}
		seen[c.ID] = true
		if c.Administrative || c.NotApplicable {
			continue
		}
		if c.Domain == "" {
			return fmt.Errorf("technical control %q requires a domain", c.ID)
		}
		if c.MinLevel != "" && !slices.Contains(validLevels, c.MinLevel) {
			return fmt.Errorf("control %q has invalid minLevel %q", c.ID, c.MinLevel)
		}
	}
	return nil
}

// ParseCompliancePack strictly decodes and validates a YAML or JSON CompliancePack.
func ParseCompliancePack(b []byte) (*CompliancePack, error) {
	j, err := yaml.YAMLToJSONStrict(b)
	if err != nil {
		return nil, fmt.Errorf("compliance pack is not valid YAML: %w", err)
	}
	p := &CompliancePack{}
	unknown, err := kjson.UnmarshalStrict(j, p)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return nil, fmt.Errorf("compliance pack is invalid: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// EvaluateCompliancePack maps EffectivePosture onto a validated CompliancePack without
// claiming certification or substituting unknown evidence for verification.
func EvaluateCompliancePack(pack *CompliancePack, posture *EffectivePosture) (*ComplianceReport, error) {
	if err := pack.Validate(); err != nil {
		return nil, err
	}
	byCtrl := map[string]EffectiveControl{}
	if posture != nil {
		for _, c := range posture.Controls {
			byCtrl[c.Control] = c
		}
	}
	report := &ComplianceReport{
		Pack:       pack.Metadata.Name,
		Version:    pack.Spec.Version,
		Disclaimer: complianceDisclaimer,
		Counts:     map[string]int{},
		Results:    make([]ComplianceResult, 0, len(pack.Spec.Controls)),
	}
	for _, c := range pack.Spec.Controls {
		res := ComplianceResult{ID: c.ID, Title: c.Title, Domain: c.Domain}
		switch {
		case c.NotApplicable:
			res.Status, res.Reason = ComplianceNotApplicable, "control marked not applicable"
		case c.Administrative:
			res.Status, res.Reason = ComplianceAdministrative, "requires organizational or human process evidence"
		default:
			minLvl := c.MinLevel
			if minLvl == "" {
				minLvl = AssuranceVerified
			}
			ev, ok := byCtrl[c.Domain]
			if !ok || ev.Level == AssuranceUnknown {
				res.Status, res.Level = ComplianceNotEvaluated, AssuranceUnknown
				res.Reason = "no verified effective evidence collected for domain " + c.Domain
				break
			}
			res.Level = ev.Level
			if assuranceRank(ev.Level) >= assuranceRank(minLvl) {
				res.Status = ComplianceVerified
				res.Reason = fmt.Sprintf("achieved %s (requires %s)", ev.Level, minLvl)
			} else {
				res.Status = CompliancePartial
				res.Reason = fmt.Sprintf("achieved %s, below required %s", ev.Level, minLvl)
			}
		}
		report.Counts[res.Status]++
		report.Results = append(report.Results, res)
	}
	return report, nil
}
