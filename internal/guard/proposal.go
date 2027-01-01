package guard

import (
	"errors"
	"fmt"
	"slices"

	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

const (
	proposalVersion = 1
	maxProposalSize = 128 * 1024
	maxEvidenceRefs = 64
)

// AIProposal is a structured, untrusted recommendation produced by an LLM or external assistant.
// It has zero execution authority and must pass deterministic validation, inheritance and compilation.
type AIProposal struct {
	Version        int             `json:"version"`
	Source         string          `json:"source"`
	Rationale      string          `json:"rationale"`
	EvidenceRefs   []string        `json:"evidenceRefs"`
	ProposedIntent *SecurityIntent `json:"proposedIntent"`
}

// EvaluatedProposal is the deterministic governance verdict on an AIProposal.
// Accepted proposals always require explicit human approval before execution.
type EvaluatedProposal struct {
	Accepted         bool            `json:"accepted"`
	Intent           *SecurityIntent `json:"intent,omitempty"`
	Compiled         *CompiledIntent `json:"compiled,omitempty"`
	IntentDigest     string          `json:"intentDigest,omitempty"`
	RequiresApproval bool            `json:"requiresApproval"`
	RejectionReason  string          `json:"rejectionReason,omitempty"`
}

// Validate checks structure, metadata, bounded evidence SHA-256 links and the nested intent.
func (p *AIProposal) Validate() error {
	if p == nil {
		return errors.New("AI proposal is required")
	}
	if p.Version != proposalVersion {
		return fmt.Errorf("unsupported AI proposal version %d (expected %d)", p.Version, proposalVersion)
	}
	if _, err := cleanApprovalText("source", p.Source, true); err != nil {
		return err
	}
	if _, err := cleanApprovalText("rationale", p.Rationale, true); err != nil {
		return err
	}
	if len(p.EvidenceRefs) == 0 || len(p.EvidenceRefs) > maxEvidenceRefs {
		return fmt.Errorf("evidenceRefs must contain between 1 and %d SHA-256 digests", maxEvidenceRefs)
	}
	for _, ref := range p.EvidenceRefs {
		if !validFingerprint(ref) {
			return fmt.Errorf("invalid evidence reference %q: expected SHA-256 hex digest", ref)
		}
	}
	if p.ProposedIntent == nil {
		return errors.New("proposedIntent is required")
	}
	return p.ProposedIntent.Validate()
}

// ParseAIProposal strictly decodes untrusted YAML/JSON model output into a validated AIProposal.
// Unknown fields and oversized payloads are rejected so prompt injections cannot smuggle options.
func ParseAIProposal(b []byte) (*AIProposal, error) {
	if len(b) > maxProposalSize {
		return nil, errors.New("AI proposal exceeds maximum size")
	}
	j, err := yaml.YAMLToJSONStrict(b)
	if err != nil {
		return nil, fmt.Errorf("AI proposal is not valid YAML: %w", err)
	}
	p := &AIProposal{}
	unknown, err := kjson.UnmarshalStrict(j, p)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return nil, fmt.Errorf("AI proposal is invalid: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

// EvaluateAIProposal checks an AIProposal against the baseline SecurityIntent and live cluster
// capabilities. It rejects controlled auto-execution requests and any attempt to weaken parent
// controls, and always marks accepted proposals RequiresApproval: true.
func EvaluateAIProposal(p *AIProposal, baseline *SecurityIntent, caps IntentCapabilities, namespaces []string, base ...Choices) (*EvaluatedProposal, error) {
	if err := p.Validate(); err != nil {
		return &EvaluatedProposal{Accepted: false, RequiresApproval: true, RejectionReason: err.Error()}, nil
	}
	if p.ProposedIntent.Spec.Remediation.Mode == IntentRemediationControlled {
		return &EvaluatedProposal{
			Accepted:         false,
			RequiresApproval: true,
			RejectionReason:  "AI proposals cannot request controlled auto-execution",
		}, nil
	}
	var merged *SecurityIntent
	var err error
	if baseline != nil {
		merged, err = InheritIntent(baseline, p.ProposedIntent)
	} else {
		merged, err = p.ProposedIntent.Normalize()
	}
	if err != nil {
		return &EvaluatedProposal{
			Accepted:         false,
			RequiresApproval: true,
			RejectionReason:  err.Error(),
		}, nil
	}
	// Deduplicate and sort evidence references? Validate only checks; compilation uses merged intent.
	compiled, err := CompileIntent(merged, caps, namespaces, base...)
	if err != nil {
		return nil, err
	}
	digest, err := merged.Digest()
	if err != nil {
		return nil, err
	}
	// Copy base slice check is unnecessary; keep merged immutable from caller mutation.
	merged.Spec.Scope.Namespaces = slices.Clone(merged.Spec.Scope.Namespaces)
	return &EvaluatedProposal{
		Accepted:         true,
		Intent:           merged,
		Compiled:         compiled,
		IntentDigest:     digest,
		RequiresApproval: true,
	}, nil
}
