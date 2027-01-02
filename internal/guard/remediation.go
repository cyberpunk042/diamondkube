package guard

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

// Deterministic remediation risk levels ordered from lowest to highest impact.
const (
	RiskLow      = "low"
	RiskModerate = "moderate"
	RiskHigh     = "high"
	RiskCritical = "critical"
	RiskUnknown  = "unknown"
)

// Default authorization decisions for remediation steps.
const (
	DecisionNone             = "none"
	DecisionAutoEligible     = "auto-eligible"
	DecisionApprovalRequired = "approval-required"
	DecisionElevatedApproval = "elevated-approval"
	DecisionStop             = "stop"
)

// RemediationStep describes one proposed change derived from three-way reconciliation,
// binding its digest to the exact desired, applied and observed policy fingerprints and
// live object identity preconditions.
type RemediationStep struct {
	Key             string `json:"key"`
	Status          string `json:"status"`
	Action          string `json:"action"`
	Risk            string `json:"risk"`
	Decision        string `json:"decision"`
	GitOpsOwner     string `json:"gitOpsOwner,omitempty"`
	DesiredSHA256   string `json:"desiredSHA256,omitempty"`
	AppliedSHA256   string `json:"appliedSHA256,omitempty"`
	ObservedSHA256  string `json:"observedSHA256,omitempty"`
	ObservedUID     string `json:"observedUID,omitempty"`
	ObservedVersion string `json:"observedVersion,omitempty"`
	Reason          string `json:"reason,omitempty"`
	Rollback        string `json:"rollback,omitempty"`
	Verify          string `json:"verify,omitempty"`
}

// RemediationPlan is a deterministic, digest-bound proposal generated from a ThreeWayReport.
type RemediationPlan struct {
	Mode        string            `json:"mode"`
	OverallRisk string            `json:"overallRisk"`
	Decision    string            `json:"decision"`
	Steps       []RemediationStep `json:"steps"`
	Digest      string            `json:"digest"`
}

// Text formats the remediation plan for terminal review.
func (p *RemediationPlan) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Remediation plan (mode=%s, risk=%s, decision=%s, digest=%s):\n", p.Mode, p.OverallRisk, p.Decision, shortDigest(p.Digest))
	if len(p.Steps) == 0 {
		b.WriteString("  No changes required.\n")
		return b.String()
	}
	for _, s := range p.Steps {
		fmt.Fprintf(&b, "  %-8s [%-6s] %-18s %s", s.Risk, s.Action, s.Decision, s.Key)
		if s.Reason != "" {
			fmt.Fprintf(&b, " (%s)", s.Reason)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// shortDigest returns a readable prefix of a SHA-256 hex digest.
func shortDigest(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	return d
}

// riskRank orders risk levels so unknown always blocks ahead of every known severity.
func riskRank(risk string) int {
	switch risk {
	case RiskLow:
		return 1
	case RiskModerate:
		return 2
	case RiskHigh:
		return 3
	case RiskCritical:
		return 4
	case RiskUnknown:
		return 5
	default:
		return 5
	}
}

// decisionRank orders authorization strictness for computing the plan-wide decision.
func decisionRank(decision string) int {
	switch decision {
	case DecisionNone:
		return 0
	case DecisionAutoEligible:
		return 1
	case DecisionApprovalRequired:
		return 2
	case DecisionElevatedApproval:
		return 3
	case DecisionStop:
		return 4
	default:
		return 4
	}
}

// kindOfKey extracts the Kubernetes Kind prefix from a DiamondKube policy key.
func kindOfKey(k string) string {
	kind, _, _ := strings.Cut(k, "/")
	return kind
}

// classifyStepRisk determines impact risk based on reconciliation status, action and resource kind.
func classifyStepRisk(item ThreeWayItem) string {
	switch item.Status {
	case ThreeWayUnknownState, ThreeWayConflictDetected, ThreeWayOwnershipConflict:
		return RiskUnknown
	case ThreeWayOrphanedManaged:
		return RiskHigh
	}
	kind := kindOfKey(item.Key)
	switch kind {
	case "ValidatingPolicy", "ImageValidatingPolicy", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding", "MutatingAdmissionPolicy", "PolicyException", "GeneratingPolicy":
		return RiskCritical
	case "CiliumClusterwideNetworkPolicy", "GlobalNetworkPolicy", "StagedGlobalNetworkPolicy":
		return RiskHigh
	case "ConfigMap", "PrometheusRule", "ServiceMonitor":
		if item.Status == ThreeWayDriftDetected && item.Action == "create" {
			return RiskLow
		}
		return RiskModerate
	case "NetworkPolicy", "CiliumNetworkPolicy", "StagedKubernetesNetworkPolicy", "AuthorizationPolicy", "PeerAuthentication", "Server", "MeshTLSAuthentication":
		if item.Status == ThreeWayDesiredChanged && item.Action == "create" {
			return RiskHigh
		}
		return RiskModerate
	default:
		return RiskHigh
	}
}

// decisionForStep maps risk and remediation execution mode to the required authorization gate.
func decisionForStep(risk, mode string) string {
	if risk == RiskUnknown || mode == IntentRemediationObserve {
		return DecisionStop
	}
	switch risk {
	case RiskLow:
		if mode == IntentRemediationControlled {
			return DecisionAutoEligible
		}
		return DecisionApprovalRequired
	case RiskModerate, RiskHigh:
		return DecisionApprovalRequired
	case RiskCritical:
		return DecisionElevatedApproval
	default:
		return DecisionStop
	}
}

// stepHints returns concise rollback and verification guidance for one action.
func stepHints(item ThreeWayItem) (rollback, verify string) {
	switch item.Action {
	case "create":
		return "remove the newly created managed object", "confirm live object matches desired digest and workloads remain healthy"
	case "update":
		return "restore the previous revision from the revision store", "confirm live object matches desired digest and run relevant proof checks"
	case "delete":
		return "restore the retired object from the previous revision", "confirm object is absent and dependent traffic still works"
	case "propose-git":
		return "revert the pull request in the authoritative Git repository", "wait for GitOps reconciliation and re-run three-way reconciliation"
	default:
		return "no automatic rollback; resolve conflict before applying", "re-run three-way reconciliation after manual review"
	}
}

// VerifyDigest independently recomputes the plan's canonical SHA-256 digest from its current
// contents and rejects nil plans, missing digests, or any post-build modification.
func (p *RemediationPlan) VerifyDigest() error {
	if p == nil {
		return errors.New("remediation plan is required")
	}
	if !validFingerprint(p.Digest) {
		return errors.New("remediation plan is missing a valid SHA-256 digest")
	}
	copyPlan := *p
	copyPlan.Digest = ""
	raw, err := json.Marshal(&copyPlan)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(raw)
	if got := fmt.Sprintf("%x", sum); got != p.Digest {
		return errors.New("remediation plan digest does not match its contents")
	}
	return nil
}

// PermitsAction checks that a concrete key and action match an executable step in this plan.
// Plans with GitOps-owned or review-only steps never authorize direct writes for those keys.
func (p *RemediationPlan) PermitsAction(key, action string) error {
	if err := p.VerifyDigest(); err != nil {
		return err
	}
	for _, s := range p.Steps {
		if s.Key != key {
			continue
		}
		if s.Action == "propose-git" || s.Action == "review" || s.GitOpsOwner != "" {
			return fmt.Errorf("plan forbids direct execution for %s (%s)", key, s.Action)
		}
		if s.Action != action {
			return fmt.Errorf("action %q for %s does not match approved action %q", action, key, s.Action)
		}
		return nil
	}
	return fmt.Errorf("key %s is not authorized by remediation plan", key)
}

// ParseRemediationPlan strictly decodes a YAML or JSON RemediationPlan file and checks its digest.
func ParseRemediationPlan(b []byte) (*RemediationPlan, error) {
	j, err := yaml.YAMLToJSONStrict(b)
	if err != nil {
		return nil, fmt.Errorf("remediation plan is not valid YAML: %w", err)
	}
	p := &RemediationPlan{}
	unknown, err := kjson.UnmarshalStrict(j, p)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return nil, fmt.Errorf("remediation plan is invalid: %w", err)
	}
	if err := p.VerifyDigest(); err != nil {
		return nil, err
	}
	return p, nil
}

// BuildRemediationPlan deterministically converts a ThreeWayReport into a risk-classified,
// digest-bound RemediationPlan. No cluster calls or LLM calls are made.
func BuildRemediationPlan(report *ThreeWayReport, mode string) (*RemediationPlan, error) {
	if report == nil {
		return nil, errors.New("remediation plan requires a three-way reconciliation report")
	}
	mode = cmp.Or(mode, IntentRemediationObserve)
	if !slices.Contains([]string{IntentRemediationObserve, IntentRemediationRecommend, IntentRemediationApprovalRequired, IntentRemediationControlled}, mode) {
		return nil, fmt.Errorf("invalid remediation mode %q", mode)
	}
	steps := []RemediationStep{}
	overallRisk := RiskLow
	overallDecision := DecisionNone
	for _, item := range report.Items {
		if item.Status == ThreeWayConverged {
			continue
		}
		risk := classifyStepRisk(item)
		decision := decisionForStep(risk, mode)
		if item.Action == "propose-git" || item.GitOpsOwner != "" {
			// Single-writer rule: never execute direct cluster writes against GitOps-owned resources.
			decision = DecisionStop
		}
		rollback, verify := stepHints(item)
		steps = append(steps, RemediationStep{
			Key:             item.Key,
			Status:          item.Status,
			Action:          item.Action,
			Risk:            risk,
			Decision:        decision,
			GitOpsOwner:     item.GitOpsOwner,
			DesiredSHA256:   item.DesiredSHA256,
			AppliedSHA256:   item.AppliedSHA256,
			ObservedSHA256:  item.ObservedSHA256,
			ObservedUID:     item.ObservedUID,
			ObservedVersion: item.ObservedVersion,
			Reason:          item.Reason,
			Rollback:        rollback,
			Verify:          verify,
		})
		if riskRank(risk) > riskRank(overallRisk) {
			overallRisk = risk
		}
		if decisionRank(decision) > decisionRank(overallDecision) {
			overallDecision = decision
		}
	}
	if len(steps) == 0 {
		overallRisk = RiskLow
		overallDecision = DecisionNone
	}
	slices.SortFunc(steps, func(a, b RemediationStep) int {
		if c := riskRank(b.Risk) - riskRank(a.Risk); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	plan := &RemediationPlan{
		Mode:        mode,
		OverallRisk: overallRisk,
		Decision:    overallDecision,
		Steps:       steps,
	}
	b, err := json.Marshal(plan)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	plan.Digest = fmt.Sprintf("%x", sum)
	return plan, nil
}
