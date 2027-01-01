package guard

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	approvalVersion = 1
	maxApprovalTTL  = 7 * 24 * time.Hour
	maxApprovalText = 256
)

// PlanApproval is an immutable, digest-bound authorization for one exact RemediationPlan.
type PlanApproval struct {
	Version    int       `json:"version"`
	PlanDigest string    `json:"planDigest"`
	Cluster    string    `json:"cluster"`
	Namespaces []string  `json:"namespaces,omitempty"` // empty means cluster-wide scope
	Approver   string    `json:"approver"`
	Elevated   bool      `json:"elevated,omitempty"`
	ApprovedAt time.Time `json:"approvedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Reason     string    `json:"reason,omitempty"`
	Digest     string    `json:"digest"`
}

// AuthorizationPolicy configures optional allowlists and separation-of-duties enforcement.
type AuthorizationPolicy struct {
	AuthorizedApprovers []string `json:"authorizedApprovers,omitempty"`
	Executor            string   `json:"executor,omitempty"`
	RequireSeparation   bool     `json:"requireSeparation,omitempty"`
}

// AuthorizationResult records the deterministic allow/deny outcome for executing a RemediationPlan.
type AuthorizationResult struct {
	Allowed        bool   `json:"allowed"`
	Decision       string `json:"decision"`
	PlanDigest     string `json:"planDigest"`
	ApprovalDigest string `json:"approvalDigest,omitempty"`
	Reason         string `json:"reason"`
}

// cleanApprovalText trims a short single-line metadata string and rejects control characters.
func cleanApprovalText(field, s string, required bool) (string, error) {
	s = strings.TrimSpace(s)
	if required && s == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if utf8.RuneCountInString(s) > maxApprovalText {
		return "", fmt.Errorf("%s must be at most %d characters", field, maxApprovalText)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%s cannot contain control characters", field)
		}
	}
	return s, nil
}

// approvalDigest hashes the approval fields without Digest.
func (a *PlanApproval) approvalDigest() (string, error) {
	copy := *a
	copy.Digest = ""
	b, err := json.Marshal(copy)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum), nil
}

// Verify checks structural invariants, TTL bounds and the embedded canonical Digest.
func (a *PlanApproval) Verify() error {
	if a == nil {
		return errors.New("approval is required")
	}
	if a.Version != approvalVersion || !validFingerprint(a.PlanDigest) || a.Cluster == "" {
		return errors.New("approval is missing required version, cluster or plan digest")
	}
	if _, err := cleanApprovalText("approver", a.Approver, true); err != nil {
		return err
	}
	if _, err := cleanApprovalText("reason", a.Reason, false); err != nil {
		return err
	}
	if _, err := canonicalNamespaces("approval.namespaces", a.Namespaces); err != nil {
		return err
	}
	if a.ApprovedAt.IsZero() || a.ExpiresAt.IsZero() || !a.ExpiresAt.After(a.ApprovedAt) {
		return errors.New("approval timestamps are invalid")
	}
	if a.ExpiresAt.Sub(a.ApprovedAt) > maxApprovalTTL {
		return fmt.Errorf("approval TTL exceeds maximum of %s", maxApprovalTTL)
	}
	want, err := a.approvalDigest()
	if err != nil {
		return err
	}
	if a.Digest != want {
		return errors.New("approval digest does not match its contents")
	}
	return nil
}

// NewPlanApproval builds a validated, digest-bound approval for plan on cluster.
func NewPlanApproval(plan *RemediationPlan, cluster, approver string, namespaces []string, elevated bool, ttl time.Duration, reason string, now time.Time) (*PlanApproval, error) {
	if plan == nil || !validFingerprint(plan.Digest) {
		return nil, errors.New("approval requires a remediation plan with a valid digest")
	}
	if cluster == "" {
		return nil, errors.New("approval requires a target cluster identity")
	}
	cleanApprover, err := cleanApprovalText("approver", approver, true)
	if err != nil {
		return nil, err
	}
	cleanReason, err := cleanApprovalText("reason", reason, false)
	if err != nil {
		return nil, err
	}
	if ttl <= 0 || ttl > maxApprovalTTL {
		return nil, fmt.Errorf("approval TTL must be between 1s and %s", maxApprovalTTL)
	}
	cleanNS, err := canonicalNamespaces("approval.namespaces", namespaces)
	if err != nil {
		return nil, err
	}
	at := now.UTC()
	a := &PlanApproval{
		Version:    approvalVersion,
		PlanDigest: plan.Digest,
		Cluster:    cluster,
		Namespaces: cleanNS,
		Approver:   cleanApprover,
		Elevated:   elevated,
		ApprovedAt: at,
		ExpiresAt:  at.Add(ttl),
		Reason:     cleanReason,
	}
	digest, err := a.approvalDigest()
	if err != nil {
		return nil, err
	}
	a.Digest = digest
	return a, nil
}

// namespaceOfKey extracts the namespace from a 3-segment policy key (Kind/Namespace/Name),
// or returns "" for cluster-scoped keys (Kind/Name).
func namespaceOfKey(k string) string {
	parts := strings.Split(k, "/")
	if len(parts) == 3 {
		return parts[1]
	}
	return ""
}

// AuthorizeRemediation deterministically decides whether plan may execute at now under policy.
// It fails closed on stop decisions, missing/expired/tampered approvals, scope mismatches,
// missing elevated approval, unauthorized approvers, and separation-of-duties violations.
func AuthorizeRemediation(plan *RemediationPlan, cluster string, approval *PlanApproval, now time.Time, policy AuthorizationPolicy) (*AuthorizationResult, error) {
	if plan == nil {
		return nil, errors.New("authorization requires a remediation plan")
	}
	res := &AuthorizationResult{
		Decision:   plan.Decision,
		PlanDigest: plan.Digest,
	}
	deny := func(reason string) (*AuthorizationResult, error) {
		res.Allowed = false
		res.Reason = reason
		return res, nil
	}
	switch plan.Decision {
	case DecisionNone:
		res.Allowed, res.Reason = true, "no changes required"
		return res, nil
	case DecisionStop:
		return deny("plan decision is stop (observe mode, unknown risk, or conflict)")
	case DecisionAutoEligible:
		res.Allowed, res.Reason = true, "low-risk step is auto-eligible under controlled mode"
		return res, nil
	case DecisionApprovalRequired, DecisionElevatedApproval:
	default:
		return deny("unknown plan decision")
	}

	if err := approval.Verify(); err != nil {
		return deny("invalid approval: " + err.Error())
	}
	res.ApprovalDigest = approval.Digest
	if approval.Cluster != cluster {
		return deny("approval belongs to another cluster")
	}
	if approval.PlanDigest != plan.Digest {
		return deny("approval digest does not match remediation plan")
	}
	if now.Before(approval.ApprovedAt) {
		return deny("approval is not yet valid")
	}
	if !now.Before(approval.ExpiresAt) {
		return deny("approval has expired")
	}
	if len(approval.Namespaces) > 0 {
		for _, step := range plan.Steps {
			ns := namespaceOfKey(step.Key)
			if ns == "" {
				return deny("cluster-scoped change requires cluster-wide approval")
			}
			if !slices.Contains(approval.Namespaces, ns) {
				return deny(fmt.Sprintf("step %s is outside approved namespace scope", step.Key))
			}
		}
	}
	if plan.Decision == DecisionElevatedApproval && !approval.Elevated {
		return deny("critical change requires elevated approval")
	}
	if len(policy.AuthorizedApprovers) > 0 && !slices.Contains(policy.AuthorizedApprovers, approval.Approver) {
		return deny("approver is not authorized by policy")
	}
	if policy.RequireSeparation && policy.Executor != "" && policy.Executor == approval.Approver {
		return deny("separation of duties violation: approver cannot execute their own approval")
	}
	res.Allowed, res.Reason = true, "approved"
	return res, nil
}
