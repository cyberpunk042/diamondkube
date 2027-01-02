package guard

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// AuthorizeRemediationWithQuorum deterministically enforces an M-of-N distinct-approver
// quorum for plan under policy. Every approval must independently satisfy cluster, digest,
// TTL, namespace scope, elevated flag, signature, allowlist, and separation-of-duties checks.
// Duplicate approver identities or duplicate Ed25519 signer keys never count more than once.
func AuthorizeRemediationWithQuorum(plan *RemediationPlan, cluster string, approvals []*PlanApproval, now time.Time, policy AuthorizationPolicy) (*AuthorizationResult, error) {
	if plan == nil {
		return nil, errors.New("authorization requires a remediation plan")
	}
	required := policy.MinApprovers
	if required < 1 {
		required = 1
	}
	singlePolicy := policy
	singlePolicy.MinApprovers = 1

	res := &AuthorizationResult{
		Decision:   plan.Decision,
		PlanDigest: plan.Digest,
	}
	deny := func(reason string) (*AuthorizationResult, error) {
		res.Allowed = false
		res.Reason = reason
		return res, nil
	}
	if err := plan.VerifyDigest(); err != nil {
		return deny("invalid plan: " + err.Error())
	}
	if len(policy.Exceptions) > 0 {
		res.Exceptions = EvaluateSecurityExceptions(policy.Exceptions, now)
		if policy.RequireValidExceptions {
			for _, ev := range res.Exceptions {
				if !ev.Usable {
					return deny(fmt.Sprintf("unusable managed exception blocks execution: %s (%s)", ev.Name, ev.Status))
				}
			}
		}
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

	seenApprovers := map[string]bool{}
	seenKeys := map[string]bool{}
	var firstErr string
	for _, a := range approvals {
		single, err := AuthorizeRemediation(plan, cluster, a, now, singlePolicy)
		if err != nil {
			return nil, err
		}
		if !single.Allowed {
			if firstErr == "" {
				firstErr = single.Reason
			}
			continue
		}
		actor := strings.ToLower(strings.TrimSpace(a.Approver))
		if seenApprovers[actor] {
			continue
		}
		if policy.RequireSignature && seenKeys[a.SignerKey] {
			continue
		}
		seenApprovers[actor] = true
		if a.SignerKey != "" {
			seenKeys[a.SignerKey] = true
		}
		res.ApprovalDigests = append(res.ApprovalDigests, a.Digest)
		res.Approvers = append(res.Approvers, a.Approver)
	}
	if len(res.Approvers) < required {
		reason := fmt.Sprintf("quorum not met: got %d of %d distinct valid approvals", len(res.Approvers), required)
		if firstErr != "" {
			reason += " (" + firstErr + ")"
		}
		return deny(reason)
	}
	slices.Sort(res.Approvers)
	res.ApprovalDigest = res.ApprovalDigests[0]
	res.Allowed = true
	res.Reason = fmt.Sprintf("approved by %d of %d distinct approvers", len(res.Approvers), required)
	return res, nil
}
