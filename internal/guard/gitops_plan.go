package guard

import (
	"errors"
	"fmt"
	"strings"
)

// GitOpsProposal packages a deterministic remediation PR description for GitOps-owned
// resources (or a full reviewed plan) without performing any direct cluster write.
type GitOpsProposal struct {
	IntentDigest string            `json:"intentDigest,omitempty"`
	PlanDigest   string            `json:"planDigest"`
	Scope        string            `json:"scope"` // gitops-owned or full-plan
	Branch       string            `json:"branch"`
	Title        string            `json:"title"`
	Body         string            `json:"body"`
	Steps        []RemediationStep `json:"steps"`
	Impact       *PlanImpact       `json:"impact,omitempty"`
	Compliance   *ComplianceReport `json:"compliance,omitempty"`
}

// BuildGitOpsProposal renders an audit-ready, digest-linked pull request proposal from plan.
// When any step is marked propose-git, only GitOps-owned steps are included; otherwise all
// non-converged steps are included for GitOps adoption.
func BuildGitOpsProposal(intentDigest string, plan *RemediationPlan, impact *PlanImpact, compliance *ComplianceReport) (*GitOpsProposal, error) {
	if plan == nil || !validFingerprint(plan.Digest) {
		return nil, errors.New("GitOps proposal requires a remediation plan with a valid digest")
	}
	if intentDigest != "" && !validFingerprint(intentDigest) {
		return nil, errors.New("GitOps proposal intentDigest must be a valid SHA-256 digest")
	}
	var gitOpsOnly []RemediationStep
	for _, s := range plan.Steps {
		if s.Action == "propose-git" || s.GitOpsOwner != "" {
			gitOpsOnly = append(gitOpsOnly, s)
		}
	}
	scope := "full-plan"
	steps := plan.Steps
	if len(gitOpsOnly) > 0 {
		scope = "gitops-owned"
		steps = gitOpsOnly
	}
	if impact == nil {
		impact = AnalyzePlanImpact(plan, nil)
	}
	shortPlan := shortDigest(plan.Digest)
	branch := "diamondkube/remediate-" + shortPlan
	title := fmt.Sprintf("security: remediate %d policy change(s) (%s)", len(steps), shortPlan)

	var b strings.Builder
	b.WriteString("## DiamondKube GitOps Remediation Proposal\n\n")
	b.WriteString("No direct cluster write was performed. Review and merge this change through your authoritative GitOps repository.\n\n")
	fmt.Fprintf(&b, "- **Plan digest:** `%s`\n", plan.Digest)
	if intentDigest != "" {
		fmt.Fprintf(&b, "- **Intent digest:** `%s`\n", intentDigest)
	}
	fmt.Fprintf(&b, "- **Scope:** `%s` (%d step(s))\n", scope, len(steps))
	fmt.Fprintf(&b, "- **Overall risk:** `%s` (`%s`)\n\n", plan.OverallRisk, plan.Decision)

	b.WriteString("### Proposed changes\n\n")
	if len(steps) == 0 {
		b.WriteString("No policy changes required.\n\n")
	} else {
		b.WriteString("| Policy | Owner | Action | Risk | Observed UID/RV | Desired SHA-256 |\n")
		b.WriteString("|---|---|---|---|---|---|\n")
		for _, s := range steps {
			owner := s.GitOpsOwner
			if owner == "" {
				owner = "unassigned"
			}
			obsID := "absent"
			if s.ObservedUID != "" || s.ObservedVersion != "" {
				obsID = s.ObservedUID + "/" + s.ObservedVersion
			}
			want := shortDigest(s.DesiredSHA256)
			if want == "" {
				want = "-"
			}
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | `%s` | `%s` | `%s` |\n",
				s.Key, owner, s.Action, s.Risk, obsID, want)
		}
		b.WriteByte('\n')
		b.WriteString("### Rollback and verification\n\n")
		for _, s := range steps {
			fmt.Fprintf(&b, "- `%s`: rollback — %s; verify — %s\n", s.Key, s.Rollback, s.Verify)
		}
		b.WriteByte('\n')
	}

	b.WriteString("### Blast-radius impact\n\n")
	b.WriteString(impact.Text())
	b.WriteByte('\n')

	if compliance != nil {
		b.WriteString("### Compliance evidence summary\n\n")
		b.WriteString(compliance.Text())
		b.WriteByte('\n')
	}

	return &GitOpsProposal{
		IntentDigest: intentDigest,
		PlanDigest:   plan.Digest,
		Scope:        scope,
		Branch:       branch,
		Title:        title,
		Body:         b.String(),
		Steps:        steps,
		Impact:       impact,
		Compliance:   compliance,
	}, nil
}
