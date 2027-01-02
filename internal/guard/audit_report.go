package guard

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// AuditTimelineEntry records one chronologically ordered control-plane event inside an AuditReport.
type AuditTimelineEntry struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"` // revision, evidence, provenance, rollout
	Ref     string    `json:"ref"`
	Summary string    `json:"summary"`
}

// AuditReportInput gathers optional local audit artifacts for BuildAuditReport.
type AuditReportInput struct {
	Cluster       string
	IntentDigest  string
	GeneratedAt   time.Time
	Revisions     []RevisionSummary
	Evidence      []*EvidenceBundle
	EvidenceErr   string
	Provenance    []*ProvenanceRecord
	ProvenanceErr string
	Rollout       *RolloutState
	Compliance    *ComplianceReport
}

// AuditReport unifies intent revisions, evidence chain integrity, provenance chain integrity,
// progressive fleet rollout state, and compliance-supporting evidence into one timeline.
type AuditReport struct {
	Cluster         string               `json:"cluster,omitempty"`
	IntentDigest    string               `json:"intentDigest,omitempty"`
	GeneratedAt     time.Time            `json:"generatedAt"`
	RevisionCount   int                  `json:"revisionCount"`
	EvidenceValid   bool                 `json:"evidenceValid"`
	EvidenceCount   int                  `json:"evidenceCount"`
	EvidenceHead    string               `json:"evidenceHead,omitempty"`
	EvidenceErr     string               `json:"evidenceError,omitempty"`
	ProvenanceValid bool                 `json:"provenanceValid"`
	ProvenanceCount int                  `json:"provenanceCount"`
	ProvenanceHead  string               `json:"provenanceHead,omitempty"`
	ProvenanceErr   string               `json:"provenanceError,omitempty"`
	RolloutDigest   string               `json:"rolloutDigest,omitempty"`
	RolloutStatus   string               `json:"rolloutStatus,omitempty"`
	Compliance      *ComplianceReport    `json:"compliance,omitempty"`
	Timeline        []AuditTimelineEntry `json:"timeline"`
	Disclaimer      string               `json:"disclaimer"`
}

// BuildAuditReport deterministically builds a chronological AuditReport across local
// control-plane stores without contacting any cluster.
func BuildAuditReport(in AuditReportInput) (*AuditReport, error) {
	at := in.GeneratedAt.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	rep := &AuditReport{
		Cluster:       in.Cluster,
		IntentDigest:  in.IntentDigest,
		GeneratedAt:   at,
		RevisionCount: len(in.Revisions),
		Compliance:    in.Compliance,
		Timeline:      []AuditTimelineEntry{},
		Disclaimer:    complianceDisclaimer,
	}

	if in.EvidenceErr != "" {
		rep.EvidenceErr = in.EvidenceErr
	} else {
		rep.EvidenceValid = true
		rep.EvidenceCount = len(in.Evidence)
		if len(in.Evidence) > 0 {
			rep.EvidenceHead = in.Evidence[len(in.Evidence)-1].Digest
		}
	}
	if in.ProvenanceErr != "" {
		rep.ProvenanceErr = in.ProvenanceErr
	} else {
		rep.ProvenanceValid = true
		rep.ProvenanceCount = len(in.Provenance)
		if len(in.Provenance) > 0 {
			rep.ProvenanceHead = in.Provenance[len(in.Provenance)-1].Digest
		}
	}

	for _, rev := range in.Revisions {
		rep.Timeline = append(rep.Timeline, AuditTimelineEntry{
			At:      rev.At.UTC(),
			Kind:    "revision",
			Ref:     fmt.Sprintf("rev:%d:%s", rev.Seq, shortDigest(rev.Digest)),
			Summary: fmt.Sprintf("saved revision %d (%d policies) %s", rev.Seq, rev.Policies, rev.Note),
		})
	}
	for _, ev := range in.Evidence {
		if ev == nil {
			continue
		}
		summary := fmt.Sprintf("reconciliation=%s assurance=%s", ev.Reconciliation, ev.VerificationLevel)
		if ev.MutationOutcome != "" {
			summary += " outcome=" + ev.MutationOutcome
		}
		rep.Timeline = append(rep.Timeline, AuditTimelineEntry{
			At:      ev.At.UTC(),
			Kind:    "evidence",
			Ref:     shortDigest(ev.Digest),
			Summary: summary,
		})
	}
	for _, pr := range in.Provenance {
		if pr == nil {
			continue
		}
		summary := fmt.Sprintf("seq=%d assurance=%s", pr.Seq, pr.VerificationLevel)
		if pr.Approver != "" {
			summary += " approver=" + pr.Approver
		}
		if pr.JournalRef != "" {
			summary += " journal=" + pr.JournalRef
		}
		rep.Timeline = append(rep.Timeline, AuditTimelineEntry{
			At:      pr.At.UTC(),
			Kind:    "provenance",
			Ref:     fmt.Sprintf("prov:%d:%s", pr.Seq, shortDigest(pr.Digest)),
			Summary: summary,
		})
	}
	if in.Rollout != nil && in.Rollout.Plan != nil {
		rep.RolloutDigest = in.Rollout.Digest
		switch {
		case in.Rollout.Plan.Halted:
			rep.RolloutStatus = "halted"
		case in.Rollout.Plan.Complete:
			rep.RolloutStatus = "complete"
		default:
			rep.RolloutStatus = "in-progress:" + in.Rollout.Plan.NextStage
		}
		rep.Timeline = append(rep.Timeline, AuditTimelineEntry{
			At:      in.Rollout.UpdatedAt.UTC(),
			Kind:    "rollout",
			Ref:     shortDigest(in.Rollout.Digest),
			Summary: fmt.Sprintf("status=%s targets=%d", rep.RolloutStatus, len(in.Rollout.Targets)),
		})
	}

	slices.SortFunc(rep.Timeline, func(a, b AuditTimelineEntry) int {
		if !a.At.Equal(b.At) {
			if a.At.Before(b.At) {
				return -1
			}
			return 1
		}
		if c := strings.Compare(a.Kind, b.Kind); c != 0 {
			return c
		}
		return strings.Compare(a.Ref, b.Ref)
	})
	return rep, nil
}

// Text formats the audit report for terminal output.
func (r *AuditReport) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "DiamondKube Audit Report (%s)\n", r.GeneratedAt.Format(time.RFC3339))
	if r.Cluster != "" {
		fmt.Fprintf(&b, "  Cluster:    %s\n", r.Cluster)
	}
	fmt.Fprintf(&b, "  Revisions:  %d\n", r.RevisionCount)
	fmt.Fprintf(&b, "  Evidence:   valid=%v count=%d head=%s\n", r.EvidenceValid, r.EvidenceCount, shortDigest(r.EvidenceHead))
	if r.EvidenceErr != "" {
		fmt.Fprintf(&b, "              error: %s\n", r.EvidenceErr)
	}
	fmt.Fprintf(&b, "  Provenance: valid=%v count=%d head=%s\n", r.ProvenanceValid, r.ProvenanceCount, shortDigest(r.ProvenanceHead))
	if r.ProvenanceErr != "" {
		fmt.Fprintf(&b, "              error: %s\n", r.ProvenanceErr)
	}
	if r.RolloutStatus != "" {
		fmt.Fprintf(&b, "  Rollout:    %s (%s)\n", r.RolloutStatus, shortDigest(r.RolloutDigest))
	}
	if len(r.Timeline) > 0 {
		b.WriteString("Timeline:\n")
		for _, e := range r.Timeline {
			fmt.Fprintf(&b, "  %s [%-10s] %-18s %s\n", e.At.Format(time.RFC3339), e.Kind, e.Ref, strings.TrimSpace(e.Summary))
		}
	}
	if r.Compliance != nil {
		b.WriteByte('\n')
		b.WriteString(r.Compliance.Text())
	} else {
		fmt.Fprintf(&b, "Note: %s\n", r.Disclaimer)
	}
	return b.String()
}

// Markdown renders the audit report as shareable Markdown for PRs or review tickets.
func (r *AuditReport) Markdown() string {
	var b strings.Builder
	b.WriteString("## DiamondKube Audit Report\n\n")
	fmt.Fprintf(&b, "- **Generated:** `%s`\n", r.GeneratedAt.Format(time.RFC3339))
	if r.Cluster != "" {
		fmt.Fprintf(&b, "- **Cluster:** `%s`\n", r.Cluster)
	}
	fmt.Fprintf(&b, "- **Revisions:** `%d`\n", r.RevisionCount)
	fmt.Fprintf(&b, "- **Evidence chain:** valid=`%v`, count=`%d`, head=`%s`\n", r.EvidenceValid, r.EvidenceCount, shortDigest(r.EvidenceHead))
	fmt.Fprintf(&b, "- **Provenance chain:** valid=`%v`, count=`%d`, head=`%s`\n", r.ProvenanceValid, r.ProvenanceCount, shortDigest(r.ProvenanceHead))
	if r.RolloutStatus != "" {
		fmt.Fprintf(&b, "- **Rollout:** `%s` (`%s`)\n", r.RolloutStatus, shortDigest(r.RolloutDigest))
	}
	if len(r.Timeline) > 0 {
		b.WriteString("\n### Timeline\n\n| Time | Kind | Ref | Summary |\n|---|---|---|---|\n")
		for _, e := range r.Timeline {
			fmt.Fprintf(&b, "| `%s` | `%s` | `%s` | %s |\n", e.At.Format(time.RFC3339), e.Kind, e.Ref, strings.TrimSpace(e.Summary))
		}
	}
	fmt.Fprintf(&b, "\n> %s\n", r.Disclaimer)
	return b.String()
}
