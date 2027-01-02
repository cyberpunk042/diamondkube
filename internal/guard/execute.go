package guard

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"
)

// ExecuteRequest bundles the exact inputs required to run an authorized RemediationPlan
// through the protected mutation lifecycle and produce sealed evidence and optional provenance.
// Non-empty plans require a live Precheck hook; omitting Verify records unknown assurance.
type ExecuteRequest struct {
	IntentDigest     string
	Plan             *RemediationPlan
	Approval         *PlanApproval
	ExtraApprovals   []*PlanApproval
	Policy           AuthorizationPolicy
	PreviousEvidence string
	EvidenceDir      string
	ProvenanceDir    string
	Compiled         *CompiledIntent
	RecordDigest     string
	Exceptions       []ExceptionEvaluation
	Precheck         func(context.Context) (*ThreeWayReport, error)
	Apply            func(context.Context, *Mutation) error
	Verify           func(context.Context) (*ThreeWayReport, *EffectivePosture, error)
	Now              func() time.Time
	commitRecord     func(context.Context) (*RevisionSummary, error)
}

// VerifyPlanPreconditions confirms a fresh ThreeWayReport still matches every bound
// step digest, identity, version, status and action in plan, with no new unreviewed drift.
func VerifyPlanPreconditions(plan *RemediationPlan, live *ThreeWayReport) error {
	if plan == nil {
		return errors.New("precondition check requires a remediation plan")
	}
	if live == nil {
		return errors.New("precondition check requires a fresh three-way report")
	}
	byKey := make(map[string]ThreeWayItem, len(live.Items))
	for _, it := range live.Items {
		byKey[it.Key] = it
	}
	planned := make(map[string]bool, len(plan.Steps))
	for _, step := range plan.Steps {
		planned[step.Key] = true
		it, ok := byKey[step.Key]
		if !ok {
			return fmt.Errorf("precondition failed for %s: missing from live report", step.Key)
		}
		for _, chk := range []struct{ field, want, got string }{
			{"status", step.Status, it.Status},
			{"action", step.Action, it.Action},
			{"gitOpsOwner", step.GitOpsOwner, it.GitOpsOwner},
			{"desiredSHA256", step.DesiredSHA256, it.DesiredSHA256},
			{"appliedSHA256", step.AppliedSHA256, it.AppliedSHA256},
			{"observedSHA256", step.ObservedSHA256, it.ObservedSHA256},
			{"observedUID", step.ObservedUID, it.ObservedUID},
			{"observedVersion", step.ObservedVersion, it.ObservedVersion},
		} {
			if chk.want != chk.got {
				return fmt.Errorf("precondition failed for %s: %s changed (%q != %q)", step.Key, chk.field, chk.got, chk.want)
			}
		}
	}
	for _, it := range live.Items {
		if it.Status != ThreeWayConverged && !planned[it.Key] {
			return fmt.Errorf("precondition failed: unreviewed %s on %s", it.Status, it.Key)
		}
	}
	return nil
}

// ExecuteResult returns the authorization verdict, optional post-verification state,
// sealed tamper-evident EvidenceBundle, and optional unified ProvenanceRecord.
type ExecuteResult struct {
	Authorization *AuthorizationResult `json:"authorization"`
	Executed      bool                 `json:"executed"`
	Verified      bool                 `json:"verified"`
	PostReport    *ThreeWayReport      `json:"postReport,omitempty"`
	Posture       *EffectivePosture    `json:"posture,omitempty"`
	Evidence      *EvidenceBundle      `json:"evidence"`
	EvidenceEntry *EvidenceEntry       `json:"evidenceEntry,omitempty"`
	Provenance    *ProvenanceRecord    `json:"provenance,omitempty"`
	Revision      *RevisionSummary     `json:"revision,omitempty"`
}

// ExecuteApprovedPlan verifies plan integrity, gates req.Apply behind AuthorizeRemediation,
// requires a live Precheck on non-empty plans, executes inside WithMutationOperation,
// links the mutation journal reference, verifies convergence when Verify is provided
// (never claiming operational assurance without verification), seals an EvidenceBundle,
// and appends optional EvidenceDir and ProvenanceDir records.
func (c *Cluster) ExecuteApprovedPlan(ctx context.Context, req ExecuteRequest) (*ExecuteResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.Plan == nil {
		return nil, errors.New("execution requires a remediation plan")
	}
	if !validFingerprint(req.IntentDigest) {
		return nil, errors.New("execution requires a valid intent SHA-256 digest")
	}
	now := time.Now().UTC()
	if req.Now != nil {
		now = req.Now().UTC()
	}
	clusterID, err := c.clusterID(ctx)
	if err != nil {
		return nil, err
	}

	prevEvidence := req.PreviousEvidence
	if req.EvidenceDir != "" {
		existing, err := LoadEvidenceChain(req.EvidenceDir)
		if err != nil {
			return nil, fmt.Errorf("load evidence chain: %w", err)
		}
		if len(existing) == 0 {
			if prevEvidence != "" {
				return nil, errors.New("evidence store is empty but PreviousEvidence was provided")
			}
		} else {
			last := existing[len(existing)-1]
			if clusterID != last.Cluster {
				return nil, fmt.Errorf("evidence store belongs to another cluster (%q != %q)", clusterID, last.Cluster)
			}
			if prevEvidence == "" {
				prevEvidence = last.Digest
			} else if prevEvidence != last.Digest {
				return nil, errors.New("PreviousEvidence does not match latest entry in evidence store")
			}
			if now.Before(last.At) {
				return nil, errors.New("execution timestamp precedes latest entry in evidence store")
			}
		}
	}
	if req.ProvenanceDir != "" {
		existingProv, err := LoadProvenanceChain(req.ProvenanceDir)
		if err != nil {
			return nil, fmt.Errorf("load provenance chain: %w", err)
		}
		if len(existingProv) > 0 {
			last := existingProv[len(existingProv)-1]
			if clusterID != last.Cluster {
				return nil, fmt.Errorf("provenance store belongs to another cluster (%q != %q)", clusterID, last.Cluster)
			}
			if now.Before(last.At) {
				return nil, errors.New("execution timestamp precedes latest entry in provenance store")
			}
		}
	}

	// Snapshot the plan right before authorization so concurrent mutations cannot swap steps.
	approvedPlan := *req.Plan
	approvedPlan.Steps = slices.Clone(req.Plan.Steps)
	var auth *AuthorizationResult
	if len(req.ExtraApprovals) > 0 || req.Policy.MinApprovers > 1 {
		all := make([]*PlanApproval, 0, 1+len(req.ExtraApprovals))
		if req.Approval != nil {
			all = append(all, req.Approval)
		}
		all = append(all, req.ExtraApprovals...)
		auth, err = AuthorizeRemediationWithQuorum(&approvedPlan, clusterID, all, now, req.Policy)
	} else {
		auth, err = AuthorizeRemediation(&approvedPlan, clusterID, req.Approval, now, req.Policy)
	}
	if err != nil {
		return nil, err
	}
	exceptions := req.Exceptions
	if len(exceptions) == 0 && len(auth.Exceptions) > 0 {
		exceptions = auth.Exceptions
	}
	result := &ExecuteResult{Authorization: auth}
	journalRef := ""
	seal := func(reconciliation, outcome, level string) error {
		bundle, sErr := SealEvidence(EvidenceBundle{
			Cluster:           clusterID,
			At:                now,
			PreviousDigest:    prevEvidence,
			IntentDigest:      req.IntentDigest,
			Reconciliation:    reconciliation,
			PlanDigest:        approvedPlan.Digest,
			ApprovalDigest:    auth.ApprovalDigest,
			MutationOutcome:   outcome,
			JournalRef:        journalRef,
			VerificationLevel: level,
			Exceptions:        exceptions,
		})
		if sErr != nil {
			return sErr
		}
		result.Evidence = bundle
		if req.EvidenceDir != "" {
			entry, aErr := AppendEvidence(req.EvidenceDir, bundle)
			if aErr != nil {
				return aErr
			}
			result.EvidenceEntry = entry
		}
		if req.commitRecord != nil && result.Verified && reconciliation == ThreeWayConverged {
			rev, err := req.commitRecord(ctx)
			if err != nil {
				return fmt.Errorf("commit verified baseline: %w", err)
			}
			result.Revision = rev
		}
		if req.ProvenanceDir != "" {
			prov, pErr := ProvenanceFromExecution(req.IntentDigest, req.Compiled, req.Approval, result)
			if pErr != nil {
				return pErr
			}
			prov.RecordDigest = req.RecordDigest
			if result.Revision != nil {
				prov.RecordDigest = result.Revision.Digest
			}
			sealedProv, aErr := AppendProvenance(req.ProvenanceDir, prov)
			if aErr != nil {
				return aErr
			}
			result.Provenance = sealedProv
		}
		return nil
	}

	if !auth.Allowed {
		recon := ThreeWayDriftDetected
		if approvedPlan.OverallRisk == RiskUnknown {
			recon = ThreeWayUnknownState
		}
		if sErr := seal(recon, "skipped", AssuranceUnknown); sErr != nil {
			return result, sErr
		}
		return result, fmt.Errorf("remediation not authorized: %s", auth.Reason)
	}
	if len(approvedPlan.Steps) == 0 {
		recon, level := ThreeWayConverged, AssuranceConfigured
		var verifyErr error
		if req.Verify != nil {
			recon, level = ThreeWayUnknownState, AssuranceUnknown
			result.PostReport, result.Posture, verifyErr = req.Verify(ctx)
			if verifyErr == nil && result.PostReport != nil {
				result.Verified = true
				recon = result.PostReport.Status
				if result.Posture != nil {
					level = result.Posture.LowestLevel
				}
			}
		}
		if sErr := seal(recon, "skipped", level); sErr != nil {
			return result, errors.Join(verifyErr, sErr)
		}
		return result, verifyErr
	}
	if req.Precheck == nil {
		return result, errors.New("execution of a non-empty plan requires a live Precheck hook")
	}
	if req.Apply == nil {
		return result, errors.New("execution requires an Apply callback")
	}
	for _, step := range approvedPlan.Steps {
		if step.Action == "propose-git" || step.Action == "review" || step.GitOpsOwner != "" {
			return result, fmt.Errorf("plan forbids direct execution for %s (%s)", step.Key, step.Action)
		}
	}

	precheckFailed := false
	precheckReadErr := false
	if execErr := c.WithMutationOperation(ctx, "apply", func(m *Mutation) error {
		journalRef = m.JournalRef()
		if err := req.Plan.VerifyDigest(); err != nil || req.Plan.Digest != approvedPlan.Digest {
			precheckFailed = true
			return errors.New("remediation plan changed after authorization")
		}
		live, pErr := req.Precheck(ctx)
		if pErr != nil {
			precheckFailed, precheckReadErr = true, true
			return fmt.Errorf("live precondition read failed: %w", pErr)
		}
		if vErr := VerifyPlanPreconditions(&approvedPlan, live); vErr != nil {
			precheckFailed = true
			return vErr
		}
		return req.Apply(ctx, m)
	}); execErr != nil {
		recon, outcome := ThreeWayUnknownState, "uncertain"
		if precheckFailed {
			outcome = "skipped"
			if !precheckReadErr {
				recon = ThreeWayConflictDetected
			}
		}
		if sErr := seal(recon, outcome, AssuranceUnknown); sErr != nil {
			return result, errors.Join(execErr, sErr)
		}
		return result, execErr
	}
	result.Executed = true

	// Never claim operational assurance without independent post-execution verification.
	recon := ThreeWayUnknownState
	level := AssuranceUnknown
	var verifyErr error
	if req.Verify != nil {
		post, posture, vErr := req.Verify(ctx)
		if vErr != nil {
			verifyErr = vErr
		} else {
			result.Verified = true
			result.PostReport = post
			result.Posture = posture
			if post != nil {
				recon = post.Status
			}
			if posture != nil {
				level = posture.LowestLevel
			}
		}
	}
	if sErr := seal(recon, "completed", level); sErr != nil {
		return result, errors.Join(verifyErr, sErr)
	}
	return result, verifyErr
}
