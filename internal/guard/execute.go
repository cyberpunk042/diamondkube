package guard

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ExecuteRequest bundles the exact inputs required to run an authorized RemediationPlan
// through the protected mutation lifecycle and produce a sealed EvidenceBundle.
type ExecuteRequest struct {
	IntentDigest     string
	Plan             *RemediationPlan
	Approval         *PlanApproval
	Policy           AuthorizationPolicy
	PreviousEvidence string
	EvidenceDir      string
	Exceptions       []ExceptionEvaluation
	Apply            func(context.Context, *Mutation) error
	Verify           func(context.Context) (*ThreeWayReport, *EffectivePosture, error)
	Now              func() time.Time
}

// ExecuteResult returns the authorization verdict, optional post-verification state,
// and a sealed tamper-evident EvidenceBundle for every completed, skipped or denied run.
type ExecuteResult struct {
	Authorization *AuthorizationResult `json:"authorization"`
	Executed      bool                 `json:"executed"`
	PostReport    *ThreeWayReport      `json:"postReport,omitempty"`
	Posture       *EffectivePosture    `json:"posture,omitempty"`
	Evidence      *EvidenceBundle      `json:"evidence"`
	EvidenceEntry *EvidenceEntry       `json:"evidenceEntry,omitempty"`
}

// ExecuteApprovedPlan gates req.Apply behind AuthorizeRemediation, executes inside
// WithMutationOperation, links the mutation journal reference, optionally verifies
// convergence, seals an EvidenceBundle, and appends it when req.EvidenceDir is set.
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

	auth, err := AuthorizeRemediation(req.Plan, clusterID, req.Approval, now, req.Policy)
	if err != nil {
		return nil, err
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
			PlanDigest:        req.Plan.Digest,
			ApprovalDigest:    auth.ApprovalDigest,
			MutationOutcome:   outcome,
			JournalRef:        journalRef,
			VerificationLevel: level,
			Exceptions:        req.Exceptions,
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
		return nil
	}

	if !auth.Allowed {
		recon := ThreeWayDriftDetected
		if req.Plan.OverallRisk == RiskUnknown {
			recon = ThreeWayUnknownState
		}
		if sErr := seal(recon, "skipped", AssuranceUnknown); sErr != nil {
			return result, sErr
		}
		return result, fmt.Errorf("remediation not authorized: %s", auth.Reason)
	}
	if len(req.Plan.Steps) == 0 {
		if sErr := seal(ThreeWayConverged, "skipped", AssuranceConfigured); sErr != nil {
			return result, sErr
		}
		return result, nil
	}
	if req.Apply == nil {
		return result, errors.New("execution requires an Apply callback")
	}

	if execErr := c.WithMutationOperation(ctx, "apply", func(m *Mutation) error {
		journalRef = m.JournalRef()
		return req.Apply(ctx, m)
	}); execErr != nil {
		if sErr := seal(ThreeWayUnknownState, "uncertain", AssuranceUnknown); sErr != nil {
			return result, errors.Join(execErr, sErr)
		}
		return result, execErr
	}
	result.Executed = true

	recon := ThreeWayDriftDetected
	level := AssuranceOperational
	var verifyErr error
	if req.Verify != nil {
		post, posture, vErr := req.Verify(ctx)
		if vErr != nil {
			verifyErr = vErr
			recon = ThreeWayUnknownState
			level = AssuranceUnknown
		} else {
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
