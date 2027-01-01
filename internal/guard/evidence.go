package guard

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"
)

const evidenceVersion = 1

// EvidenceBundle links one cycle's intent, reconciliation, plan, approval, mutation outcome,
// exception evaluations and effective assurance level into a tamper-evident SHA-256 record.
// Optional PreviousDigest chains sequential bundles over time.
type EvidenceBundle struct {
	Version           int                   `json:"version"`
	Cluster           string                `json:"cluster"`
	At                time.Time             `json:"at"`
	PreviousDigest    string                `json:"previousDigest,omitempty"`
	IntentDigest      string                `json:"intentDigest"`
	Reconciliation    string                `json:"reconciliation"`
	PlanDigest        string                `json:"planDigest,omitempty"`
	ApprovalDigest    string                `json:"approvalDigest,omitempty"`
	MutationOutcome   string                `json:"mutationOutcome,omitempty"`
	JournalRef        string                `json:"journalRef,omitempty"`
	VerificationLevel string                `json:"verificationLevel"`
	Exceptions        []ExceptionEvaluation `json:"exceptions,omitempty"`
	Digest            string                `json:"digest"`
}

// evidenceHash computes the canonical SHA-256 of the bundle without its Digest field.
func (e *EvidenceBundle) evidenceHash() (string, error) {
	c := *e
	c.Digest = ""
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum), nil
}

// validateFields checks structural invariants, optional SHA-256 links and valid enum values.
func (e *EvidenceBundle) validateFields() error {
	if e == nil {
		return errors.New("evidence bundle is required")
	}
	if e.Version != evidenceVersion || e.Cluster == "" || e.At.IsZero() {
		return errors.New("evidence bundle is missing required version, cluster or timestamp")
	}
	if !validFingerprint(e.IntentDigest) {
		return errors.New("evidence bundle requires a valid intent SHA-256 digest")
	}
	for _, link := range []struct {
		name, value string
	}{
		{"previousDigest", e.PreviousDigest},
		{"planDigest", e.PlanDigest},
		{"approvalDigest", e.ApprovalDigest},
	} {
		if link.value != "" && !validFingerprint(link.value) {
			return fmt.Errorf("evidence bundle has invalid %s", link.name)
		}
	}
	if !slices.Contains([]string{ThreeWayConverged, ThreeWayDriftDetected, ThreeWayConflictDetected, ThreeWayUnknownState}, e.Reconciliation) {
		return fmt.Errorf("invalid reconciliation status %q", e.Reconciliation)
	}
	if e.MutationOutcome != "" && !slices.Contains([]string{"completed", "uncertain", "not-recorded", "skipped"}, e.MutationOutcome) {
		return fmt.Errorf("invalid mutation outcome %q", e.MutationOutcome)
	}
	if !slices.Contains([]string{AssuranceUnknown, AssuranceConfigured, AssuranceOperational, AssuranceObserved, AssuranceVerified}, e.VerificationLevel) {
		return fmt.Errorf("invalid verification level %q", e.VerificationLevel)
	}
	return nil
}

// Verify checks all fields and confirms Digest matches the canonical bundle contents.
func (e *EvidenceBundle) Verify() error {
	if err := e.validateFields(); err != nil {
		return err
	}
	want, err := e.evidenceHash()
	if err != nil {
		return err
	}
	if e.Digest != want {
		return errors.New("evidence bundle digest does not match its contents")
	}
	return nil
}

// SealEvidence validates b, normalizes its timestamp to UTC, clones Exceptions, and computes Digest.
func SealEvidence(b EvidenceBundle) (*EvidenceBundle, error) {
	b.Version = evidenceVersion
	if b.At.IsZero() {
		b.At = time.Now().UTC()
	} else {
		b.At = b.At.UTC()
	}
	if len(b.Exceptions) > 0 {
		b.Exceptions = slices.Clone(b.Exceptions)
	}
	if err := b.validateFields(); err != nil {
		return nil, err
	}
	digest, err := b.evidenceHash()
	if err != nil {
		return nil, err
	}
	b.Digest = digest
	return &b, nil
}
