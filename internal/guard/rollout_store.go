package guard

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

const (
	rolloutStateVersion = 1
	maxRolloutStateSize = 1024 * 1024
)

// RolloutState persists a progressive multi-cluster rollout's target statuses, evaluated
// stage plan, and tamper-evident SHA-256 digest across CLI invocations.
type RolloutState struct {
	Version      int             `json:"version"`
	IntentDigest string          `json:"intentDigest"`
	UpdatedAt    time.Time       `json:"updatedAt"`
	Targets      []RolloutTarget `json:"targets"`
	Plan         *RolloutPlan    `json:"plan"`
	Digest       string          `json:"digest"`
}

// rolloutDigest computes the canonical SHA-256 of s without its Digest field.
func (s *RolloutState) rolloutDigest() (string, error) {
	c := *s
	c.Digest = ""
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum), nil
}

// Verify checks structural invariants, plan consistency, and the canonical SHA-256 digest.
func (s *RolloutState) Verify() error {
	if s == nil {
		return errors.New("rollout state is required")
	}
	if s.Version != rolloutStateVersion || s.UpdatedAt.IsZero() {
		return errors.New("rollout state is missing required version or timestamp")
	}
	if _, err := EvaluateRollout(s.IntentDigest, s.Targets); err != nil {
		return err
	}
	if s.Plan == nil {
		return errors.New("rollout state is missing evaluated plan")
	}
	want, err := s.rolloutDigest()
	if err != nil {
		return err
	}
	if s.Digest != want {
		return errors.New("rollout state digest does not match its contents")
	}
	return nil
}

// NewRolloutState initializes and seals a RolloutState from an intent digest and target list.
func NewRolloutState(intentDigest string, targets []RolloutTarget, now time.Time) (*RolloutState, error) {
	plan, err := EvaluateRollout(intentDigest, targets)
	if err != nil {
		return nil, err
	}
	at := now.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	s := &RolloutState{
		Version:      rolloutStateVersion,
		IntentDigest: intentDigest,
		UpdatedAt:    at,
		Targets:      slices.Clone(plan.Targets),
		Plan:         plan,
	}
	d, err := s.rolloutDigest()
	if err != nil {
		return nil, err
	}
	s.Digest = d
	return s, nil
}

// UpdateRolloutTarget updates one cluster's status inside a verified RolloutState and
// returns a new sealed RolloutState with recomputed stage gates and failure isolation.
// Failed targets cannot silently transition away without starting a new rollout state.
func UpdateRolloutTarget(s *RolloutState, cluster, status string, verified bool, planDigest, reason string, now time.Time) (*RolloutState, error) {
	if err := s.Verify(); err != nil {
		return nil, err
	}
	if planDigest != "" && !validFingerprint(planDigest) {
		return nil, errors.New("rollout target planDigest must be a valid SHA-256 digest")
	}
	next := slices.Clone(s.Targets)
	idx := -1
	for i, t := range next {
		if t.Cluster == cluster {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("unknown rollout target cluster %q", cluster)
	}
	if next[idx].Status == TargetFailed && status != TargetFailed {
		return nil, fmt.Errorf("failed rollout target %q cannot transition to %q; start a new rollout", cluster, status)
	}
	next[idx].Status = status
	next[idx].Verified = verified
	if planDigest != "" {
		next[idx].PlanDigest = planDigest
	}
	next[idx].Reason = reason
	return NewRolloutState(s.IntentDigest, next, now)
}

// ParseRolloutState strictly decodes and verifies a YAML or JSON RolloutState.
func ParseRolloutState(b []byte) (*RolloutState, error) {
	if len(b) > maxRolloutStateSize {
		return nil, errors.New("rollout state file exceeds maximum size")
	}
	j, err := yaml.YAMLToJSONStrict(b)
	if err != nil {
		return nil, fmt.Errorf("rollout state is not valid YAML: %w", err)
	}
	s := &RolloutState{}
	unknown, err := kjson.UnmarshalStrict(j, s)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return nil, fmt.Errorf("rollout state is invalid: %w", err)
	}
	if err := s.Verify(); err != nil {
		return nil, err
	}
	return s, nil
}

// SaveRolloutState atomically writes a verified RolloutState (0600) via os.OpenRoot,
// refusing symlinks. When overwrite is false, existing files are never replaced.
func SaveRolloutState(path string, s *RolloutState, overwrite bool) error {
	if err := s.Verify(); err != nil {
		return err
	}
	if !overwrite {
		return writeExclusiveJSON(path, s, maxRolloutStateSize)
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if len(data) > maxRolloutStateSize {
		return errors.New("rollout state exceeds maximum size")
	}
	dir, base := filepath.Dir(path), filepath.Base(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	if info, err := root.Lstat(base); err == nil && !info.Mode().IsRegular() {
		return fmt.Errorf("rollout state path %q is not a regular file", base)
	}
	f, err := root.OpenFile(base, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// LoadRolloutState reads and verifies a bounded regular RolloutState file through os.Root.
func LoadRolloutState(path string) (*RolloutState, error) {
	b, err := readBoundedFile("rollout state", path, maxRolloutStateSize)
	if err != nil {
		return nil, err
	}
	return ParseRolloutState(b)
}
