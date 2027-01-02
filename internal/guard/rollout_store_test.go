package guard

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestRolloutStateStoreAndTransitions(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	intentD := strings.Repeat("a", 64)
	planD := strings.Repeat("b", 64)

	s0, err := NewRolloutState(intentD, []RolloutTarget{
		{Cluster: "dev-1", Stage: RolloutDev},
		{Cluster: "staging-1", Stage: RolloutStaging},
		{Cluster: "prod-1", Stage: RolloutProduction},
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := s0.Verify(); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s0.Plan.Ready, []string{"dev-1"}) {
		t.Fatalf("expected dev-1 ready: %+v", s0.Plan)
	}

	// Unverified success keeps staging blocked.
	s1, err := UpdateRolloutTarget(s0, "dev-1", TargetSucceeded, false, planD, "applied", now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(s1.Plan.Ready) != 0 || s1.Plan.NextStage != RolloutDev {
		t.Fatalf("unverified dev should block staging: %+v", s1.Plan)
	}

	// Verified success unlocks staging.
	s2, err := UpdateRolloutTarget(s1, "dev-1", TargetSucceeded, true, planD, "verified", now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(s2.Plan.Ready, []string{"staging-1"}) {
		t.Fatalf("expected staging-1 unlocked: %+v", s2.Plan)
	}

	// Failure halts production and prevents silent transition away from failed.
	s3, err := UpdateRolloutTarget(s2, "staging-1", TargetFailed, false, planD, "proof failed", now.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !s3.Plan.Halted {
		t.Fatalf("expected halted rollout: %+v", s3.Plan)
	}
	if _, err := UpdateRolloutTarget(s3, "staging-1", TargetSucceeded, true, planD, "retry", now.Add(4*time.Minute)); err == nil || !strings.Contains(err.Error(), "cannot transition") {
		t.Fatalf("expected failed transition refusal, got %v", err)
	}

	// Exclusive initial save, overwrite guard, update save, and tamper detection.
	path := filepath.Join(t.TempDir(), "rollout-state.json")
	if err := SaveRolloutState(path, s0, false); err != nil {
		t.Fatal(err)
	}
	if err := SaveRolloutState(path, s0, false); err == nil {
		t.Fatal("expected overwrite refusal when overwrite=false")
	}
	if err := SaveRolloutState(path, s3, true); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRolloutState(path)
	if err != nil || !loaded.Plan.Halted || loaded.Digest != s3.Digest {
		t.Fatalf("reload mismatch: %+v err=%v", loaded, err)
	}
	if err := os.WriteFile(path, []byte(`{"version":1,"extra":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRolloutState(path); err == nil {
		t.Fatal("expected strict decode rejection")
	}
}
