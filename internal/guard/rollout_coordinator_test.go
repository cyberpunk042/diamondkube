package guard

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCoordinateRolloutStagesIsolationAndDurability(t *testing.T) {
	t.Parallel()
	intentD := strings.Repeat("c", 64)
	t0 := time.Date(2027, 1, 2, 1, 0, 0, 0, time.UTC)
	statePath := filepath.Join(t.TempDir(), "rollout.json")

	s0, err := NewRolloutState(intentD, []RolloutTarget{
		{Cluster: "dev-1", Stage: RolloutDev},
		{Cluster: "prod-1", Stage: RolloutProduction},
		{Cluster: "prod-2", Stage: RolloutProduction},
	}, t0)
	if err != nil {
		t.Fatal(err)
	}

	// DryRun reports ready target without invoking Execute or writing state file.
	dry, err := CoordinateRollout(context.Background(), RolloutCoordinatorConfig{
		State:  s0,
		DryRun: true,
	})
	if err != nil || len(dry.Attempted) != 1 || dry.Attempted[0] != "dev-1" {
		t.Fatalf("unexpected dry-run result: %+v err=%v", dry, err)
	}

	// Unverified dev success must NOT unlock production.
	r1, err := CoordinateRollout(context.Background(), RolloutCoordinatorConfig{
		State:     s0,
		StatePath: statePath,
		Now:       func() time.Time { return t0.Add(time.Minute) },
		Execute: func(context.Context, RolloutTarget, string) RolloutStepResult {
			return RolloutStepResult{Succeeded: true, Verified: false}
		},
	})
	if err != nil || r1.Complete || r1.Halted || len(r1.State.Plan.Ready) != 0 {
		t.Fatalf("unverified success should block later stage: %+v err=%v", r1, err)
	}

	// Verified dev unlocks production; MaxReady=1 runs only prod-1 and persists state.
	sDevOK, err := UpdateRolloutTarget(s0, "dev-1", TargetSucceeded, true, strings.Repeat("1", 64), "verified", t0.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	r2, err := CoordinateRollout(context.Background(), RolloutCoordinatorConfig{
		State:     sDevOK,
		StatePath: statePath,
		MaxReady:  1,
		Now:       func() time.Time { return t0.Add(3 * time.Minute) },
		Execute: func(_ context.Context, tgt RolloutTarget, _ string) RolloutStepResult {
			calls = append(calls, tgt.Cluster)
			return RolloutStepResult{Succeeded: false, Reason: "boom"}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !r2.Halted || len(calls) != 1 || calls[0] != "prod-1" {
		t.Fatalf("expected immediate halt after prod-1 failure: halted=%v calls=%v", r2.Halted, calls)
	}
	loaded, err := LoadRolloutState(statePath)
	if err != nil || !loaded.Plan.Halted {
		t.Fatalf("expected halted state persisted to disk: %+v err=%v", loaded, err)
	}

	// Subsequent pass on halted state must execute nothing.
	r3, err := CoordinateRollout(context.Background(), RolloutCoordinatorConfig{
		State: r2.State,
		Execute: func(context.Context, RolloutTarget, string) RolloutStepResult {
			t.Fatal("must not execute on halted rollout")
			return RolloutStepResult{}
		},
	})
	if err != nil || !r3.Halted || len(r3.Attempted) != 0 {
		t.Fatalf("expected no-op on halted rollout: %+v err=%v", r3, err)
	}
}
