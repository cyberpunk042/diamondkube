package guard

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// RolloutStepResult captures the outcome reported by a RolloutExecutor for one cluster.
type RolloutStepResult struct {
	PlanDigest string `json:"planDigest,omitempty"`
	Succeeded  bool   `json:"succeeded"`
	Verified   bool   `json:"verified"`
	Reason     string `json:"reason,omitempty"`
}

// RolloutCoordinatorConfig drives one crash-safe, stage-gated rollout pass across
// currently eligible targets inside a persisted RolloutState.
type RolloutCoordinatorConfig struct {
	State     *RolloutState
	StatePath string // optional file path saved after every target attempt
	MaxReady  int    // optional cap on how many ready targets run per pass (0 = all in current stage)
	DryRun    bool
	Now       func() time.Time
	Execute   func(context.Context, RolloutTarget, string) RolloutStepResult
}

// CoordinateRolloutResult summarizes one rollout coordination pass.
type CoordinateRolloutResult struct {
	State     *RolloutState
	Attempted []string
	Halted    bool
	Complete  bool
	DryRun    bool
}

// CoordinateRollout executes at most the ready targets in the current unblocked stage,
// saves RolloutState after every attempt, stops immediately on any failure (per-cluster
// failure isolation), and refuses to advance past unverified targets.
func CoordinateRollout(ctx context.Context, cfg RolloutCoordinatorConfig) (*CoordinateRolloutResult, error) {
	if err := cfg.State.Verify(); err != nil {
		return nil, err
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	state := cfg.State
	plan := state.Plan
	res := &CoordinateRolloutResult{
		State:    state,
		Halted:   plan.Halted,
		Complete: plan.Complete,
		DryRun:   cfg.DryRun,
	}
	if plan.Halted || plan.Complete || len(plan.Ready) == 0 {
		return res, nil
	}
	if cfg.DryRun {
		limit := len(plan.Ready)
		if cfg.MaxReady > 0 && cfg.MaxReady < limit {
			limit = cfg.MaxReady
		}
		res.Attempted = append([]string(nil), plan.Ready[:limit]...)
		return res, nil
	}
	if cfg.Execute == nil {
		return nil, errors.New("rollout coordinator requires an Execute hook unless DryRun is true")
	}

	readyByName := map[string]RolloutTarget{}
	for _, t := range plan.Targets {
		if t.Status == TargetReady {
			readyByName[t.Cluster] = t
		}
	}
	limit := len(plan.Ready)
	if cfg.MaxReady > 0 && cfg.MaxReady < limit {
		limit = cfg.MaxReady
	}

	for _, name := range plan.Ready[:limit] {
		if err := ctx.Err(); err != nil {
			return res, err
		}
		target := readyByName[name]
		step := cfg.Execute(ctx, target, state.IntentDigest)
		res.Attempted = append(res.Attempted, name)

		status := TargetFailed
		verified := false
		reason := step.Reason
		if step.Succeeded {
			status = TargetSucceeded
			verified = step.Verified
			if !verified && reason == "" {
				reason = "succeeded without independent verification"
			}
		} else if reason == "" {
			reason = "execution failed"
		}
		next, err := UpdateRolloutTarget(state, name, status, verified, step.PlanDigest, reason, now())
		if err != nil {
			return res, fmt.Errorf("update rollout target %s: %w", name, err)
		}
		state = next
		res.State = state
		res.Halted = state.Plan.Halted
		res.Complete = state.Plan.Complete
		if cfg.StatePath != "" {
			if err := SaveRolloutState(cfg.StatePath, state, true); err != nil {
				return res, fmt.Errorf("save rollout state after %s: %w", name, err)
			}
		}
		if status == TargetFailed {
			return res, nil
		}
	}
	return res, nil
}
