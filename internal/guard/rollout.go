package guard

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

// Ordered fleet rollout stages preventing simultaneous uncontrolled production changes.
const (
	RolloutDev        = "dev"
	RolloutStaging    = "staging"
	RolloutCanary     = "canary"
	RolloutProduction = "production"
)

// Target statuses inside a coordinated fleet rollout.
const (
	TargetPending   = "pending"
	TargetReady     = "ready"
	TargetSucceeded = "succeeded"
	TargetFailed    = "failed"
	TargetHalted    = "halted"
)

// RolloutStageOrder defines the required progressive promotion order.
var rolloutStageOrder = []string{RolloutDev, RolloutStaging, RolloutCanary, RolloutProduction}

// RolloutTarget represents one cluster participating in a coordinated intent rollout.
type RolloutTarget struct {
	Cluster    string `json:"cluster"`
	Stage      string `json:"stage"`
	PlanDigest string `json:"planDigest,omitempty"`
	Status     string `json:"status"`
	Verified   bool   `json:"verified,omitempty"`
	Reason     string `json:"reason,omitempty"`
}

// RolloutInput defines the strict YAML/JSON input file for progressive fleet rollout evaluation.
type RolloutInput struct {
	IntentDigest string          `json:"intentDigest"`
	Targets      []RolloutTarget `json:"targets"`
}

// ParseRolloutInput strictly decodes a YAML or JSON rollout input file, rejecting unknown fields.
func ParseRolloutInput(b []byte) (*RolloutInput, error) {
	j, err := yaml.YAMLToJSONStrict(b)
	if err != nil {
		return nil, fmt.Errorf("rollout input is not valid YAML: %w", err)
	}
	in := &RolloutInput{}
	unknown, err := kjson.UnmarshalStrict(j, in)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return nil, fmt.Errorf("rollout input is invalid: %w", err)
	}
	return in, nil
}

// RolloutPlan summarizes which fleet targets are eligible to proceed next.
type RolloutPlan struct {
	IntentDigest string          `json:"intentDigest"`
	Targets      []RolloutTarget `json:"targets"`
	NextStage    string          `json:"nextStage,omitempty"`
	Ready        []string        `json:"ready"`
	Halted       bool            `json:"halted"`
	Complete     bool            `json:"complete"`
	Reason       string          `json:"reason,omitempty"`
}

// Text formats the rollout evaluation for terminal output.
func (p *RolloutPlan) Text() string {
	var b strings.Builder
	switch {
	case p.Halted:
		fmt.Fprintf(&b, "Rollout HALTED for intent %s: %s\n", shortDigest(p.IntentDigest), p.Reason)
	case p.Complete:
		fmt.Fprintf(&b, "Rollout COMPLETE for intent %s (%d targets verified).\n", shortDigest(p.IntentDigest), len(p.Targets))
	default:
		fmt.Fprintf(&b, "Rollout next stage=%s ready=%v (intent %s).\n", p.NextStage, p.Ready, shortDigest(p.IntentDigest))
	}
	for _, t := range p.Targets {
		fmt.Fprintf(&b, "  %-10s %-10s %-18s verified=%v", t.Stage, t.Status, t.Cluster, t.Verified)
		if t.Reason != "" {
			fmt.Fprintf(&b, " (%s)", t.Reason)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// EvaluateRollout deterministically computes which clusters may roll out next.
// Any failed target halts further promotion across all later targets, and no stage unlocks
// until every target in all earlier stages has both succeeded and been verified.
func EvaluateRollout(intentDigest string, targets []RolloutTarget) (*RolloutPlan, error) {
	if !validFingerprint(intentDigest) {
		return nil, errors.New("rollout requires a valid intent SHA-256 digest")
	}
	if len(targets) == 0 {
		return nil, errors.New("rollout requires at least one target cluster")
	}
	seen := map[string]bool{}
	cloned := make([]RolloutTarget, len(targets))
	copy(cloned, targets)
	for i, t := range cloned {
		if t.Cluster == "" {
			return nil, errors.New("rollout target cluster name is required")
		}
		if seen[t.Cluster] {
			return nil, fmt.Errorf("duplicate rollout target cluster %q", t.Cluster)
		}
		seen[t.Cluster] = true
		if !slices.Contains(rolloutStageOrder, t.Stage) {
			return nil, fmt.Errorf("invalid rollout stage %q for cluster %q", t.Stage, t.Cluster)
		}
		if t.Status == "" {
			cloned[i].Status = TargetPending
			t.Status = TargetPending
		}
		if !slices.Contains([]string{TargetPending, TargetReady, TargetSucceeded, TargetFailed, TargetHalted}, t.Status) {
			return nil, fmt.Errorf("invalid rollout status %q for cluster %q", t.Status, t.Cluster)
		}
	}
	slices.SortFunc(cloned, func(a, b RolloutTarget) int {
		if c := slices.Index(rolloutStageOrder, a.Stage) - slices.Index(rolloutStageOrder, b.Stage); c != 0 {
			return c
		}
		return strings.Compare(a.Cluster, b.Cluster)
	})

	plan := &RolloutPlan{
		IntentDigest: intentDigest,
		Targets:      cloned,
		Ready:        []string{},
	}

	// Failure isolation: halt all pending/ready targets immediately on any failure.
	for _, t := range cloned {
		if t.Status == TargetFailed {
			plan.Halted = true
			plan.Reason = fmt.Sprintf("cluster %s in stage %s failed", t.Cluster, t.Stage)
			for i := range plan.Targets {
				if plan.Targets[i].Status == TargetPending || plan.Targets[i].Status == TargetReady {
					plan.Targets[i].Status = TargetHalted
					plan.Targets[i].Reason = plan.Reason
				}
			}
			return plan, nil
		}
	}

	// Strict sequential stage promotion with mandatory verification gate.
	for _, stage := range rolloutStageOrder {
		var stageIdx []int
		for i, t := range plan.Targets {
			if t.Stage == stage {
				stageIdx = append(stageIdx, i)
			}
		}
		if len(stageIdx) == 0 {
			continue
		}
		stageDone := true
		for _, i := range stageIdx {
			t := &plan.Targets[i]
			if t.Status == TargetSucceeded && t.Verified {
				continue
			}
			stageDone = false
			if t.Status == TargetSucceeded && !t.Verified {
				t.Reason = "awaiting verification before promoting later stages"
				continue
			}
			if t.Status == TargetPending || t.Status == TargetReady {
				t.Status = TargetReady
				plan.Ready = append(plan.Ready, t.Cluster)
			}
		}
		if !stageDone {
			plan.NextStage = stage
			return plan, nil
		}
	}
	plan.Complete = true
	return plan, nil
}
