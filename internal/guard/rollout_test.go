package guard

import (
	"slices"
	"strings"
	"testing"
)

func TestEvaluateRolloutProgressiveGatesAndIsolation(t *testing.T) {
	t.Parallel()
	digest := strings.Repeat("a", 64)

	// Stage 1 (dev) opens first; production must not be ready.
	p1, err := EvaluateRollout(digest, []RolloutTarget{
		{Cluster: "prod-1", Stage: RolloutProduction},
		{Cluster: "canary-1", Stage: RolloutCanary},
		{Cluster: "staging-1", Stage: RolloutStaging},
		{Cluster: "dev-1", Stage: RolloutDev},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p1.Halted || p1.Complete || p1.NextStage != RolloutDev || !slices.Equal(p1.Ready, []string{"dev-1"}) {
		t.Fatalf("unexpected initial rollout plan: %+v", p1)
	}

	// Succeeded but unverified dev MUST block staging.
	p2, err := EvaluateRollout(digest, []RolloutTarget{
		{Cluster: "dev-1", Stage: RolloutDev, Status: TargetSucceeded, Verified: false},
		{Cluster: "staging-1", Stage: RolloutStaging},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p2.NextStage != RolloutDev || len(p2.Ready) != 0 {
		t.Fatalf("unverified dev should block staging: %+v", p2)
	}

	// Verified dev unlocks staging (while canary stays pending).
	p3, err := EvaluateRollout(digest, []RolloutTarget{
		{Cluster: "dev-1", Stage: RolloutDev, Status: TargetSucceeded, Verified: true},
		{Cluster: "staging-1", Stage: RolloutStaging},
		{Cluster: "canary-1", Stage: RolloutCanary},
	})
	if err != nil {
		t.Fatal(err)
	}
	if p3.NextStage != RolloutStaging || !slices.Equal(p3.Ready, []string{"staging-1"}) {
		t.Fatalf("expected staging unlocked: %+v", p3)
	}

	// Any failure halts all pending targets immediately.
	p4, err := EvaluateRollout(digest, []RolloutTarget{
		{Cluster: "dev-1", Stage: RolloutDev, Status: TargetSucceeded, Verified: true},
		{Cluster: "staging-1", Stage: RolloutStaging, Status: TargetFailed, Reason: "proof failed"},
		{Cluster: "canary-1", Stage: RolloutCanary},
		{Cluster: "prod-1", Stage: RolloutProduction},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p4.Halted || len(p4.Ready) != 0 || !strings.Contains(p4.Text(), "HALTED") {
		t.Fatalf("expected halted rollout: %+v", p4)
	}
	for _, tgt := range p4.Targets {
		if (tgt.Cluster == "canary-1" || tgt.Cluster == "prod-1") && tgt.Status != TargetHalted {
			t.Errorf("expected %s halted, got %s", tgt.Cluster, tgt.Status)
		}
	}

	// All verified completes the rollout.
	p5, err := EvaluateRollout(digest, []RolloutTarget{
		{Cluster: "dev-1", Stage: RolloutDev, Status: TargetSucceeded, Verified: true},
		{Cluster: "prod-1", Stage: RolloutProduction, Status: TargetSucceeded, Verified: true},
	})
	if err != nil || !p5.Complete || !strings.Contains(p5.Text(), "COMPLETE") {
		t.Fatalf("expected complete rollout: %+v err=%v", p5, err)
	}

	// Validation errors.
	if _, err := EvaluateRollout("bad-digest", []RolloutTarget{{Cluster: "a", Stage: RolloutDev}}); err == nil {
		t.Fatal("expected invalid digest error")
	}
	if _, err := EvaluateRollout(digest, nil); err == nil {
		t.Fatal("expected empty targets error")
	}
	if _, err := EvaluateRollout(digest, []RolloutTarget{{Cluster: "a", Stage: RolloutDev}, {Cluster: "a", Stage: RolloutStaging}}); err == nil {
		t.Fatal("expected duplicate cluster error")
	}
	if _, err := EvaluateRollout(digest, []RolloutTarget{{Cluster: "a", Stage: "prod-ish"}}); err == nil {
		t.Fatal("expected invalid stage error")
	}

	in, err := ParseRolloutInput([]byte("intentDigest: " + digest + "\ntargets:\n  - cluster: dev-1\n    stage: dev\n"))
	if err != nil || in.IntentDigest != digest || len(in.Targets) != 1 || in.Targets[0].Cluster != "dev-1" {
		t.Fatalf("ParseRolloutInput unexpected result: %+v err=%v", in, err)
	}
	if _, err := ParseRolloutInput([]byte("intentDigest: " + digest + "\nextra: true\ntargets: []\n")); err == nil {
		t.Fatal("expected unknown field rejection")
	}
}
