package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEvidenceRetentionPlanArchiveAndPrune(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), EvidenceFolder)
	base := time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC)
	intentD := strings.Repeat("a", 64)

	var prev string
	for i := range 3 {
		b, err := SealEvidence(EvidenceBundle{
			Cluster:           "prod",
			At:                base.Add(time.Duration(i*15) * 24 * time.Hour),
			PreviousDigest:    prev,
			IntentDigest:      intentD,
			Reconciliation:    ThreeWayConverged,
			VerificationLevel: AssuranceVerified,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := AppendEvidence(dir, b); err != nil {
			t.Fatal(err)
		}
		prev = b.Digest
	}

	now := base.Add(60 * 24 * time.Hour)
	// Plan keeps at least 2 newest entries; only seq 1 (60 days old) is eligible.
	plan, err := PlanEvidenceRetention(dir, 30, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Total != 3 || len(plan.Keep) != 2 || len(plan.Prune) != 1 || plan.Prune[0].Seq != 1 {
		t.Fatalf("unexpected retention plan: %+v", plan)
	}
	if !strings.Contains(plan.Text(), "prune=1") {
		t.Errorf("unexpected plan text:\n%s", plan.Text())
	}

	archPath := filepath.Join(t.TempDir(), "evidence-archive.json")
	// Wrong digest refuses to archive or delete anything.
	if _, _, err := ArchiveAndPruneEvidence(dir, archPath, 30, 2, strings.Repeat("0", 64), now); err == nil {
		t.Fatal("expected stale confirmDigest rejection")
	}

	arch, _, err := ArchiveAndPruneEvidence(dir, archPath, 30, 2, plan.Digest, now)
	if err != nil || arch.Count != 1 {
		t.Fatalf("expected 1 archived bundle: arch=%+v err=%v", arch, err)
	}
	if _, err := os.Stat(archPath); err != nil {
		t.Fatalf("expected archive file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, plan.Prune[0].File)); !os.IsNotExist(err) {
		t.Fatalf("expected pruned file removed, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, plan.Keep[0].File)); err != nil {
		t.Fatalf("expected kept file preserved: %v", err)
	}
}
