package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEvidenceStoreAndChain(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 20, 0, 0, 0, time.UTC)
	intentD := strings.Repeat("a", 64)

	if got, want := EvidenceNextTo(filepath.Join("tmp", "diamondkube.yaml")), filepath.Join("tmp", EvidenceFolder); got != want {
		t.Fatalf("EvidenceNextTo = %q, want %q", got, want)
	}
	if err := VerifyEvidenceChain(nil); err != nil {
		t.Fatalf("empty chain failed: %v", err)
	}

	b1, err := SealEvidence(EvidenceBundle{
		Cluster:           "prod",
		At:                now,
		IntentDigest:      intentD,
		Reconciliation:    ThreeWayDriftDetected,
		MutationOutcome:   "completed",
		VerificationLevel: AssuranceVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	b2, err := SealEvidence(EvidenceBundle{
		Cluster:           "prod",
		At:                now.Add(time.Minute),
		PreviousDigest:    b1.Digest,
		IntentDigest:      intentD,
		Reconciliation:    ThreeWayConverged,
		MutationOutcome:   "skipped",
		VerificationLevel: AssuranceVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyEvidenceChain([]*EvidenceBundle{b1, b2}); err != nil {
		t.Fatalf("valid chain failed: %v", err)
	}

	// Chain invariant rejections.
	otherCluster, err := SealEvidence(EvidenceBundle{
		Cluster:           "staging",
		At:                now.Add(time.Minute),
		PreviousDigest:    b1.Digest,
		IntentDigest:      intentD,
		Reconciliation:    ThreeWayConverged,
		VerificationLevel: AssuranceVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	backward, err := SealEvidence(EvidenceBundle{
		Cluster:           "prod",
		At:                now.Add(-time.Minute),
		PreviousDigest:    b1.Digest,
		IntentDigest:      intentD,
		Reconciliation:    ThreeWayConverged,
		VerificationLevel: AssuranceVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		chain []*EvidenceBundle
		want  string
	}{
		{"nil entry", []*EvidenceBundle{nil}, "required"},
		{"first has prev", []*EvidenceBundle{b2}, "previous digest"},
		{"broken link", []*EvidenceBundle{b1, b1}, "previous digest"},
		{"mixed cluster", []*EvidenceBundle{b1, otherCluster}, "another cluster"},
		{"backward time", []*EvidenceBundle{b1, backward}, "precedes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := VerifyEvidenceChain(tc.chain); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}

	// Absent store returns nil, nil; invalid append must not create directory.
	dir := filepath.Join(t.TempDir(), EvidenceFolder)
	if chain, err := LoadEvidenceChain(dir); err != nil || chain != nil {
		t.Fatalf("LoadEvidenceChain(absent) = (%v, %v), want (nil, nil)", chain, err)
	}
	if _, err := AppendEvidence(dir, b2); err == nil || !strings.Contains(err.Error(), "previous digest") {
		t.Fatalf("expected unlinked first bundle rejection, got %v", err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("invalid append should not create dir, stat err=%v", err)
	}

	// Append and reload two chained bundles.
	e1, err := AppendEvidence(dir, b1)
	if err != nil {
		t.Fatal(err)
	}
	if e1.Seq != 1 || e1.Digest != b1.Digest || e1.File != evidenceFile(1, b1.Digest) {
		t.Fatalf("unexpected entry 1: %+v", e1)
	}
	if _, err := AppendEvidence(dir, b1); err == nil || !strings.Contains(err.Error(), "previous digest") {
		t.Fatalf("expected duplicate/unlinked append rejection, got %v", err)
	}
	e2, err := AppendEvidence(dir, b2)
	if err != nil {
		t.Fatal(err)
	}
	if e2.Seq != 2 || e2.PreviousDigest != b1.Digest {
		t.Fatalf("unexpected entry 2: %+v", e2)
	}
	loaded, err := LoadEvidenceChain(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 2 || loaded[0].Digest != b1.Digest || loaded[1].Digest != b2.Digest {
		t.Fatalf("unexpected loaded chain: %+v", loaded)
	}

	// Store integrity failures.
	extra := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(extra, []byte("stray"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEvidenceChain(dir); err == nil || !strings.Contains(err.Error(), "unexpected entry") {
		t.Fatalf("expected unexpected file error, got %v", err)
	}
	_ = os.Remove(extra)

	badSubdir := filepath.Join(dir, evidenceFile(3, strings.Repeat("0", 64)))
	if err := os.Mkdir(badSubdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEvidenceChain(dir); err == nil || !strings.Contains(err.Error(), "regular file") {
		t.Fatalf("expected non-regular entry error, got %v", err)
	}
	_ = os.Remove(badSubdir)

	// Renamed file mismatch.
	src := filepath.Join(dir, e2.File)
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	renamed := filepath.Join(dir, evidenceFile(2, strings.Repeat("f", 64)))
	if err := os.Rename(src, renamed); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEvidenceChain(dir); err == nil || !strings.Contains(err.Error(), "does not match expected") {
		t.Fatalf("expected filename mismatch error, got %v", err)
	}
	_ = os.Rename(renamed, src)

	// Unknown field rejected by strict JSON decoding.
	strictFile := strings.Replace(string(raw), `"version": 1`, `"version": 1, "extra": true`, 1)
	if err := os.WriteFile(src, []byte(strictFile), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEvidenceChain(dir); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Fatalf("expected strict JSON rejection, got %v", err)
	}
	if err := os.WriteFile(src, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// Sequence gap rejected.
	if err := os.Remove(filepath.Join(dir, e1.File)); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEvidenceChain(dir); err == nil || !strings.Contains(err.Error(), "gap") {
		t.Fatalf("expected sequence gap error, got %v", err)
	}
}
