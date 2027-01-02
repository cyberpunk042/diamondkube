package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProvenanceStoreAndExecutionBridge(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 22, 0, 0, 0, time.UTC)
	intentD := strings.Repeat("1", 64)
	planD := strings.Repeat("2", 64)
	apprD := strings.Repeat("3", 64)
	evD := strings.Repeat("4", 64)

	if got, want := ProvenanceNextTo(filepath.Join("tmp", "diamondkube.yaml")), filepath.Join("tmp", ProvenanceFolder); got != want {
		t.Fatalf("ProvenanceNextTo = %q, want %q", got, want)
	}
	dir := filepath.Join(t.TempDir(), ProvenanceFolder)
	if ch, err := LoadProvenanceChain(dir); err != nil || ch != nil {
		t.Fatalf("absent store: got (%v, %v), want (nil, nil)", ch, err)
	}

	// Build from ExecuteResult + CompiledIntent + PlanApproval and append two chained entries.
	compiled := &CompiledIntent{CompilerVersion: 1, Capabilities: IntentCapabilities{Network: "cilium", Runtime: "Tetragon"}}
	execRes := &ExecuteResult{
		Evidence: &EvidenceBundle{
			Cluster:           "prod",
			At:                now,
			PlanDigest:        planD,
			ApprovalDigest:    apprD,
			JournalRef:        "holder-1/uid-1",
			Digest:            evD,
			VerificationLevel: AssuranceVerified,
		},
	}
	p1, err := ProvenanceFromExecution(intentD, compiled, &PlanApproval{Approver: "alice"}, execRes)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := AppendProvenance(dir, p1)
	if err != nil {
		t.Fatal(err)
	}
	if s1.Seq != 1 || s1.Approver != "alice" || s1.Capabilities.Network != "cilium" || s1.JournalRef != "holder-1/uid-1" {
		t.Fatalf("unexpected sealed entry 1: %+v", s1)
	}
	p2 := p1
	p2.At = now.Add(time.Minute)
	s2, err := AppendProvenance(dir, p2)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Seq != 2 || s2.PreviousDigest != s1.Digest {
		t.Fatalf("unexpected chained entry 2: %+v", s2)
	}
	loaded, err := LoadProvenanceChain(dir)
	if err != nil || len(loaded) != 2 || loaded[1].Digest != s2.Digest {
		t.Fatalf("reload mismatch: len=%d err=%v", len(loaded), err)
	}

	// Reject mixed cluster, backward timestamp, and unexpected files.
	wrongCluster := p2
	wrongCluster.Cluster = "staging"
	if _, err := AppendProvenance(dir, wrongCluster); err == nil || !strings.Contains(err.Error(), "another cluster") {
		t.Fatalf("expected mixed cluster rejection, got %v", err)
	}
	backward := p2
	backward.At = now.Add(-time.Minute)
	if _, err := AppendProvenance(dir, backward); err == nil || !strings.Contains(err.Error(), "precedes") {
		t.Fatalf("expected backward timestamp rejection, got %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "extra.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadProvenanceChain(dir); err == nil || !strings.Contains(err.Error(), "unexpected entry") {
		t.Fatalf("expected unexpected file rejection, got %v", err)
	}
	if _, err := ProvenanceFromExecution(intentD, compiled, nil, nil); err == nil {
		t.Fatal("expected nil ExecuteResult rejection")
	}
}
