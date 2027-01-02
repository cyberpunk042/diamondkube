package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestControlRevisionStoreAndDiff(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), IntentRevisionsFolder)
	t0 := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)

	intent, err := ParseSecurityIntent([]byte(`
apiVersion: diamondkube.io/v1alpha1
kind: SecurityIntent
metadata:
  name: prod
spec:
  scope:
    namespaces: [payments]
  protection:
    admission: strict
    network: default-deny
`))
	if err != nil {
		t.Fatal(err)
	}
	intentD, err := intent.Digest()
	if err != nil {
		t.Fatal(err)
	}

	r1, err := AppendControlRevision(dir, ControlRevision{
		At:                t0,
		Cluster:           "prod-1",
		IntentDigest:      intentD,
		Intent:            intent,
		CompilerVersion:   1,
		Capabilities:      IntentCapabilities{Network: "cilium"},
		PlanDigest:        strings.Repeat("1", 64),
		ApprovalDigests:   []string{strings.Repeat("a", 64)},
		Approvers:         []string{"alice"},
		VerificationLevel: AssuranceOperational,
	})
	if err != nil || r1.Seq != 1 || r1.ParentDigest != "" {
		t.Fatalf("unexpected r1: %+v err=%v", r1, err)
	}
	r2, err := AppendControlRevision(dir, ControlRevision{
		At:                t0.Add(time.Minute),
		Cluster:           "prod-1",
		IntentDigest:      intentD,
		Capabilities:      IntentCapabilities{Network: "cilium", Mesh: "istio"},
		PlanDigest:        strings.Repeat("2", 64),
		ApprovalDigests:   []string{strings.Repeat("b", 64), strings.Repeat("a", 64)},
		Approvers:         []string{"bob", "alice"},
		JournalRef:        "kube-system/j1",
		EvidenceDigest:    strings.Repeat("e", 64),
		VerificationLevel: AssuranceVerified,
	})
	if err != nil || r2.Seq != 2 || r2.ParentDigest != r1.Digest {
		t.Fatalf("unexpected r2: %+v err=%v", r2, err)
	}
	diff, err := DiffControlRevisions(r1, r2)
	if err != nil {
		t.Fatal(err)
	}
	if diff.IntentChanged || !diff.PlanChanged || !diff.AssuranceChanged || !diff.ApproversChanged || len(diff.CapabilitiesDelta) != 1 {
		t.Fatalf("unexpected diff: %+v", diff)
	}

	chain, err := LoadControlRevisionChain(dir)
	if err != nil || len(chain) != 2 {
		t.Fatalf("expected 2 revisions, got %d err=%v", len(chain), err)
	}

	// Cross-cluster append refused.
	if _, err := AppendControlRevision(dir, ControlRevision{At: t0.Add(2 * time.Minute), Cluster: "other", IntentDigest: intentD}); err == nil {
		t.Fatal("expected cross-cluster append refusal")
	}

	// Stray file fails closed.
	if err := os.WriteFile(filepath.Join(dir, "stray.txt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadControlRevisionChain(dir); err == nil {
		t.Fatal("expected unexpected entry error")
	}
}
