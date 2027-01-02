package guard

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEvidenceAnchorSignAndVerify(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 21, 0, 0, 0, time.UTC)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intentD := strings.Repeat("a", 64)
	b1, err := SealEvidence(EvidenceBundle{
		Cluster: "prod", At: now, IntentDigest: intentD,
		Reconciliation: ThreeWayDriftDetected, VerificationLevel: AssuranceObserved,
	})
	if err != nil {
		t.Fatal(err)
	}
	b2, err := SealEvidence(EvidenceBundle{
		Cluster: "prod", At: now.Add(time.Minute), PreviousDigest: b1.Digest, IntentDigest: intentD,
		Reconciliation: ThreeWayConverged, VerificationLevel: AssuranceVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	chain := []*EvidenceBundle{b1, b2}

	anchor, err := AnchorEvidenceChain(chain, priv, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := anchor.VerifyChain(chain, []ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("valid anchor failed VerifyChain: %v", err)
	}
	// Truncation, untrusted key, and rebuilt replacement chain must all fail.
	if err := anchor.VerifyChain([]*EvidenceBundle{b1}, []ed25519.PublicKey{pub}); err == nil || !strings.Contains(err.Error(), "count mismatch") {
		t.Fatalf("truncated chain passed anchor check: %v", err)
	}
	if err := anchor.VerifyChain(chain, []ed25519.PublicKey{otherPub}); err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("untrusted anchor key accepted: %v", err)
	}
	rebuilt, err := SealEvidence(EvidenceBundle{
		Cluster: "prod", At: now.Add(2 * time.Minute), PreviousDigest: b1.Digest, IntentDigest: intentD,
		Reconciliation: ThreeWayConverged, VerificationLevel: AssuranceVerified,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := anchor.VerifyChain([]*EvidenceBundle{b1, rebuilt}, []ed25519.PublicKey{pub}); err == nil || !strings.Contains(err.Error(), "head digest") {
		t.Fatalf("rebuilt chain passed anchor check: %v", err)
	}

	// Exclusive save/load round-trip.
	path := filepath.Join(t.TempDir(), "anchor.json")
	if err := SaveEvidenceAnchor(path, anchor); err != nil {
		t.Fatal(err)
	}
	if err := SaveEvidenceAnchor(path, anchor); err == nil {
		t.Fatal("expected SaveEvidenceAnchor overwrite refusal")
	}
	loaded, err := LoadEvidenceAnchor(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.VerifyChain(chain, []ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("reloaded anchor failed: %v", err)
	}
	if _, err := AnchorEvidenceChain(nil, priv, now); err == nil {
		t.Fatal("expected empty chain anchor rejection")
	}
}
