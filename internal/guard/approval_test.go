package guard

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAuthorizeRemediation(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 18, 0, 0, 0, time.UTC)
	const cluster = "cluster-prod"

	modPlan, err := BuildRemediationPlan(&ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items:  []ThreeWayItem{{Key: "NetworkPolicy/payments/diamondkube-deny", Status: ThreeWayDriftDetected, Action: "update"}},
	}, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	critPlan, err := BuildRemediationPlan(&ThreeWayReport{
		Status: ThreeWayDesiredChanged,
		Items:  []ThreeWayItem{{Key: "ValidatingPolicy/diamondkube-no-root", Status: ThreeWayDesiredChanged, Action: "update"}},
	}, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	stopPlan, err := BuildRemediationPlan(&ThreeWayReport{
		Status: ThreeWayConflictDetected,
		Items:  []ThreeWayItem{{Key: "NetworkPolicy/payments/diamondkube-deny", Status: ThreeWayConflictDetected, Action: "review"}},
	}, IntentRemediationControlled)
	if err != nil {
		t.Fatal(err)
	}
	autoPlan, err := BuildRemediationPlan(&ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items:  []ThreeWayItem{{Key: "ConfigMap/diamondkube/diamondkube-alerts-cfg", Status: ThreeWayDriftDetected, Action: "create"}},
	}, IntentRemediationControlled)
	if err != nil {
		t.Fatal(err)
	}
	emptyPlan, err := BuildRemediationPlan(&ThreeWayReport{Status: ThreeWayConverged}, IntentRemediationObserve)
	if err != nil {
		t.Fatal(err)
	}

	// Empty and auto-eligible plans pass without an approval; stop plans never pass.
	if res, err := AuthorizeRemediation(emptyPlan, cluster, nil, now, AuthorizationPolicy{}); err != nil || !res.Allowed {
		t.Fatalf("empty plan denied: %+v err=%v", res, err)
	}
	if res, err := AuthorizeRemediation(autoPlan, cluster, nil, now, AuthorizationPolicy{}); err != nil || !res.Allowed {
		t.Fatalf("auto-eligible plan denied: %+v err=%v", res, err)
	}
	critAppr, err := NewPlanApproval(critPlan, cluster, "alice", nil, true, time.Hour, "planned rollout", now)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := AuthorizeRemediation(stopPlan, cluster, critAppr, now, AuthorizationPolicy{}); err != nil || res.Allowed {
		t.Fatalf("stop plan must never be allowed: %+v err=%v", res, err)
	}

	// Valid scoped approval passes moderate plan, rejects out-of-scope, wrong cluster, expired, tampered, and self-exec.
	modAppr, err := NewPlanApproval(modPlan, cluster, "alice", []string{"payments"}, false, time.Hour, "restore deny", now)
	if err != nil {
		t.Fatal(err)
	}
	policy := AuthorizationPolicy{AuthorizedApprovers: []string{"alice"}, Executor: "bot", RequireSeparation: true}
	if res, err := AuthorizeRemediation(modPlan, cluster, modAppr, now.Add(30*time.Minute), policy); err != nil || !res.Allowed || res.ApprovalDigest != modAppr.Digest {
		t.Fatalf("valid approval rejected: %+v err=%v", res, err)
	}
	if res, _ := AuthorizeRemediation(modPlan, "other-cluster", modAppr, now, policy); res.Allowed || !strings.Contains(res.Reason, "another cluster") {
		t.Fatalf("cross-cluster approval accepted: %+v", res)
	}
	if res, _ := AuthorizeRemediation(modPlan, cluster, modAppr, now.Add(time.Hour), policy); res.Allowed || !strings.Contains(res.Reason, "expired") {
		t.Fatalf("expired approval accepted: %+v", res)
	}
	if res, _ := AuthorizeRemediation(modPlan, cluster, modAppr, now.Add(-time.Second), policy); res.Allowed || !strings.Contains(res.Reason, "not yet valid") {
		t.Fatalf("future approval accepted: %+v", res)
	}
	if res, _ := AuthorizeRemediation(modPlan, cluster, modAppr, now, AuthorizationPolicy{AuthorizedApprovers: []string{"bob"}}); res.Allowed || !strings.Contains(res.Reason, "not authorized") {
		t.Fatalf("unauthorized approver accepted: %+v", res)
	}
	if res, _ := AuthorizeRemediation(modPlan, cluster, modAppr, now, AuthorizationPolicy{Executor: "alice", RequireSeparation: true}); res.Allowed || !strings.Contains(res.Reason, "separation of duties") {
		t.Fatalf("self-execution accepted: %+v", res)
	}
	tampered := *modAppr
	tampered.Reason = "changed"
	if res, _ := AuthorizeRemediation(modPlan, cluster, &tampered, now, policy); res.Allowed || !strings.Contains(res.Reason, "digest") {
		t.Fatalf("tampered approval accepted: %+v", res)
	}
	tamperedPlan := *modPlan
	tamperedPlan.Mode = IntentRemediationControlled
	if res, err := AuthorizeRemediation(&tamperedPlan, cluster, modAppr, now, policy); err != nil || res.Allowed || !strings.Contains(res.Reason, "invalid plan") {
		t.Fatalf("tampered plan accepted during authorization: res=%+v err=%v", res, err)
	}
	wrongScope, err := NewPlanApproval(modPlan, cluster, "alice", []string{"orders"}, false, time.Hour, "wrong ns", now)
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := AuthorizeRemediation(modPlan, cluster, wrongScope, now, policy); res.Allowed || !strings.Contains(res.Reason, "outside approved namespace") {
		t.Fatalf("out-of-scope approval accepted: %+v", res)
	}
	nonElevated, err := NewPlanApproval(critPlan, cluster, "alice", nil, false, time.Hour, "normal", now)
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := AuthorizeRemediation(critPlan, cluster, nonElevated, now, policy); res.Allowed || !strings.Contains(res.Reason, "elevated") {
		t.Fatalf("critical plan allowed without elevated approval: %+v", res)
	}
	nsScopedCrit, err := NewPlanApproval(critPlan, cluster, "alice", []string{"payments"}, true, time.Hour, "ns-only", now)
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := AuthorizeRemediation(critPlan, cluster, nsScopedCrit, now, policy); res.Allowed || !strings.Contains(res.Reason, "cluster-wide") {
		t.Fatalf("cluster-scoped critical plan allowed with namespace-only approval: %+v", res)
	}
	if res, err := AuthorizeRemediation(critPlan, cluster, critAppr, now, policy); err != nil || !res.Allowed {
		t.Fatalf("valid elevated approval rejected: %+v err=%v", res, err)
	}
	if _, err := NewPlanApproval(modPlan, cluster, "alice", nil, false, 30*24*time.Hour, "", now); err == nil {
		t.Fatal("expected overlong TTL rejection")
	}
	if _, err := AuthorizeRemediation(nil, cluster, nil, now, policy); err == nil {
		t.Fatal("expected nil plan rejection")
	}

	// Ed25519 signing, verification, AuthorizeRemediation RequireSignature, and file persistence.
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := NewPlanApproval(modPlan, cluster, "alice", []string{"payments"}, false, time.Hour, "signed", now)
	if err != nil {
		t.Fatal(err)
	}
	sigPolicy := AuthorizationPolicy{RequireSignature: true, TrustedApprovers: []ed25519.PublicKey{pub}}
	if res, _ := AuthorizeRemediation(modPlan, cluster, signed, now, sigPolicy); res.Allowed || !strings.Contains(res.Reason, "not signed") {
		t.Fatalf("unsigned approval accepted when signature required: %+v", res)
	}
	if err := signed.Sign(priv); err != nil {
		t.Fatal(err)
	}
	// Detached signature must not mutate canonical Digest.
	if err := signed.Verify(); err != nil {
		t.Fatalf("signed approval failed canonical Verify: %v", err)
	}
	if res, err := AuthorizeRemediation(modPlan, cluster, signed, now, sigPolicy); err != nil || !res.Allowed {
		t.Fatalf("valid signed approval rejected: %+v err=%v", res, err)
	}
	if err := signed.VerifySignature([]ed25519.PublicKey{otherPub}); err == nil || !strings.Contains(err.Error(), "not trusted") {
		t.Fatalf("untrusted signer accepted: %v", err)
	}
	badSig := *signed
	badSig.Reason = "forged"
	if err := badSig.VerifySignature([]ed25519.PublicKey{pub}); err == nil {
		t.Fatal("tampered signed approval passed VerifySignature")
	}
	// Exclusive save/load round-trip and overwrite refusal.
	apprPath := filepath.Join(t.TempDir(), "approval.json")
	if err := SavePlanApproval(apprPath, signed); err != nil {
		t.Fatal(err)
	}
	if err := SavePlanApproval(apprPath, signed); err == nil {
		t.Fatal("expected SavePlanApproval to refuse overwriting existing file")
	}
	loaded, err := LoadPlanApproval(apprPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := loaded.VerifySignature([]ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("loaded signed approval failed verification: %v", err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(apprPath), "bad.json"), []byte(`{"version":1,"extra":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPlanApproval(filepath.Join(filepath.Dir(apprPath), "bad.json")); err == nil {
		t.Fatal("expected strict decode rejection on unknown field")
	}
}
