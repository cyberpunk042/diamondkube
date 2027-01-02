package guard

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
)

func TestGovernedReconciliationCommit(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"success", "verification failure", "pending restart", "capability gap", "different cluster", "changed baseline"} {
		t.Run(scenario, func(t *testing.T) {
			const cluster = "cluster-commit"
			now := time.Now().UTC()
			path := filepath.Join(t.TempDir(), "diamondkube.yaml")
			old := revisionRecord(cluster, policyPrefix+"commit")
			if err := old.Save(path); err != nil {
				t.Fatal(err)
			}
			oldDigest, err := recordDigest(old)
			if err != nil {
				t.Fatal(err)
			}
			live := old.policies()[0].DeepCopy()
			live.SetUID("uid-live")
			live.SetResourceVersion("1")
			want := old.policies()[0].DeepCopy()
			want.Object["spec"] = map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "new"}}}
			kube := (&leaseTestAPI{}).client(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: cluster}})
			kube.Resources = []*metav1.APIResourceList{{
				GroupVersion: networkGVR.GroupVersion().String(),
				APIResources: []metav1.APIResource{{Name: networkGVR.Resource}},
			}}
			dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
				networkGVR: "NetworkPolicyList",
			}, live)
			c := &Cluster{kube: kube, dyn: dyn}
			desired := &Plan{Choices: old.Answers, policies: []*unstructured.Unstructured{want}}
			buildPlan := func(applied *Record) *RemediationPlan {
				t.Helper()
				obs, err := c.ObserveThreeWay(t.Context(), desired, applied)
				if err != nil {
					t.Fatal(err)
				}
				report, err := ReconcileThreeWay(desired, applied, obs)
				if err != nil {
					t.Fatal(err)
				}
				p, err := BuildRemediationPlan(report, IntentRemediationApprovalRequired)
				if err != nil {
					t.Fatal(err)
				}
				return p
			}
			plan := buildPlan(old)
			if len(plan.Steps) != 1 || plan.Steps[0].Action != "update" {
				t.Fatalf("expected one update: %+v", plan)
			}
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			approval, err := NewPlanApproval(plan, cluster, "alice", []string{"shop"}, false, time.Hour, "verified update", now)
			if err != nil {
				t.Fatal(err)
			}
			if err := approval.Sign(priv); err != nil {
				t.Fatal(err)
			}
			intent := strings.Repeat("a", 64)
			req := ExecuteStepsRequest{
				IntentDigest: intent, Desired: desired, Applied: old, Plan: plan, Approval: approval,
				Compiled: &CompiledIntent{IntentDigest: intent, Convergable: true, Choices: old.Answers, CompilerVersion: 1},
				Policy:   AuthorizationPolicy{RequireSignature: true, TrustedApprovers: []ed25519.PublicKey{pub}},
				Now:      func() time.Time { return now },
			}
			switch scenario {
			case "verification failure":
				req.Proofs = func(context.Context) ([]Proof, error) { return nil, errors.New("proof read failed") }
			case "pending restart":
				if err := os.WriteFile(ReconciliationPendingPath(path), []byte("interrupted"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "capability gap":
				req.Compiled.Gaps = []IntentGap{{Domain: "identity", Reason: "no mesh"}}
			case "different cluster":
				req.Applied = revisionRecord("other", policyPrefix+"commit")
			case "changed baseline":
				req.Applied = revisionRecord(cluster, policyPrefix+"other")
			}
			dyn.ClearActions()
			res, err := c.ExecuteAndCommitApprovedSteps(t.Context(), path, req)
			if scenario != "success" {
				if err == nil {
					t.Fatalf("expected refusal: %+v", res)
				}
				saved, err := LoadRecord(path)
				if err != nil {
					t.Fatal(err)
				}
				digest, err := recordDigest(saved)
				if err != nil || digest != oldDigest {
					t.Fatalf("failed operation changed baseline: digest=%s err=%v", digest, err)
				}
				if scenario == "verification failure" || scenario == "pending restart" {
					if err := CheckReconciliationPending(path); err == nil {
						t.Fatal("uncertain reconciliation did not retain marker")
					}
					if _, err := c.ExecuteAndCommitApprovedSteps(t.Context(), path, req); err == nil {
						t.Fatal("restart must not adopt uncertain state")
					}
				}
				if scenario != "verification failure" {
					for _, action := range dyn.Actions() {
						if action.GetVerb() == "update" || action.GetVerb() == "create" || action.GetVerb() == "delete" {
							t.Fatalf("denied reconciliation wrote policy: %v", action)
						}
					}
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !res.Executed || !res.Verified || res.Revision == nil || res.Revision.Seq != 2 ||
				res.Provenance == nil || res.Provenance.RecordDigest != res.Revision.Digest ||
				res.Provenance.EvidenceDigest != res.Evidence.Digest {
				t.Fatalf("incomplete verified commit: %+v", res)
			}
			if err := CheckReconciliationPending(path); err != nil {
				t.Fatal(err)
			}
			first, err := LoadRevision(RevisionsNextTo(path), 1)
			if err != nil || first.Digest != oldDigest {
				t.Fatalf("old baseline not preserved: %+v err=%v", first, err)
			}
			newRecord, err := LoadRecord(path)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := recordDigest(newRecord)
			if err != nil || digest != res.Revision.Digest || digest == oldDigest {
				t.Fatalf("new record differs from revision: %s err=%v", digest, err)
			}
			// A new read and a second apply do not mutate or duplicate the revision.
			req.Applied = newRecord
			req.Plan = buildPlan(newRecord)
			if len(req.Plan.Steps) != 0 {
				t.Fatalf("next cycle is not converged: %+v", req.Plan)
			}
			dyn.ClearActions()
			noop, err := c.ExecuteAndCommitApprovedSteps(t.Context(), path, req)
			if err != nil || noop.Executed || !noop.Verified || noop.Revision.Seq != 2 {
				t.Fatalf("expected verified idempotent no-op: %+v err=%v", noop, err)
			}
			for _, action := range dyn.Actions() {
				if action.GetVerb() == "update" || action.GetVerb() == "create" || action.GetVerb() == "delete" {
					t.Fatalf("no-op wrote policy: %v", action)
				}
			}
			revs, err := ListRevisions(RevisionsNextTo(path))
			if err != nil || len(revs) != 2 {
				t.Fatalf("duplicate revision: %+v err=%v", revs, err)
			}
			evidence, err := LoadEvidenceChain(filepath.Join(filepath.Dir(path), EvidenceFolder))
			if err != nil || len(evidence) != 2 || evidence[1].Cluster != cluster {
				t.Fatalf("expected linked evidence: %+v err=%v", evidence, err)
			}
		})
	}
}
