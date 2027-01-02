package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestRenderFluxKustomization(t *testing.T) {
	t.Parallel()
	if _, err := RenderFluxKustomization(FluxKustomizationConfig{}); err == nil {
		t.Fatal("expected missing name error")
	}
	if _, err := RenderFluxKustomization(FluxKustomizationConfig{Name: "dk", SourceName: "repo", Path: "../escape"}); err == nil {
		t.Fatal("expected path traversal rejection")
	}
	if _, err := RenderFluxKustomization(FluxKustomizationConfig{Name: "dk", SourceName: "repo", Path: "clusters/prod", SourceKind: "Bad"}); err == nil {
		t.Fatal("expected unsupported sourceKind rejection")
	}
	doc, err := RenderFluxKustomization(FluxKustomizationConfig{
		Name:            "diamondkube-policies",
		SourceName:      "security-infra",
		Path:            "clusters/prod/manifests",
		Interval:        10 * time.Minute,
		TargetNamespace: "payments",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"apiVersion: kustomization.toolkit.fluxcd.io/v1",
		"kind: Kustomization",
		"namespace: flux-system",
		"path: ./clusters/prod/manifests",
		"prune: false",
		"wait: true",
		"interval: 10m0s",
		"name: security-infra",
		"targetNamespace: payments",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("Flux Kustomization missing %q:\n%s", want, doc)
		}
	}
}

func TestBuildAndWriteGitOpsArtifacts(t *testing.T) {
	t.Parallel()
	np := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "networking.k8s.io/v1",
			"kind":       "NetworkPolicy",
			"metadata": map[string]any{
				"name":      "diamondkube-default-deny",
				"namespace": "payments",
				"labels":    map[string]any{managedByLabel: managedBy},
			},
			"spec": map[string]any{"podSelector": map[string]any{}},
		},
	}
	digest, err := policyContentDigest(np)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := BuildRemediationPlan(&ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items: []ThreeWayItem{
			{
				Key:           key(np),
				Status:        ThreeWayDriftDetected,
				Action:        "propose-git",
				GitOpsOwner:   "flux",
				DesiredSHA256: digest,
			},
			{
				Key:    "NetworkPolicy/payments/old",
				Status: ThreeWayRetire,
				Action: "delete",
			},
		},
	}, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	gp, err := BuildGitOpsProposal(strings.Repeat("b", 64), plan, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	desired := &Plan{policies: []*unstructured.Unstructured{np}}
	fluxCfg := &FluxKustomizationConfig{
		Name:       "payments-security",
		SourceName: "infra",
		Path:       "security/manifests",
	}
	set, err := BuildGitOpsArtifacts(gp, desired, fluxCfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Manifests) != 1 || set.Manifests[0] != "networkpolicy-payments-diamondkube-default-deny.yaml" {
		t.Fatalf("unexpected manifests: %v", set.Manifests)
	}
	for _, f := range []string{
		"diamondkube-remediation.json",
		"diamondkube-remediation.md",
		"manifests/networkpolicy-payments-diamondkube-default-deny.yaml",
		"manifests/kustomization.yaml",
		"flux-kustomization.yaml",
	} {
		if len(set.Files[f]) == 0 {
			t.Errorf("missing generated artifact %s", f)
		}
	}
	if !strings.Contains(string(set.Files["manifests/kustomization.yaml"]), set.Manifests[0]) {
		t.Errorf("kustomization.yaml missing resource entry:\n%s", set.Files["manifests/kustomization.yaml"])
	}

	// Tampered desired object must fail digest check.
	bad := np.DeepCopy()
	bad.Object["spec"] = map[string]any{"policyTypes": []any{"Egress"}}
	if _, err := BuildGitOpsArtifacts(gp, &Plan{policies: []*unstructured.Unstructured{bad}}, nil); err == nil {
		t.Fatal("expected desired policy digest mismatch error")
	}

	// Write safely into temp dir and refuse traversal path.
	dir := filepath.Join(t.TempDir(), "gitops-out")
	if err := WriteGitOpsArtifacts(dir, set); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "manifests", set.Manifests[0])); err != nil {
		t.Fatalf("expected written manifest: %v", err)
	}
	if err := WriteGitOpsArtifacts(dir, &GitOpsArtifactSet{Files: map[string][]byte{"../evil.yaml": []byte("x")}}); err == nil {
		t.Fatal("expected path traversal rejection")
	}
}
