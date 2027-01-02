package guard

import (
	"strings"
	"testing"
)

func TestBuildGitOpsProposal(t *testing.T) {
	t.Parallel()
	intentD := strings.Repeat("a", 64)

	// Mixed plan with an Argo CD-owned step scopes proposal to gitops-owned resources.
	mixed, err := BuildRemediationPlan(&ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items: []ThreeWayItem{
			{
				Key: "NetworkPolicy/orders/diamondkube-argo", Status: ThreeWayDesiredChanged,
				Action: "propose-git", GitOpsOwner: "argocd",
				DesiredSHA256: strings.Repeat("1", 64), ObservedUID: "uid-a", ObservedVersion: "9",
			},
			{
				Key: "NetworkPolicy/shop/diamondkube-direct", Status: ThreeWayDriftDetected,
				Action: "update", DesiredSHA256: strings.Repeat("2", 64),
			},
		},
	}, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	comp, err := EvaluateCompliancePack(BaselineCompliancePack(), nil)
	if err != nil {
		t.Fatal(err)
	}
	prop, err := BuildGitOpsProposal(intentD, mixed, nil, comp)
	if err != nil {
		t.Fatal(err)
	}
	if prop.Scope != "gitops-owned" || len(prop.Steps) != 1 || prop.Steps[0].GitOpsOwner != "argocd" {
		t.Fatalf("expected gitops-owned single step, got %+v", prop)
	}
	if prop.Branch != "diamondkube/remediate-"+mixed.Digest[:12] {
		t.Fatalf("unexpected branch %q", prop.Branch)
	}
	for _, want := range []string{mixed.Digest, intentD, "argocd", "uid-a/9", "No direct cluster write", "not a certification"} {
		if !strings.Contains(prop.Body, want) {
			t.Errorf("proposal body missing %q:\n%s", want, prop.Body)
		}
	}

	// Plan without GitOps-owned resources includes full plan for adoption.
	full, err := BuildRemediationPlan(&ThreeWayReport{
		Status: ThreeWayDriftDetected,
		Items:  []ThreeWayItem{{Key: "NetworkPolicy/shop/deny", Status: ThreeWayDriftDetected, Action: "create"}},
	}, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	fp, err := BuildGitOpsProposal("", full, nil, nil)
	if err != nil || fp.Scope != "full-plan" || len(fp.Steps) != 1 {
		t.Fatalf("unexpected full-plan proposal: %+v err=%v", fp, err)
	}

	// Validation errors.
	if _, err := BuildGitOpsProposal("", nil, nil, nil); err == nil {
		t.Fatal("expected nil plan rejection")
	}
	if _, err := BuildGitOpsProposal("bad", full, nil, nil); err == nil {
		t.Fatal("expected invalid intentDigest rejection")
	}
}
