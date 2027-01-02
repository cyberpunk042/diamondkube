package guard

import (
	"slices"
	"strings"
	"testing"
)

func TestAnalyzePlanImpact(t *testing.T) {
	t.Parallel()
	plan, err := BuildRemediationPlan(&ThreeWayReport{
		Status: ThreeWayConflictDetected,
		Items: []ThreeWayItem{
			{Key: "NetworkPolicy/payments/diamondkube-deny", Status: ThreeWayDriftDetected, Action: "update"},
			{Key: "NetworkPolicy/orders/diamondkube-argo", Status: ThreeWayDesiredChanged, Action: "propose-git", GitOpsOwner: "argocd"},
			{Key: "NetworkPolicy/shop/diamondkube-conflict", Status: ThreeWayConflictDetected, Action: "review"},
		},
	}, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}

	paths := &Paths{
		Outside: []string{"payments/deployment/api", "other/deployment/site"},
		Found: []Path{
			{Prize: "data", Steps: []PathStep{{App: "payments/deployment/api"}, {App: "payments/statefulset/db"}}},
			{Prize: "node", Steps: []PathStep{{App: "other/deployment/site"}}},
		},
		Unsure: []string{"unreadable mesh policy in payments"},
	}
	imp := AnalyzePlanImpact(plan, paths)
	if !slices.Equal(imp.AffectedNamespaces, []string{"orders", "payments", "shop"}) {
		t.Fatalf("unexpected namespaces: %v", imp.AffectedNamespaces)
	}
	if imp.DirectWriteSteps != 1 || imp.GitOpsSteps != 1 || imp.ReviewOnlySteps != 1 || imp.ClusterScopedSteps != 0 {
		t.Fatalf("unexpected step counts: %+v", imp)
	}
	if !slices.Equal(imp.ExposedApps, []string{"payments/deployment/api"}) || imp.AffectedPaths != 1 {
		t.Fatalf("unexpected exposure correlation: %+v", imp)
	}
	if len(imp.UnknownEffects) != 2 {
		t.Fatalf("expected unknown risk + unsure path notes, got %v", imp.UnknownEffects)
	}
	if txt := imp.Text(); !strings.Contains(txt, "payments/deployment/api") || !strings.Contains(txt, "gitops") {
		t.Fatalf("unexpected impact text:\n%s", txt)
	}

	// Nil paths reports explicit unknown reachability impact.
	noPaths := AnalyzePlanImpact(plan, nil)
	if !strings.Contains(strings.Join(noPaths.UnknownEffects, " "), "reachability impact is unknown") {
		t.Fatalf("expected explicit unknown reachability note: %+v", noPaths)
	}

	// Cluster-scoped step brings all exposed apps into scope.
	crit, err := BuildRemediationPlan(&ThreeWayReport{
		Status: ThreeWayDesiredChanged,
		Items:  []ThreeWayItem{{Key: "ValidatingPolicy/diamondkube-no-root", Status: ThreeWayDesiredChanged, Action: "update"}},
	}, IntentRemediationApprovalRequired)
	if err != nil {
		t.Fatal(err)
	}
	critImp := AnalyzePlanImpact(crit, paths)
	if critImp.ClusterScopedSteps != 1 || len(critImp.ExposedApps) != 2 || critImp.AffectedPaths != 2 {
		t.Fatalf("expected cluster-scoped impact over all exposed apps/paths: %+v", critImp)
	}
	if nilImp := AnalyzePlanImpact(nil, nil); len(nilImp.UnknownEffects) == 0 {
		t.Fatalf("expected unknown effect on nil plan: %+v", nilImp)
	}
}
