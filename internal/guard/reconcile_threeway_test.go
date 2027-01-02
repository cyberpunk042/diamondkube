package guard

import (
	"errors"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

// threeWayNP constructs a NetworkPolicy object for three-way reconciliation tests.
func threeWayNP(name string, labels, spec map[string]any) *unstructured.Unstructured {
	if labels == nil {
		labels = map[string]any{managedByLabel: managedBy}
	}
	if spec == nil {
		spec = map[string]any{"podSelector": map[string]any{}}
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata":   map[string]any{"namespace": "shop", "name": name, "labels": labels},
		"spec":       spec,
	}}
}

func TestReconcileThreeWayAllCases(t *testing.T) {
	t.Parallel()
	specV1 := map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"v": "1"}}}
	specV2 := map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"v": "2"}}}
	specV3 := map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"v": "3"}}}

	hashOf := func(o *unstructured.Unstructured) string {
		t.Helper()
		d, err := policyContentDigest(o)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}

	pConverged := threeWayNP(policyPrefix+"converged", nil, specV1)
	pDesiredNew := threeWayNP(policyPrefix+"new", nil, specV1)
	pDesiredChg := threeWayNP(policyPrefix+"desired-chg", nil, specV2)
	pDesiredChgApp := threeWayNP(policyPrefix+"desired-chg", nil, specV1)
	pRetireApp := threeWayNP(policyPrefix+"retire", nil, specV1)
	pRetireConflictApp := threeWayNP(policyPrefix+"retire-conflict", nil, specV1)
	pRetireConflictLive := threeWayNP(policyPrefix+"retire-conflict", nil, specV2)
	pDriftMissing := threeWayNP(policyPrefix+"drift-missing", nil, specV1)
	pDriftEditWant := threeWayNP(policyPrefix+"drift-edit", nil, specV1)
	pDriftEditLive := threeWayNP(policyPrefix+"drift-edit", nil, specV2)
	pConflictWant := threeWayNP(policyPrefix+"conflict", nil, specV2)
	pConflictApp := threeWayNP(policyPrefix+"conflict", nil, specV1)
	pConflictLive := threeWayNP(policyPrefix+"conflict", nil, specV3)
	pForeignWant := threeWayNP(policyPrefix+"foreign", nil, specV1)
	pForeignLive := threeWayNP(policyPrefix+"foreign", map[string]any{"app": "other"}, specV1)
	pOrphanLive := threeWayNP(policyPrefix+"orphan", nil, specV1)
	pUnknownWant := threeWayNP(policyPrefix+"unknown", nil, specV1)

	desired := &Plan{policies: []*unstructured.Unstructured{
		pConverged, pDesiredNew, pDesiredChg, pDriftMissing, pDriftEditWant, pConflictWant, pForeignWant, pUnknownWant,
	}}
	applied := &Record{Policies: []map[string]any{
		pConverged.Object, pDesiredChgApp.Object, pRetireApp.Object, pRetireConflictApp.Object,
		pDriftMissing.Object, pDriftEditWant.Object, pConflictApp.Object, pForeignWant.Object, pUnknownWant.Object,
	}}
	observed := map[string]ObservedPolicy{
		key(pConverged):         {Key: key(pConverged), Exists: true, Managed: true, SHA256: hashOf(pConverged)},
		key(pDesiredNew):        {Key: key(pDesiredNew), Exists: false},
		key(pDesiredChg):        {Key: key(pDesiredChg), Exists: true, Managed: true, SHA256: hashOf(pDesiredChgApp)},
		key(pRetireApp):         {Key: key(pRetireApp), Exists: true, Managed: true, SHA256: hashOf(pRetireApp)},
		key(pRetireConflictApp): {Key: key(pRetireConflictApp), Exists: true, Managed: true, SHA256: hashOf(pRetireConflictLive)},
		key(pDriftMissing):      {Key: key(pDriftMissing), Exists: false},
		key(pDriftEditWant):     {Key: key(pDriftEditWant), Exists: true, Managed: true, SHA256: hashOf(pDriftEditLive)},
		key(pConflictWant):      {Key: key(pConflictWant), Exists: true, Managed: true, SHA256: hashOf(pConflictLive)},
		key(pForeignWant):       {Key: key(pForeignWant), Exists: true, Managed: false, SHA256: hashOf(pForeignLive)},
		key(pOrphanLive):        {Key: key(pOrphanLive), Exists: true, Managed: true, SHA256: hashOf(pOrphanLive)},
		key(pUnknownWant):       {Key: key(pUnknownWant), Err: "forbidden"},
	}

	report, err := ReconcileThreeWay(desired, applied, observed)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != ThreeWayUnknownState {
		t.Fatalf("overall status = %q, want %q", report.Status, ThreeWayUnknownState)
	}
	got := map[string]string{}
	for _, it := range report.Items {
		got[it.Key] = it.Status + ":" + it.Action
	}
	want := map[string]string{
		key(pConverged):         ThreeWayConverged + ":none",
		key(pDesiredNew):        ThreeWayDesiredChanged + ":create",
		key(pDesiredChg):        ThreeWayDesiredChanged + ":update",
		key(pRetireApp):         ThreeWayRetire + ":delete",
		key(pRetireConflictApp): ThreeWayConflictDetected + ":review",
		key(pDriftMissing):      ThreeWayDriftDetected + ":create",
		key(pDriftEditWant):     ThreeWayDriftDetected + ":update",
		key(pConflictWant):      ThreeWayConflictDetected + ":review",
		key(pForeignWant):       ThreeWayOwnershipConflict + ":review",
		key(pOrphanLive):        ThreeWayOrphanedManaged + ":review",
		key(pUnknownWant):       ThreeWayUnknownState + ":review",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("%s: got %q, want %q", k, got[k], w)
		}
	}
	if text := report.Text(); !strings.Contains(text, ThreeWayConflictDetected) || !strings.Contains(text, ThreeWayOwnershipConflict) {
		t.Fatalf("unexpected text:\n%s", text)
	}
	if _, err := ReconcileThreeWay(nil, nil, nil); err == nil {
		t.Fatal("expected nil desired plan rejection")
	}

	// Converged summary when all match.
	conv, err := ReconcileThreeWay(
		&Plan{policies: []*unstructured.Unstructured{pConverged}},
		&Record{Policies: []map[string]any{pConverged.Object}},
		map[string]ObservedPolicy{key(pConverged): observed[key(pConverged)]},
	)
	if err != nil || conv.Status != ThreeWayConverged {
		t.Fatalf("expected converged, got %+v err=%v", conv, err)
	}
}

func TestObserveThreeWayReadOnly(t *testing.T) {
	t.Parallel()
	pSync := threeWayNP(policyPrefix+"sync", nil, nil)
	pSync.SetUID("uid-sync")
	pSync.SetResourceVersion("42")
	pDenied := threeWayNP(policyPrefix+"denied", nil, nil)
	pForeign := threeWayNP(policyPrefix+"foreign", map[string]any{"app": "other"}, nil)
	kube := kubefake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: "c1"}})
	kube.Resources = []*metav1.APIResourceList{{
		GroupVersion: networkGVR.GroupVersion().String(),
		APIResources: []metav1.APIResource{{Name: networkGVR.Resource}},
	}}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		networkGVR: "NetworkPolicyList",
	}, pSync, pForeign)
	dyn.PrependReactor("get", "networkpolicies", func(a clienttesting.Action) (bool, runtime.Object, error) {
		if a.(clienttesting.GetAction).GetName() == policyPrefix+"denied" {
			return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: networkGVR.Group, Resource: networkGVR.Resource}, policyPrefix+"denied", errors.New("denied"))
		}
		return false, nil, nil
	})
	obs, err := (&Cluster{kube: kube, dyn: dyn}).ObserveThreeWay(t.Context(), &Plan{policies: []*unstructured.Unstructured{pSync, pDenied, pForeign}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !obs[key(pSync)].Exists || !obs[key(pSync)].Managed || obs[key(pSync)].UID != "uid-sync" || obs[key(pSync)].ResourceVersion != "42" {
		t.Fatalf("expected managed pSync with UID/RV: %+v", obs[key(pSync)])
	}
	report, err := ReconcileThreeWay(&Plan{policies: []*unstructured.Unstructured{pSync}}, nil, obs)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range report.Items {
		if it.Key == key(pSync) && (it.ObservedUID != "uid-sync" || it.ObservedVersion != "42") {
			t.Fatalf("ThreeWayItem dropped UID/RV: %+v", it)
		}
	}

	// GitOps ownership (Argo CD / Flux) switches direct writes to propose-git.
	pArgo := threeWayNP(policyPrefix+"argo", map[string]any{managedByLabel: managedBy}, nil)
	pArgo.SetAnnotations(map[string]string{"argocd.argoproj.io/tracking-id": "app:net:ns/name"})
	pFlux := threeWayNP(policyPrefix+"flux", map[string]any{managedByLabel: managedBy, "kustomize.toolkit.fluxcd.io/name": "security"}, nil)
	if got := gitOpsOwner(pArgo); got != "argocd" {
		t.Fatalf("gitOpsOwner(argocd) = %q, want argocd", got)
	}
	if got := gitOpsOwner(pFlux); got != "flux" {
		t.Fatalf("gitOpsOwner(flux) = %q, want flux", got)
	}
	argoObs := ObservedPolicy{Key: key(pArgo), Exists: true, Managed: true, GitOpsOwner: "argocd", SHA256: strings.Repeat("b", 64)}
	argoReport, err := ReconcileThreeWay(&Plan{policies: []*unstructured.Unstructured{pArgo}}, &Record{Policies: []map[string]any{pArgo.Object}}, map[string]ObservedPolicy{key(pArgo): argoObs})
	if err != nil {
		t.Fatal(err)
	}
	if it := argoReport.Items[0]; it.Action != "propose-git" || it.GitOpsOwner != "argocd" || !strings.Contains(it.Reason, "Git") {
		t.Fatalf("expected propose-git for Argo CD-owned drift, got %+v", it)
	}
	argoPlan, err := BuildRemediationPlan(argoReport, IntentRemediationControlled)
	if err != nil {
		t.Fatal(err)
	}
	if argoPlan.Decision != DecisionStop || argoPlan.Steps[0].GitOpsOwner != "argocd" || !strings.Contains(argoPlan.Steps[0].Rollback, "pull request") {
		t.Fatalf("expected direct-write DecisionStop on GitOps-owned resource, got %+v", argoPlan)
	}
	if obs[key(pDenied)].Err == "" {
		t.Fatalf("expected error on denied policy: %+v", obs[key(pDenied)])
	}
	if !obs[key(pForeign)].Exists || obs[key(pForeign)].Managed {
		t.Fatalf("expected unmanaged pForeign: %+v", obs[key(pForeign)])
	}
	for _, a := range dyn.Actions() {
		if a.GetVerb() != "get" && a.GetVerb() != "list" {
			t.Fatalf("ObserveThreeWay issued non-read action: %v", a)
		}
	}
}
