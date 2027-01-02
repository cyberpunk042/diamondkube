package guard

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

func TestControllerModesAndLifecycle(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 18, 30, 0, 0, time.UTC)
	const cluster = "cluster-1"
	p := threeWayNP(policyPrefix+"deny", nil, nil)
	desired := &Plan{policies: []*unstructured.Unstructured{p}}
	applied := &Record{Policies: []map[string]any{p.Object}}
	missing := map[string]ObservedPolicy{key(p): {Key: key(p), Exists: false}}

	// Default observe mode never executes even if an Execute hook is provided.
	executed := 0
	var recorded []CycleStatus
	obsCtrl, err := NewController(ControllerConfig{Cluster: cluster}, ControllerHooks{
		Observe: func(context.Context) (*Plan, *Record, map[string]ObservedPolicy, error) {
			return desired, applied, missing, nil
		},
		Execute: func(context.Context, *RemediationPlan, *AuthorizationResult) error {
			executed++
			return nil
		},
		Record: func(s CycleStatus) { recorded = append(recorded, s) },
		Now:    func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if obsCtrl.Healthy() {
		t.Fatal("controller should not be healthy before first cycle")
	}
	s := obsCtrl.RunOnce(t.Context())
	if s.Stage != "done" || s.Mode != IntentRemediationObserve || s.Executed || executed != 0 || s.Converged || !obsCtrl.Healthy() {
		t.Fatalf("unexpected observe cycle: %+v executed=%d", s, executed)
	}
	if len(recorded) != 1 || obsCtrl.Status().PlanDigest != s.PlanDigest {
		t.Fatalf("status not recorded: recorded=%d last=%+v", len(recorded), obsCtrl.Status())
	}
	metrics := obsCtrl.Metrics()
	for _, want := range []string{"diamondkube_reconcile_cycle 1", "diamondkube_reconcile_healthy 1", `reconciliation="drift-detected"`} {
		if !strings.Contains(metrics, want) {
			t.Errorf("Metrics() missing %q:\n%s", want, metrics)
		}
	}

	// Unresolved capability gaps MUST prevent reporting Converged=true even when policies match.
	pDigest, err := policyContentDigest(p)
	if err != nil {
		t.Fatal(err)
	}
	synced := map[string]ObservedPolicy{key(p): {Key: key(p), Exists: true, Managed: true, SHA256: pDigest}}
	gapCtrl, err := NewController(ControllerConfig{Cluster: cluster}, ControllerHooks{
		Observe: func(context.Context) (*Plan, *Record, map[string]ObservedPolicy, error) {
			return desired, applied, synced, nil
		},
		Gaps: func() []IntentGap {
			return []IntentGap{{Domain: "runtime", Desired: "restricted", Reason: "no runtime guard installed"}}
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	gs := gapCtrl.RunOnce(t.Context())
	if gs.Reconciliation != ThreeWayConverged || gs.Converged || len(gs.Gaps) != 1 {
		t.Fatalf("unresolved capability gap must block Converged=true: %+v", gs)
	}

	// Recommend mode also never executes.
	recCtrl, err := NewController(ControllerConfig{Cluster: cluster, Mode: IntentRemediationRecommend}, ControllerHooks{
		Observe: func(context.Context) (*Plan, *Record, map[string]ObservedPolicy, error) {
			return desired, applied, missing, nil
		},
		Execute: func(context.Context, *RemediationPlan, *AuthorizationResult) error {
			executed++
			return nil
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	s = recCtrl.RunOnce(t.Context())
	if s.Executed || executed != 0 {
		t.Fatalf("recommend mode executed: %+v", s)
	}

	// Approval-required mode executes and verifies once a valid approval is supplied.
	verified := false
	execCtrl, err := NewController(ControllerConfig{
		Cluster: cluster,
		Mode:    IntentRemediationApprovalRequired,
		Policy:  AuthorizationPolicy{AuthorizedApprovers: []string{"alice"}, Executor: "controller", RequireSeparation: true},
	}, ControllerHooks{
		Observe: func(context.Context) (*Plan, *Record, map[string]ObservedPolicy, error) {
			return desired, applied, missing, nil
		},
		Approval: func(plan *RemediationPlan) *PlanApproval {
			a, err := NewPlanApproval(plan, cluster, "alice", []string{"shop"}, false, time.Hour, "restore", now)
			if err != nil {
				t.Fatal(err)
			}
			return a
		},
		Execute: func(context.Context, *RemediationPlan, *AuthorizationResult) error {
			executed++
			return nil
		},
		Verify: func(context.Context) (*ThreeWayReport, error) {
			verified = true
			return &ThreeWayReport{Status: ThreeWayConverged}, nil
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	s = execCtrl.RunOnce(t.Context())
	if !s.Authorized || !s.Executed || executed != 1 || !s.Verified || !verified || !s.Converged || s.Stage != "done" {
		t.Fatalf("unexpected approved cycle: %+v executed=%d verified=%v", s, executed, verified)
	}

	// Observe errors mark controller unhealthy and record the failing stage.
	errCtrl, err := NewController(ControllerConfig{Cluster: cluster}, ControllerHooks{
		Observe: func(context.Context) (*Plan, *Record, map[string]ObservedPolicy, error) {
			return nil, nil, nil, errors.New("api down")
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	s = errCtrl.RunOnce(t.Context())
	if s.Stage != "observe" || s.Err == "" || errCtrl.Healthy() {
		t.Fatalf("unexpected error status: %+v healthy=%v", s, errCtrl.Healthy())
	}

	// Validation rejects nil Observe hook and invalid mode.
	if _, err := NewController(ControllerConfig{}, ControllerHooks{}); err == nil {
		t.Fatal("expected missing Observe rejection")
	}
	if _, err := NewController(ControllerConfig{Mode: "yolo"}, ControllerHooks{Observe: func(context.Context) (*Plan, *Record, map[string]ObservedPolicy, error) { return nil, nil, nil, nil }}); err == nil {
		t.Fatal("expected invalid mode rejection")
	}
}

func TestControllerRunTriggerAndCancel(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	p := threeWayNP(policyPrefix+"deny", nil, nil)
	d, err := policyContentDigest(p)
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	var ctrl *Controller
	ctrl, err = NewController(ControllerConfig{Cluster: "c1", Interval: time.Hour}, ControllerHooks{
		Observe: func(context.Context) (*Plan, *Record, map[string]ObservedPolicy, error) {
			runs++
			if runs == 1 {
				ctrl.Trigger()
				ctrl.Trigger() // coalesced
			} else {
				cancel()
			}
			return &Plan{policies: []*unstructured.Unstructured{p}},
				&Record{Policies: []map[string]any{p.Object}},
				map[string]ObservedPolicy{key(p): {Key: key(p), Exists: true, Managed: true, SHA256: d}},
				nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ctrl.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if runs != 2 {
		t.Fatalf("expected 2 coalesced runs, got %d", runs)
	}
}

func TestReconcileRecordShortcut(t *testing.T) {
	t.Parallel()
	p := threeWayNP(policyPrefix+"deny", nil, nil)
	kube := kubefake.NewClientset(&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: "c1"}})
	kube.Resources = []*metav1.APIResourceList{{
		GroupVersion: networkGVR.GroupVersion().String(),
		APIResources: []metav1.APIResource{{Name: networkGVR.Resource}},
	}}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		networkGVR: "NetworkPolicyList",
	})
	rec := &Record{Version: recordVersion, Cluster: "c1", Policies: []map[string]any{p.Object}}
	report, err := (&Cluster{kube: kube, dyn: dyn}).ReconcileRecord(t.Context(), rec)
	if err != nil {
		t.Fatal(err)
	}
	if report.Status != ThreeWayDriftDetected || report.Counts[ThreeWayDriftDetected] != 1 {
		t.Fatalf("unexpected report: %+v", report)
	}
	if _, err := (&Cluster{kube: kube, dyn: dyn}).ReconcileRecord(t.Context(), nil); err == nil {
		t.Fatal("expected nil record rejection")
	}
}

func TestControllerCapabilityGapBlocksExecution(t *testing.T) {
	policy := threeWayNP(policyPrefix+"gap", nil, nil)
	desired := &Plan{policies: []*unstructured.Unstructured{policy}}
	ctrl, err := NewController(ControllerConfig{Cluster: "cluster", Mode: IntentRemediationControlled}, ControllerHooks{
		Observe: func(context.Context) (*Plan, *Record, map[string]ObservedPolicy, error) {
			return desired, nil, map[string]ObservedPolicy{key(policy): {Key: key(policy), Exists: false}}, nil
		},
		Gaps: func() []IntentGap { return []IntentGap{{Domain: "identity", Reason: "no service mesh"}} },
		Approval: func(*RemediationPlan) *PlanApproval {
			t.Fatal("approval requested despite capability gap")
			return nil
		},
		Execute: func(context.Context, *RemediationPlan, *AuthorizationResult) error {
			t.Fatal("mutation attempted despite capability gap")
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	status := ctrl.RunOnce(t.Context())
	if status.Decision != DecisionStop || status.Authorized || status.Executed || status.Converged {
		t.Fatalf("capability gap not fail-closed: %+v", status)
	}
}
