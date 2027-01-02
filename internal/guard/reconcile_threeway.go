package guard

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Three-way reconciliation classifications comparing desired, applied and observed policy states.
const (
	ThreeWayConverged         = "converged"
	ThreeWayDesiredChanged    = "desired-changed"
	ThreeWayRetire            = "retire"
	ThreeWayDriftDetected     = "drift-detected"
	ThreeWayConflictDetected  = "conflict-detected"
	ThreeWayOwnershipConflict = "ownership-conflict"
	ThreeWayOrphanedManaged   = "orphaned-managed"
	ThreeWayUnknownState      = "unknown-state"
)

// ObservedPolicy captures the read-only live state of one policy object for three-way comparison.
type ObservedPolicy struct {
	Key             string `json:"key"`
	Exists          bool   `json:"exists"`
	Managed         bool   `json:"managed"`
	GitOpsOwner     string `json:"gitOpsOwner,omitempty"`
	Terminating     bool   `json:"terminating,omitempty"`
	UID             string `json:"uid,omitempty"`
	ResourceVersion string `json:"resourceVersion,omitempty"`
	SHA256          string `json:"sha256,omitempty"`
	Err             string `json:"err,omitempty"`
}

// ThreeWayItem reports the classification and required action for one policy key.
type ThreeWayItem struct {
	Key             string `json:"key"`
	Status          string `json:"status"`
	Action          string `json:"action"` // none, create, update, delete, propose-git, or review
	GitOpsOwner     string `json:"gitOpsOwner,omitempty"`
	DesiredSHA256   string `json:"desiredSHA256,omitempty"`
	AppliedSHA256   string `json:"appliedSHA256,omitempty"`
	ObservedSHA256  string `json:"observedSHA256,omitempty"`
	ObservedUID     string `json:"observedUID,omitempty"`
	ObservedVersion string `json:"observedVersion,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

// gitOpsOwner detects an authoritative GitOps controller (Argo CD or Flux) on a live policy.
// When present, DiamondKube must propose changes through Git rather than competing in-cluster.
func gitOpsOwner(o *unstructured.Unstructured) string {
	if o == nil {
		return ""
	}
	ann := o.GetAnnotations()
	lbl := o.GetLabels()
	if ann["argocd.argoproj.io/tracking-id"] != "" || lbl["app.kubernetes.io/managed-by"] == "argocd" {
		return "argocd"
	}
	if lbl["kustomize.toolkit.fluxcd.io/name"] != "" || lbl["helm.toolkit.fluxcd.io/name"] != "" {
		return "flux"
	}
	return ""
}

// ThreeWayReport summarizes desired vs applied vs observed reconciliation for one cluster.
type ThreeWayReport struct {
	Status string         `json:"status"` // converged, drift-detected, conflict-detected, or unknown-state
	At     time.Time      `json:"at"`
	Items  []ThreeWayItem `json:"items"`
	Counts map[string]int `json:"counts"`
}

// Text formats the three-way reconciliation report for terminal output.
func (r *ThreeWayReport) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Reconciliation status: %s (%d items).\n", r.Status, len(r.Items))
	for _, item := range r.Items {
		if item.Status == ThreeWayConverged {
			continue
		}
		fmt.Fprintf(&b, "  %-18s [%-6s] %s", item.Status, item.Action, item.Key)
		if item.Reason != "" {
			fmt.Fprintf(&b, " (%s)", item.Reason)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// policyDigestMap indexes a slice of unstructured policies by key and content SHA-256.
func policyDigestMap(policies []*unstructured.Unstructured) (map[string]string, error) {
	out := make(map[string]string, len(policies))
	for _, o := range policies {
		d, err := policyContentDigest(o)
		if err != nil {
			return nil, fmt.Errorf("fingerprint %s: %w", key(o), err)
		}
		out[key(o)] = d
	}
	return out, nil
}

// ObserveThreeWay reads every desired and applied policy by name (including ones that lost their
// managed-by label) plus all currently managed policies. It never modifies the cluster.
func (c *Cluster) ObserveThreeWay(ctx context.Context, desired *Plan, applied *Record) (map[string]ObservedPolicy, error) {
	targets := map[string]*unstructured.Unstructured{}
	if desired != nil {
		for _, o := range desired.policies {
			targets[key(o)] = o
		}
	}
	if applied != nil {
		for _, o := range applied.policies() {
			targets[key(o)] = o
		}
	}
	managed, err := c.managed(ctx)
	if err != nil {
		return nil, fmt.Errorf("list managed policies: %w", err)
	}
	out := make(map[string]ObservedPolicy, len(targets)+len(managed))
	for _, o := range managed {
		k := key(o)
		obs := ObservedPolicy{
			Key:             k,
			Exists:          true,
			Managed:         ours(o),
			GitOpsOwner:     gitOpsOwner(o),
			Terminating:     o.GetDeletionTimestamp() != nil,
			UID:             string(o.GetUID()),
			ResourceVersion: o.GetResourceVersion(),
		}
		if d, err := policyContentDigest(o); err != nil {
			obs.Err = err.Error()
		} else {
			obs.SHA256 = d
		}
		out[k] = obs
	}
	for k, want := range targets {
		gvr, ok := gvrOf(want)
		if !ok || !c.serves(gvr) {
			out[k] = ObservedPolicy{Key: k, Err: "API kind is not served by the cluster"}
			continue
		}
		live, err := c.client(want).Get(ctx, want.GetName(), metav1.GetOptions{})
		switch {
		case reconciliationNamedNotFound(err, gvr.Group, gvr.Resource, want.GetName()):
			out[k] = ObservedPolicy{Key: k, Exists: false}
		case err != nil:
			out[k] = ObservedPolicy{Key: k, Err: err.Error()}
		case live == nil:
			out[k] = ObservedPolicy{Key: k, Err: "empty API response"}
		default:
			obs := ObservedPolicy{
				Key:             k,
				Exists:          true,
				Managed:         ours(live),
				GitOpsOwner:     gitOpsOwner(live),
				Terminating:     live.GetDeletionTimestamp() != nil,
				UID:             string(live.GetUID()),
				ResourceVersion: live.GetResourceVersion(),
			}
			if d, dErr := policyContentDigest(live); dErr != nil {
				obs.Err = dErr.Error()
			} else {
				obs.SHA256 = d
			}
			out[k] = obs
		}
	}
	return out, nil
}

// BuildPlanFromRecord wraps a saved Record's policies in a Plan for read-only reconciliation.
func BuildPlanFromRecord(r *Record) (*Plan, error) {
	if r == nil {
		return nil, errors.New("reconciliation requires a saved setup")
	}
	return &Plan{policies: r.policies()}, nil
}

// ReconcileRecord runs a read-only two-way reconciliation using a saved Record as both desired
// and applied baseline. It uses the same status vocabulary and checks as three-way reconciliation.
func (c *Cluster) ReconcileRecord(ctx context.Context, r *Record) (*ThreeWayReport, error) {
	desired, err := BuildPlanFromRecord(r)
	if err != nil {
		return nil, err
	}
	same, err := c.Is(ctx, r)
	if err != nil {
		return nil, err
	}
	if !same {
		return nil, errors.New("saved setup belongs to another cluster")
	}
	observed, err := c.ObserveThreeWay(ctx, desired, r)
	if err != nil {
		return nil, err
	}
	return ReconcileThreeWay(desired, r, observed)
}

// ReconcileThreeWay performs pure desired-vs-applied-vs-observed classification without touching
// any cluster. applied may be nil for initial adoption of a cluster.
func ReconcileThreeWay(desired *Plan, applied *Record, observed map[string]ObservedPolicy) (*ThreeWayReport, error) {
	if desired == nil {
		return nil, errors.New("three-way reconciliation requires a desired plan")
	}
	des, err := policyDigestMap(desired.policies)
	if err != nil {
		return nil, err
	}
	app := map[string]string{}
	if applied != nil {
		if app, err = policyDigestMap(applied.policies()); err != nil {
			return nil, err
		}
	}
	keys := map[string]bool{}
	for k := range des {
		keys[k] = true
	}
	for k := range app {
		keys[k] = true
	}
	for k := range observed {
		keys[k] = true
	}

	report := &ThreeWayReport{
		Status: ThreeWayConverged,
		At:     time.Now().UTC(),
		Items:  make([]ThreeWayItem, 0, len(keys)),
		Counts: map[string]int{},
	}
	hasUnknown, hasConflict, hasDrift := false, false, false
	for k := range keys {
		d, hasD := des[k]
		a, hasA := app[k]
		obs, hasObs := observed[k]
		item := ThreeWayItem{Key: k, DesiredSHA256: d, AppliedSHA256: a}
		if hasObs && obs.Exists {
			item.GitOpsOwner = obs.GitOpsOwner
			item.ObservedSHA256 = obs.SHA256
			item.ObservedUID = obs.UID
			item.ObservedVersion = obs.ResourceVersion
		}
		switch {
		case !hasObs || obs.Err != "":
			item.Status, item.Action = ThreeWayUnknownState, "review"
			item.Reason = obs.Err
			if item.Reason == "" {
				item.Reason = "missing observation"
			}
			hasUnknown = true
		case obs.Terminating:
			item.Status, item.Action, item.Reason = ThreeWayUnknownState, "review", "policy is terminating"
			hasUnknown = true
		case obs.Exists && !obs.Managed:
			item.Status, item.Action, item.Reason = ThreeWayOwnershipConflict, "review", "existing policy lacks our management label"
			hasConflict = true
		case hasD && obs.Exists && obs.SHA256 == d:
			item.Status, item.Action = ThreeWayConverged, "none"
		case !hasD && !hasA && obs.Exists && obs.Managed:
			item.Status, item.Action, item.Reason = ThreeWayOrphanedManaged, "review", "managed policy is in neither desired nor applied state"
			hasDrift = true
		case !hasD && hasA && obs.Exists && obs.SHA256 == a:
			item.Status, item.Action, item.Reason = ThreeWayRetire, "delete", "removed from desired state while unchanged since last apply"
			hasDrift = true
		case !hasD && hasA && obs.Exists && obs.SHA256 != a:
			item.Status, item.Action, item.Reason = ThreeWayConflictDetected, "review", "removed from desired state but modified live since last apply"
			hasConflict = true
		case !hasD && !obs.Exists:
			item.Status, item.Action = ThreeWayConverged, "none"
		case hasD && !hasA && !obs.Exists:
			item.Status, item.Action, item.Reason = ThreeWayDesiredChanged, "create", "new policy in desired state"
			hasDrift = true
		case hasD && !hasA && obs.Exists && obs.SHA256 != d:
			item.Status, item.Action, item.Reason = ThreeWayConflictDetected, "review", "live managed policy differs from desired state with no applied baseline"
			hasConflict = true
		case hasD && hasA && d != a && obs.Exists && obs.SHA256 == a:
			item.Status, item.Action, item.Reason = ThreeWayDesiredChanged, "update", "desired intent changed while live state still matches last apply"
			hasDrift = true
		case hasD && hasA && d == a && !obs.Exists:
			item.Status, item.Action, item.Reason = ThreeWayDriftDetected, "create", "previously applied policy is missing from the cluster"
			hasDrift = true
		case hasD && hasA && d == a && obs.Exists && obs.SHA256 != a:
			item.Status, item.Action, item.Reason = ThreeWayDriftDetected, "update", "live policy diverged from both desired and applied state"
			hasDrift = true
		default:
			item.Status, item.Action, item.Reason = ThreeWayConflictDetected, "review", "both desired intent and live state changed since last apply"
			hasConflict = true
		}
		if hasObs && obs.Exists && obs.GitOpsOwner != "" && (item.Action == "create" || item.Action == "update" || item.Action == "delete") {
			item.Action = "propose-git"
			item.Reason = fmt.Sprintf("managed by %s; propose change via Git instead of direct cluster write (%s)", obs.GitOpsOwner, item.Reason)
		}
		report.Counts[item.Status]++
		report.Items = append(report.Items, item)
	}
	slices.SortFunc(report.Items, func(x, y ThreeWayItem) int { return strings.Compare(x.Key, y.Key) })
	switch {
	case hasUnknown:
		report.Status = ThreeWayUnknownState
	case hasConflict:
		report.Status = ThreeWayConflictDetected
	case hasDrift:
		report.Status = ThreeWayDriftDetected
	}
	return report, nil
}
