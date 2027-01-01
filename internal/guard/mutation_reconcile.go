package guard

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
)

// MutationReconciliation reports read-only evidence, not an authorization to recover.
// The reads are sequential and do not prove that the original writer has stopped.
type MutationReconciliation struct {
	Holder                  string                 `json:"holder"`
	LeaseUID                string                 `json:"leaseUID"`
	LeaseVersion            string                 `json:"leaseVersion"`
	Operation               string                 `json:"operation"`
	Outcome                 string                 `json:"recordedOutcome"`
	CheckpointAt            time.Time              `json:"checkpointAt"`
	Scope                   string                 `json:"scope"`
	BeforeCount             int                    `json:"beforeCount"`
	BeforeDigest            string                 `json:"beforeInventorySHA256"`
	InventoryRetained       bool                   `json:"inventoryRetained"`
	InventoryStatus         string                 `json:"inventoryStatus"`
	ObservedCount           *int                   `json:"observedCount,omitempty"`
	ObservedDigest          string                 `json:"observedInventorySHA256,omitempty"`
	ObservedDetailsRetained *bool                  `json:"observedDetailsRetained,omitempty"`
	Policies                []PolicyReconciliation `json:"policies"`
	ImageLists              []ListReconciliation   `json:"imageLists"`
	Lease                   *MutationLeaseInfo     `json:"leaseAtEnd"`
	IntentUID               string                 `json:"intentUID"`
	ResultUID               string                 `json:"resultUID,omitempty"`
	CheckpointUID           string                 `json:"checkpointUID"`
	CheckpointDigest        string                 `json:"checkpointSHA256"`
	EvidenceDigest          string                 `json:"evidenceSHA256"`
	Resolution              *MutationResolution    `json:"resolution,omitempty"`
}

// PolicyReconciliation compares one checkpoint identity with a named read or an additionally
// observed managed policy. Only identity and fingerprints are included, never resource bodies.
type PolicyReconciliation struct {
	Before *policyObservation `json:"before,omitempty"`
	Live   *policyObservation `json:"live,omitempty"`
	Status string             `json:"status"`
}

// ListReconciliation compares only ConfigMap identities and resource versions, not their payloads.
type ListReconciliation struct {
	Before listObservation  `json:"before"`
	Live   *listObservation `json:"live,omitempty"`
	Status string           `json:"status"`
}

// reconciliationNamedNotFound distinguishes an absent named object from a missing API endpoint.
func reconciliationNamedNotFound(err error, group, resource, name string) bool {
	var status apierrors.APIStatus
	if !apierrors.IsNotFound(err) || !errors.As(err, &status) {
		return false
	}
	d := status.Status().Details
	return d != nil && d.Name == name && d.Group == group && d.Kind == resource
}

// comparePolicy separates a change of object identity, content or resource version.
func comparePolicy(before, live policyObservation) string {
	switch {
	case !before.Exists && !live.Exists:
		return "still-absent"
	case !before.Exists:
		return "appeared"
	case !live.Exists:
		return "missing"
	case before.UID != live.UID:
		return "replaced"
	case before.Content != live.Content || before.Managed != live.Managed:
		return "content-changed"
	case before.Version != live.Version:
		return "version-changed"
	default:
		return "observed-match"
	}
}

// reconcilePolicy reads the recorded identity directly, even if its ownership label changed.
// An incompatible API mapping, failed read or invalid response is unconfirmed, never absence.
func (c *Cluster) reconcilePolicy(ctx context.Context, before policyObservation) PolicyReconciliation {
	r := PolicyReconciliation{Before: &before, Status: "unconfirmed"}
	o := &unstructured.Unstructured{}
	o.SetAPIVersion(before.APIVersion)
	o.SetKind(before.Kind)
	o.SetNamespace(before.Namespace)
	o.SetName(before.Name)
	gvr, ok := gvrOf(o)
	if !ok || gvr.GroupVersion().String() != before.APIVersion {
		return r
	}
	got, err := c.client(o).Get(ctx, before.Name, metav1.GetOptions{})
	if ctx.Err() != nil {
		return r
	}
	if reconciliationNamedNotFound(err, gvr.Group, gvr.Resource, before.Name) {
		live, err := observedPolicy(o, false)
		if err == nil {
			r.Live, r.Status = &live, comparePolicy(before, live)
		}
		return r
	}
	if err != nil || got == nil {
		return r
	}
	live, err := observedPolicy(got, true)
	if err != nil || observationKey(live) != observationKey(before) {
		return r
	}
	r.Live, r.Status = &live, comparePolicy(before, live)
	if got.GetDeletionTimestamp() != nil {
		r.Status = "terminating"
	}
	return r
}

// reconcileList performs an exact named read and compares only the recorded identity metadata.
func (c *Cluster) reconcileList(ctx context.Context, before listObservation) ListReconciliation {
	r := ListReconciliation{Before: before, Status: "unconfirmed"}
	got, err := c.kube.CoreV1().ConfigMaps(before.Namespace).Get(ctx, before.Name, metav1.GetOptions{})
	if ctx.Err() != nil {
		return r
	}
	if reconciliationNamedNotFound(err, "", "configmaps", before.Name) {
		r.Live = &listObservation{Namespace: before.Namespace, Name: before.Name}
		r.Status = "still-absent"
		if before.Exists {
			r.Status = "missing"
		}
		return r
	}
	if err != nil || got == nil || got.Name != before.Name || got.Namespace != before.Namespace ||
		!validJournalIdentity(string(got.UID)) || !validJournalIdentity(got.ResourceVersion) {
		return r
	}
	r.Live = &listObservation{Namespace: got.Namespace, Name: got.Name, Exists: true, UID: got.UID, Version: got.ResourceVersion}
	switch {
	case got.DeletionTimestamp != nil:
		r.Status = "terminating"
	case !before.Exists:
		r.Status = "appeared"
	case before.UID != got.UID:
		r.Status = "replaced"
	case before.Version != got.ResourceVersion:
		r.Status = "version-changed"
	default:
		r.Status = "observed-match"
	}
	return r
}

// ReconcileMutation reads a specific immutable intent, outcome and checkpoint, then compares
// retained observations to live state. It neither acquires nor releases a lock, writes policies,
// nor treats an observed match as proof of safety. A missing or corrupt checkpoint is an error.
func (c *Cluster) ReconcileMutation(ctx context.Context, holder, uid string) (*MutationReconciliation, error) {
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	intent, result, err := c.readMutationJournal(ctx, holder, types.UID(uid))
	if err != nil {
		return nil, err
	}
	cp, err := c.readMutationCheckpoint(ctx, intent)
	if err != nil {
		return nil, fmt.Errorf("before-state checkpoint unavailable: %w", err)
	}
	r := &MutationReconciliation{
		Holder: holder, LeaseUID: uid, LeaseVersion: cp.LeaseVersion, Operation: cp.Operation,
		Outcome: "not-recorded", CheckpointAt: cp.At, Scope: cp.Scope,
		IntentUID: string(intent.uid), CheckpointUID: string(cp.storageUID), CheckpointDigest: cp.storageDigest,
		BeforeCount: cp.Count, BeforeDigest: cp.Digest, InventoryRetained: cp.InventoryRetained,
		InventoryStatus: "not-applicable", Policies: []PolicyReconciliation{}, ImageLists: []ListReconciliation{},
	}
	if result != nil {
		r.Outcome, r.ResultUID = result.entry.Stage, string(result.uid)
	}
	// Repair scope only knows its named targets; a digest-only repair has no recoverable identities.
	if !cp.InventoryRetained {
		r.InventoryStatus = "detail-unavailable"
	}
	known := make(map[string]bool, len(cp.Policies))
	for _, before := range cp.Policies {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		known[observationKey(before)] = true
		r.Policies = append(r.Policies, c.reconcilePolicy(ctx, before))
	}
	for _, before := range cp.Lists {
		r.ImageLists = append(r.ImageLists, c.reconcileList(ctx, before))
	}
	// Use the same observed managed inventory as checkpoint creation. Discovery can skip optional
	// types, so even an equal digest is only an observed-inventory match, not cluster completeness.
	if cp.Scope == "managed-policy-observation" {
		r.InventoryStatus = "unconfirmed"
		now, err := c.managed(ctx)
		if err == nil {
			observed, err := policyObservations(now)
			if err == nil {
				current, err := buildMutationCheckpoint(intent, cp.Scope, "", observed, nil)
				if err == nil {
					r.ObservedCount, r.ObservedDigest = &current.Count, current.Digest
					r.ObservedDetailsRetained = &current.InventoryRetained
					r.InventoryStatus = "observed-different"
					if current.Digest == cp.Digest && current.Count == cp.Count {
						r.InventoryStatus = "observed-match"
					}
					if cp.InventoryRetained && current.InventoryRetained {
						terminating := map[string]bool{}
						for _, o := range now {
							if o.GetDeletionTimestamp() != nil {
								id, err := observedPolicy(o, true)
								if err == nil {
									terminating[observationKey(id)] = true
								}
							}
						}
						for _, live := range current.Policies {
							if !known[observationKey(live)] {
								status := "newly-observed"
								if terminating[observationKey(live)] {
									status = "terminating"
								}
								r.Policies = append(r.Policies, PolicyReconciliation{Live: &live, Status: status})
							}
						}
					}
				}
			}
		}
	}
	r.Resolution, err = c.readMutationResolution(ctx, r)
	if err != nil {
		return nil, err
	}
	r.Lease, err = c.InspectMutationLease(ctx)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.EvidenceDigest, err = reconciliationDigest(r)
	if err != nil {
		return nil, err
	}
	return r, nil
}

// reconciliationDigest binds the reviewed observations and journal identities, excluding the
// changing Lease age and any later resolution record. Exact Lease identity is checked separately.
func reconciliationDigest(r *MutationReconciliation) (string, error) {
	copy := *r
	copy.Lease, copy.Resolution, copy.EvidenceDigest = nil, nil, ""
	b, err := json.Marshal(copy)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}
