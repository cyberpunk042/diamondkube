package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	kjson "sigs.k8s.io/json"
)

const mutationResolutionKey = "resolution.json"

// MutationResolution is an immutable operator attestation made before requesting Lease deletion.
// It is not proof of deletion, policy correctness, or the identity of the human operator.
type MutationResolution struct {
	Version          int       `json:"version"`
	Holder           string    `json:"holder"`
	LeaseUID         string    `json:"leaseUID"`
	LeaseVersion     string    `json:"leaseVersion"`
	Operation        string    `json:"operation"`
	IntentUID        string    `json:"intentUID"`
	ResultUID        string    `json:"resultUID,omitempty"`
	Outcome          string    `json:"recordedOutcome"`
	CheckpointUID    string    `json:"checkpointUID"`
	CheckpointDigest string    `json:"checkpointSHA256"`
	EvidenceDigest   string    `json:"evidenceSHA256"`
	At               time.Time `json:"at"`
	Confirmation     string    `json:"confirmation"`
}

// validate checks that a resolution is bound to the original intent and checkpoint. Its recorded
// outcome is historical: a subsequent result may change the current reconciliation report.
func (e MutationResolution) validate(r *MutationReconciliation) error {
	if r == nil || e.Version != mutationJournalVersion || e.Holder != r.Holder ||
		e.LeaseUID != r.LeaseUID || e.LeaseVersion != r.LeaseVersion || e.Operation != r.Operation ||
		e.IntentUID != r.IntentUID || e.CheckpointUID != r.CheckpointUID || e.CheckpointDigest != r.CheckpointDigest ||
		!validJournalIdentity(e.IntentUID) || !validJournalIdentity(e.CheckpointUID) ||
		!validFingerprint(e.CheckpointDigest) || !validFingerprint(e.EvidenceDigest) ||
		e.At.IsZero() || e.Confirmation != "stopped-and-reconciled" {
		return errors.New("invalid mutation resolution identity or checkpoint link")
	}
	switch e.Outcome {
	case "not-recorded":
		if e.ResultUID != "" {
			return errors.New("resolution has a result UID without an outcome")
		}
	case "completed", "uncertain":
		if !validJournalIdentity(e.ResultUID) {
			return errors.New("resolution lacks its recorded result identity")
		}
	default:
		return errors.New("invalid resolution outcome")
	}
	return nil
}

// decodeMutationResolution checks the exact immutable journal slot before decoding its contents.
func decodeMutationResolution(m *corev1.ConfigMap, r *MutationReconciliation) (*MutationResolution, error) {
	name := journalName(r.Holder, types.UID(r.LeaseUID), "resolution")
	if m == nil || m.Name != name || m.Namespace != mutationLeaseNamespace || m.UID == "" || m.ResourceVersion == "" ||
		m.DeletionTimestamp != nil || m.Labels[managedByLabel] != managedBy || m.Labels[mutationJournalLabel] != "v1" ||
		m.Immutable == nil || !*m.Immutable || len(m.Data) != 1 || len(m.BinaryData) != 0 {
		return nil, fmt.Errorf("invalid mutation resolution object %s", name)
	}
	b := m.Data[mutationResolutionKey]
	if len(b) == 0 || len(b) > 4096 {
		return nil, errors.New("invalid mutation resolution size")
	}
	var e MutationResolution
	strict, err := kjson.UnmarshalStrict([]byte(b), &e)
	if err := errors.Join(append(strict, err)...); err != nil {
		return nil, err
	}
	if err := e.validate(r); err != nil {
		return nil, err
	}
	return &e, nil
}

// readMutationResolution returns nil only for an exact named NotFound, not an ambiguous read.
func (c *Cluster) readMutationResolution(ctx context.Context, r *MutationReconciliation) (*MutationResolution, error) {
	name := journalName(r.Holder, types.UID(r.LeaseUID), "resolution")
	got, err := c.kube.CoreV1().ConfigMaps(mutationLeaseNamespace).Get(ctx, name, metav1.GetOptions{})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if reconciliationNamedNotFound(err, "", "configmaps", name) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read mutation resolution: %w", err)
	}
	return decodeMutationResolution(got, r)
}

// createMutationResolution appends one record, never adopting an existing or uncertain Create.
// Successful persistence is an attestation, not a claim that the Lease has been deleted.
func (c *Cluster) createMutationResolution(ctx context.Context, r *MutationReconciliation) error {
	e := MutationResolution{
		Version: mutationJournalVersion, Holder: r.Holder, LeaseUID: r.LeaseUID, LeaseVersion: r.LeaseVersion,
		Operation: r.Operation, IntentUID: r.IntentUID, ResultUID: r.ResultUID, Outcome: r.Outcome,
		CheckpointUID: r.CheckpointUID, CheckpointDigest: r.CheckpointDigest, EvidenceDigest: r.EvidenceDigest,
		At: time.Now().UTC(), Confirmation: "stopped-and-reconciled",
	}
	if err := e.validate(r); err != nil {
		return err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if len(b) > 4096 {
		return errors.New("mutation resolution exceeds its size bound")
	}
	immutable := true
	want := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: mutationLeaseNamespace,
			Name:      journalName(r.Holder, types.UID(r.LeaseUID), "resolution"),
			Labels:    map[string]string{managedByLabel: managedBy, mutationJournalLabel: "v1"},
		},
		Immutable: &immutable,
		Data:      map[string]string{mutationResolutionKey: string(b)},
	}
	got, err := c.kube.CoreV1().ConfigMaps(mutationLeaseNamespace).Create(ctx, want, metav1.CreateOptions{FieldManager: managedBy})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := decodeMutationResolution(got, r); err != nil {
		return err
	}
	if got.Data[mutationResolutionKey] != string(b) {
		return errors.New("mutation resolution response changed")
	}
	return nil
}

// resolutionEligible rejects incomplete or terminating observations. Differences are permitted
// because the operator, not a before-state hash, determines the reconciled intended state.
func resolutionEligible(r *MutationReconciliation) error {
	if !r.InventoryRetained || (r.Scope == "managed-policy-observation" &&
		(r.InventoryStatus == "unconfirmed" || r.ObservedDetailsRetained == nil || !*r.ObservedDetailsRetained)) {
		return errors.New("resolution requires retained, confirmed policy observations")
	}
	for _, p := range r.Policies {
		if p.Live == nil || p.Status == "unconfirmed" || p.Status == "terminating" {
			return errors.New("resolution requires confirmed, non-terminating policy observations")
		}
	}
	for _, l := range r.ImageLists {
		if l.Live == nil || l.Status == "unconfirmed" || l.Status == "terminating" {
			return errors.New("resolution requires confirmed, non-terminating image-list observations")
		}
	}
	return nil
}

// verifyResolutionEvidence rechecks immutable journal identities and outcome around the append.
// It cannot fence external policy writers; the explicit stopped-writer confirmation is required.
func (c *Cluster) verifyResolutionEvidence(ctx context.Context, r *MutationReconciliation) error {
	intent, result, err := c.readMutationJournal(ctx, r.Holder, types.UID(r.LeaseUID))
	if err != nil {
		return err
	}
	if string(intent.uid) != r.IntentUID || intent.entry.LeaseVersion != r.LeaseVersion || intent.entry.Operation != r.Operation {
		return errors.New("resolution intent changed")
	}
	if (result == nil && r.Outcome != "not-recorded") ||
		(result != nil && (string(result.uid) != r.ResultUID || result.entry.Stage != r.Outcome)) {
		return errors.New("resolution outcome changed")
	}
	cp, err := c.readMutationCheckpoint(ctx, intent)
	if err != nil {
		return err
	}
	if string(cp.storageUID) != r.CheckpointUID || cp.storageDigest != r.CheckpointDigest {
		return errors.New("resolution checkpoint changed")
	}
	return nil
}

// ResolveMutation records a deliberate stopped-writer confirmation tied to fresh reconciliation
// evidence, then requests deletion of only the inspected Lease. It never replays policies.
// A failed or unconfirmed record prevents deletion; a failed deletion leaves the attestation intact.
func (c *Cluster) ResolveMutation(ctx context.Context, holder, uid, version, digest string, confirmed bool) error {
	if !confirmed || !validJournalIdentity(holder) || !validJournalIdentity(uid) || !validJournalIdentity(version) || !validFingerprint(digest) {
		return errors.New("resolution requires the inspected holder, UID, version, evidence digest and stopped-writer confirmation")
	}
	if err := c.beginMutation(ctx); err != nil {
		return err
	}
	defer c.mutation.Unlock()
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	r, err := c.ReconcileMutation(ctx, holder, uid)
	if err != nil {
		return err
	}
	e := mutationJournalEntry{Holder: holder, LeaseUID: types.UID(uid), LeaseVersion: version}
	if version != r.LeaseVersion || !r.Lease.Exists || !r.Lease.ManagedByUs || r.Lease.Terminating || r.Lease.HasExpiry ||
		r.Lease.Holder != holder || r.Lease.UID != uid || r.Lease.ResourceVersion != version {
		return errors.New("resolution requires the exact inspected, non-expiring, non-terminating Lease")
	}
	if r.Resolution != nil {
		return errors.New("resolution was already recorded; inspect the existing resolution and Lease before manual recovery")
	}
	if r.EvidenceDigest != digest {
		return errors.New("reconciliation evidence changed; review fresh evidence before resolving")
	}
	if err := resolutionEligible(r); err != nil {
		return err
	}
	if err := c.verifyMutationJournalLease(ctx, e); err != nil {
		return err
	}
	if err := c.verifyResolutionEvidence(ctx, r); err != nil {
		return err
	}
	if err := c.createMutationResolution(ctx, r); err != nil {
		return fmt.Errorf("mutation resolution was not confirmed; no Lease deletion attempted: %w", err)
	}
	if err := c.verifyResolutionEvidence(ctx, r); err != nil {
		return fmt.Errorf("resolution recorded but Lease deletion not attempted: %w", err)
	}
	if err := c.verifyMutationJournalLease(ctx, e); err != nil {
		return fmt.Errorf("resolution recorded but Lease deletion not attempted: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("resolution recorded but Lease deletion not attempted: %w", err)
	}
	id := types.UID(uid)
	if err := c.kube.CoordinationV1().Leases(mutationLeaseNamespace).Delete(ctx, mutationLeaseName, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &id, ResourceVersion: &version},
	}); err != nil {
		return fmt.Errorf("resolution recorded but Lease deletion not confirmed; inspect again: %w", err)
	}
	return nil
}
