package guard

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	authv1 "k8s.io/api/authorization/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	coordinationclient "k8s.io/client-go/kubernetes/typed/coordination/v1"
)

// A single lock in the cluster's stable system namespace covers every brand and Cluster instance.
const (
	mutationLeaseNamespace = metav1.NamespaceSystem
	mutationLeaseName      = "diamondkube-mutation"
	mutationLeaseTimeout   = 20 * time.Second
)

// MutationLease is the receipt for a confirmed acquisition. Only the exact object returned by
// Create may be released. Its fields are immutable after acquisition.
type MutationLease struct {
	client  coordinationclient.LeaseInterface
	holder  string
	uid     types.UID
	version string
}

// MutationLeaseInfo describes the current cluster-wide mutation lock without modifying it.
// An existing lock's age alone never proves the holder stopped.
type MutationLeaseInfo struct {
	Namespace       string     `json:"namespace"`
	Name            string     `json:"name"`
	Exists          bool       `json:"exists"`
	Holder          string     `json:"holder,omitempty"`
	AcquireTime     *time.Time `json:"acquireTime,omitempty"`
	Age             string     `json:"age,omitempty"`
	UID             string     `json:"uid,omitempty"`
	ResourceVersion string     `json:"resourceVersion,omitempty"`
	ManagedBy       string     `json:"managedBy,omitempty"`
	ManagedByUs     bool       `json:"managedByUs"`
	Terminating     bool       `json:"terminating,omitempty"`
	HasExpiry       bool       `json:"hasExpiry,omitempty"`
}

// InspectMutationLease performs a read-only Get of the cluster-wide mutation lock.
// It never creates, updates, renews or deletes the Lease.
func (c *Cluster) InspectMutationLease(ctx context.Context) (*MutationLeaseInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	got, err := c.kube.CoordinationV1().Leases(mutationLeaseNamespace).Get(ctx, mutationLeaseName, metav1.GetOptions{})
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if apierrors.IsNotFound(err) {
		// A missing endpoint can also return 404. Only a named Lease NotFound proves absence.
		var status apierrors.APIStatus
		if errors.As(err, &status) {
			d := status.Status().Details
			if d != nil && d.Name == mutationLeaseName && d.Group == "coordination.k8s.io" && d.Kind == "leases" {
				return &MutationLeaseInfo{Namespace: mutationLeaseNamespace, Name: mutationLeaseName}, nil
			}
		}
	}
	if err != nil {
		return nil, fmt.Errorf("inspect mutation lease %s/%s: %w", mutationLeaseNamespace, mutationLeaseName, err)
	}
	if got == nil || got.Namespace != mutationLeaseNamespace || got.Name != mutationLeaseName {
		return nil, fmt.Errorf("inspect mutation lease %s/%s: empty or mismatched API response", mutationLeaseNamespace, mutationLeaseName)
	}
	info := &MutationLeaseInfo{
		Namespace:       got.Namespace,
		Name:            got.Name,
		Exists:          true,
		UID:             string(got.UID),
		ResourceVersion: got.ResourceVersion,
		ManagedBy:       got.Labels[managedByLabel],
		ManagedByUs:     got.Labels[managedByLabel] == managedBy,
		Terminating:     got.DeletionTimestamp != nil,
		HasExpiry:       got.Spec.LeaseDurationSeconds != nil || got.Spec.RenewTime != nil,
	}
	if got.Spec.HolderIdentity != nil {
		info.Holder = *got.Spec.HolderIdentity
	}
	if got.Spec.AcquireTime != nil {
		at := got.Spec.AcquireTime.Time.UTC()
		info.AcquireTime = &at
		age := time.Since(at).Round(time.Second)
		if age < 0 {
			age = 0
		}
		info.Age = age.String()
	}
	return info, nil
}

// RecoverMutationLease requests deletion of an explicitly inspected orphaned Lease.
// Confirmation is the operator's assertion that the writer and in-flight requests have stopped,
// live state was reconciled, and other writers are excluded. It does not restore policies.
func (c *Cluster) RecoverMutationLease(ctx context.Context, holder, uid, version string, confirmed bool) error {
	if !confirmed || holder == "" || uid == "" || version == "" {
		return errors.New("recovery requires the inspected holder, UID, resource version and explicit stopped-writer confirmation")
	}
	if err := c.beginMutation(ctx); err != nil {
		return err
	}
	defer c.mutation.Unlock()
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	info, err := c.InspectMutationLease(ctx)
	if err != nil {
		return err
	}
	if !info.Exists || !info.ManagedByUs || info.Terminating || info.HasExpiry ||
		info.Holder != holder || info.UID != uid || info.ResourceVersion != version {
		return errors.New("the inspected lock is no longer an exact, non-expiring, non-terminating DiamondKube Lease; inspect again without deleting anything")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	id := types.UID(uid)
	err = c.kube.CoordinationV1().Leases(mutationLeaseNamespace).Delete(ctx, mutationLeaseName, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &id, ResourceVersion: &version},
	})
	if err != nil {
		return fmt.Errorf("orphan lock deletion was not confirmed; inspect again: %w", err)
	}
	return nil
}

// mutationLeasePermissions checks both the ability to reserve the lock and the ability to
// release it. Create cannot be restricted by resource name; Delete can. The review is
// advisory about current access, not a guarantee that access will remain unchanged.
func (c *Cluster) mutationLeasePermissions(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	for _, verb := range []string{"create", "delete"} {
		if err := ctx.Err(); err != nil {
			return err
		}
		attr := &authv1.ResourceAttributes{
			Namespace: mutationLeaseNamespace,
			Verb:      verb,
			Group:     "coordination.k8s.io",
			Version:   "v1",
			Resource:  "leases",
		}
		where := mutationLeaseNamespace
		if verb == "delete" {
			attr.Name = mutationLeaseName
			where += "/" + mutationLeaseName
		}
		if err := c.reviewMutationPermission(ctx, attr, where); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// reviewMutationPermission fails closed on denial, contradictory or indeterminate reviews.
func (c *Cluster) reviewMutationPermission(ctx context.Context, attr *authv1.ResourceAttributes, where string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r, err := c.kube.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authv1.SelfSubjectAccessReview{
		Spec: authv1.SelfSubjectAccessReviewSpec{ResourceAttributes: attr},
	}, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("check mutation permission to %s %s in %s: %w", attr.Verb, attr.Resource, where, err)
	}
	if r == nil {
		return fmt.Errorf("mutation permission to %s %s in %s is unconfirmed: empty authorization response", attr.Verb, attr.Resource, where)
	}
	if r.Status.EvaluationError != "" {
		return fmt.Errorf("mutation permission to %s %s in %s is unconfirmed: %s", attr.Verb, attr.Resource, where, r.Status.EvaluationError)
	}
	if !r.Status.Allowed || r.Status.Denied {
		return fmt.Errorf("mutation permission to %s %s in %s was not granted", attr.Verb, attr.Resource, where)
	}
	return ctx.Err()
}

// AcquireMutationLease attempts to create the cluster-wide mutation lock. There is no expiry or
// automatic takeover: even an old lock may belong to a writer that can resume. The caller must
// not begin mutations unless this returns a receipt without an error.
func (c *Cluster) AcquireMutationLease(ctx context.Context) (*MutationLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	if err := c.mutationLeasePermissions(ctx); err != nil {
		return nil, err
	}
	holder := rand.Text()
	now := metav1.NewMicroTime(time.Now().UTC())
	client := c.kube.CoordinationV1().Leases(mutationLeaseNamespace)
	want := &coordinationv1.Lease{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: mutationLeaseNamespace,
			Name:      mutationLeaseName,
			Labels:    map[string]string{managedByLabel: managedBy},
		},
		Spec: coordinationv1.LeaseSpec{HolderIdentity: &holder, AcquireTime: &now},
	}
	got, err := client.Create(ctx, want, metav1.CreateOptions{FieldManager: managedBy})
	if apierrors.IsAlreadyExists(err) {
		// Never update, renew, delete or take over an existing lock, even if it looks old.
		return nil, fmt.Errorf("%w: lease %s/%s already exists: %w", ErrBusy, mutationLeaseNamespace, mutationLeaseName, err)
	}
	if err != nil {
		if apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) || apierrors.IsInvalid(err) ||
			apierrors.IsBadRequest(err) || apierrors.IsNotFound(err) {
			return nil, fmt.Errorf("acquire mutation lease %s/%s: %w", mutationLeaseNamespace, mutationLeaseName, err)
		}
		// The server may have accepted Create even if the response never reached us.
		return nil, fmt.Errorf("acquisition of mutation lease %s/%s for holder %s is unconfirmed; no mutations may start: %w",
			mutationLeaseNamespace, mutationLeaseName, holder, err)
	}
	if got == nil || got.Namespace != mutationLeaseNamespace || got.Name != mutationLeaseName ||
		got.UID == "" || got.ResourceVersion == "" || got.DeletionTimestamp != nil ||
		got.Spec.HolderIdentity == nil || *got.Spec.HolderIdentity != holder || got.Labels[managedByLabel] != managedBy {
		return nil, fmt.Errorf("acquisition of mutation lease %s/%s for holder %s is unconfirmed; the returned identity was incomplete or changed, no cleanup was attempted",
			mutationLeaseNamespace, mutationLeaseName, holder)
	}
	return &MutationLease{client: client, holder: holder, uid: got.UID, version: got.ResourceVersion}, nil
}

// Release requests deletion only of the exact lease version acquired by this operation.
// It uses a bounded context independent of the operation's cancellation. A missing, changed
// or unconfirmed lock is reported, never repaired by deleting what currently has that name.
func (l *MutationLease) Release(ctx context.Context) error {
	if l == nil || l.client == nil || l.holder == "" || l.uid == "" || l.version == "" {
		return errors.New("cannot release a mutation lease without a confirmed acquisition")
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mutationLeaseTimeout)
	defer cancel()
	err := l.client.Delete(ctx, mutationLeaseName, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &l.uid, ResourceVersion: &l.version},
	})
	if err != nil {
		return fmt.Errorf("release mutation lease %s/%s for holder %s was not confirmed: %w",
			mutationLeaseNamespace, mutationLeaseName, l.holder, err)
	}
	return nil
}

// MutationReleaseError distinguishes an unsuccessful lock release from the operation itself.
// Completed means the operation callback returned successfully.
type MutationReleaseError struct {
	Completed bool
	Err       error
}

// Error describes whether the operation completed before the release failure.
func (e *MutationReleaseError) Error() string {
	if e.Completed {
		return "mutation completed, but lease release failed: " + e.Err.Error()
	}
	return "lease release failed after unsuccessful mutation: " + e.Err.Error()
}

// Unwrap preserves the original API error for errors.Is and errors.As.
func (e *MutationReleaseError) Unwrap() error { return e.Err }

// MutationJournalError describes an outcome record that could not be confirmed after work ran.
// No release is attempted; the operator must inspect the Lease. Completed means the callback succeeded.
type MutationJournalError struct {
	Completed bool
	Err       error
}

// Error reports the unconfirmed outcome separately from policy operation errors.
func (e *MutationJournalError) Error() string {
	if e.Completed {
		return "mutation completed, but journal outcome was not confirmed; no lease release attempted; inspect the mutation lock: " + e.Err.Error()
	}
	return "journal outcome was not confirmed after unsuccessful mutation; no lease release attempted; inspect the mutation lock: " + e.Err.Error()
}

// Unwrap preserves the underlying API error.
func (e *MutationJournalError) Unwrap() error { return e.Err }

// Mutation permits protected operations only during a WithMutation callback.
type Mutation struct{ state *mutationState }

// mutationState is shared by copies of a session and cleared before releasing the Lease.
type mutationState struct {
	mu           sync.Mutex
	cluster      *Cluster
	intent       *mutationJournalReceipt
	checkpointed bool
}

// JournalRef returns the active mutation's "holder/leaseUID" journal identity,
// or an empty string if the session is inactive or has no confirmed intent.
func (m *Mutation) JournalRef() string {
	if m == nil || m.state == nil {
		return ""
	}
	m.state.mu.Lock()
	defer m.state.mu.Unlock()
	if m.state.intent == nil || m.state.intent.entry.Holder == "" || m.state.intent.entry.LeaseUID == "" {
		return ""
	}
	return m.state.intent.entry.Holder + "/" + string(m.state.intent.entry.LeaseUID)
}

// run serializes session operations and rejects calls after the session has expired.
func (m *Mutation) run(do func(*Cluster) error) error {
	if m == nil || m.state == nil {
		return errors.New("mutation session is not active")
	}
	if !m.state.mu.TryLock() {
		return ErrBusy
	}
	defer m.state.mu.Unlock()
	if m.state.cluster == nil {
		return errors.New("mutation session is not active")
	}
	return do(m.state.cluster)
}

// WithMutation holds both mutation guards across preparation, policy changes, recovery
// and finalization. The callback must finish all its work before returning.
func (c *Cluster) WithMutation(ctx context.Context, do func(*Mutation) error) error {
	return c.WithMutationOperation(ctx, "unspecified", do)
}

// WithMutationOperation writes the journal intent before preparation or policy changes.
// The result must be confirmed before requesting Lease release; an unknown outcome skips release.
func (c *Cluster) WithMutationOperation(ctx context.Context, operation string, do func(*Mutation) error) (err error) {
	if !validMutationOperation(operation) {
		return errors.New("unknown mutation operation")
	}
	if err = c.beginMutation(ctx); err != nil {
		return err
	}
	defer c.mutation.Unlock()
	if err = c.mutationJournalPermissions(ctx); err != nil {
		return err
	}
	lease, err := c.AcquireMutationLease(ctx)
	if err != nil {
		return err
	}
	state := &mutationState{}
	var intent *mutationJournalReceipt
	completed := false
	defer func() {
		state.mu.Lock()
		state.cluster, state.intent = nil, nil
		state.mu.Unlock()
		if intent != nil {
			if _, journalErr := c.finishMutationJournal(ctx, intent, completed); journalErr != nil {
				err = errors.Join(err, &MutationJournalError{Completed: completed, Err: journalErr})
				// No confirmed outcome: do not allow a new writer to hide the interrupted evidence.
				return
			}
		}
		if releaseErr := lease.Release(ctx); releaseErr != nil {
			err = errors.Join(err, &MutationReleaseError{Completed: completed, Err: releaseErr})
		}
	}()
	intent, err = c.beginMutationJournal(ctx, lease, operation)
	if err != nil {
		return err
	}
	// The intent is confirmed, but cancellation may have arrived before the callback.
	if err = ctx.Err(); err != nil {
		return err
	}
	state.cluster, state.intent = c, intent
	err = do(&Mutation{state: state})
	completed = err == nil
	return err
}

// Apply changes policies within the already-held mutation session.
func (m *Mutation) Apply(ctx context.Context, choices Choices, digest string, emit func(Event)) (before Snapshot, record *Record, err error) {
	err = m.run(func(c *Cluster) error {
		var applyErr error
		before, record, applyErr = c.apply(ctx, choices, digest, emit, func(ctx context.Context, before Snapshot, lists []imageListBaseline) error {
			return m.capturePolicyCheckpoint(ctx, c, before, digest, lists)
		})
		return applyErr
	})
	return
}

// Restore restores policies within the already-held mutation session.
func (m *Mutation) Restore(ctx context.Context, before Snapshot) error {
	return m.run(func(c *Cluster) error {
		return c.restoreWithCheckpoint(ctx, before, func(ctx context.Context, now Snapshot) error {
			return m.capturePolicyCheckpoint(ctx, c, now, "", nil)
		})
	})
}

// RemoveAll removes policies and their auxiliary records within the session.
func (m *Mutation) RemoveAll(ctx context.Context) error {
	return m.run(func(c *Cluster) error {
		return c.removeAll(ctx, func(ctx context.Context, now Snapshot) error {
			lists, err := c.removeListBaselines(ctx)
			if err != nil {
				return err
			}
			return m.capturePolicyCheckpoint(ctx, c, now, "", lists)
		})
	})
}

// PutBack repairs missing policies within the session.
func (m *Mutation) PutBack(ctx context.Context, v *Review, say func(string)) error {
	return m.run(func(c *Cluster) error {
		observed, err := c.repairObservations(ctx, v)
		if err != nil {
			return err
		}
		if err := m.captureCheckpoint(ctx, c, "repair-target-observation", "", observed, nil); err != nil {
			return err
		}
		return c.putBack(ctx, v, say)
	})
}

// capturePolicyCheckpoint records the existing managed-policy observation, not a new discovery pass.
func (m *Mutation) capturePolicyCheckpoint(ctx context.Context, c *Cluster, before Snapshot, plan string, lists []imageListBaseline) error {
	observed, err := policyObservations(before)
	if err != nil {
		return err
	}
	return m.captureCheckpoint(ctx, c, "managed-policy-observation", plan, observed, lists)
}

// captureCheckpoint permits one checkpoint attempt per mutation session, while run holds the
// session mutex. A retry after an uncertain Create cannot overwrite or adopt the first checkpoint.
func (m *Mutation) captureCheckpoint(ctx context.Context, c *Cluster, scope, plan string, observed []policyObservation, lists []imageListBaseline) error {
	if m.state.checkpointed {
		return errors.New("mutation session already attempted a policy checkpoint; start a new mutation")
	}
	m.state.checkpointed = true
	return c.persistMutationCheckpoint(ctx, m.state.intent, scope, plan, observed, lists)
}
