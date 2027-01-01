package guard

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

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

// AcquireMutationLease attempts to create the cluster-wide mutation lock. There is no expiry or
// automatic takeover: even an old lock may belong to a writer that can resume. The caller must
// not begin mutations unless this returns a receipt without an error.
func (c *Cluster) AcquireMutationLease(ctx context.Context) (*MutationLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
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
