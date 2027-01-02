package guard

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"

	coordinationv1 "k8s.io/api/coordination/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

const (
	// LeaderLeaseName is distinct from diamondkube-mutation so observe-only reconciler
	// leader election never contends with cooperative mutation locking.
	LeaderLeaseName       = "diamondkube-reconciler-leader"
	defaultLeaderDuration = 30 * time.Second
)

// LeaderElector coordinates single-active observe-only controller replicas using a
// time-bounded Kubernetes coordination.k8s.io/v1 Lease with exact identity checks on release.
type LeaderElector struct {
	cluster   *Cluster
	namespace string
	name      string
	holder    string
	duration  time.Duration
	now       func() time.Time

	mu      sync.Mutex
	leading bool
	uid     types.UID
	version string
}

// NewLeaderElector builds a LeaderElector for the reconciler Lease in namespace (default WatcherSpace).
func (c *Cluster) NewLeaderElector(namespace, name string, duration time.Duration) *LeaderElector {
	if namespace == "" {
		namespace = c.brandName()
	}
	if name == "" {
		name = LeaderLeaseName
	}
	if duration <= 0 {
		duration = defaultLeaderDuration
	}
	return &LeaderElector{
		cluster:   c,
		namespace: namespace,
		name:      name,
		holder:    rand.Text(),
		duration:  duration,
		now:       time.Now,
	}
}

// Holder returns this replica's unique Lease holder identity.
func (e *LeaderElector) Holder() string { return e.holder }

// IsLeader reports whether this replica currently holds a confirmed leader Lease.
func (e *LeaderElector) IsLeader() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.leading
}

// TryAcquireOrRenew acquires the Lease if absent or expired, or renews it if already held
// by this replica. Returns (true, nil) when leading, (false, nil) when standing by.
func (e *LeaderElector) TryAcquireOrRenew(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if e.cluster == nil || e.cluster.kube == nil {
		return false, errors.New("leader elector requires a connected cluster")
	}
	now := e.now().UTC()
	microNow := metav1.NewMicroTime(now)
	durSec := int32(e.duration.Seconds())
	if durSec < 1 {
		durSec = 1
	}
	client := e.cluster.kube.CoordinationV1().Leases(e.namespace)
	got, err := client.Get(ctx, e.name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		want := &coordinationv1.Lease{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: e.namespace,
				Name:      e.name,
				Labels:    map[string]string{managedByLabel: managedBy},
			},
			Spec: coordinationv1.LeaseSpec{
				HolderIdentity:       &e.holder,
				LeaseDurationSeconds: &durSec,
				AcquireTime:          &microNow,
				RenewTime:            &microNow,
			},
		}
		created, cErr := client.Create(ctx, want, metav1.CreateOptions{FieldManager: managedBy})
		if apierrors.IsAlreadyExists(cErr) {
			e.setLeading(false, "", "")
			return false, nil
		}
		if cErr != nil {
			e.setLeading(false, "", "")
			return false, fmt.Errorf("acquire leader lease %s/%s: %w", e.namespace, e.name, cErr)
		}
		e.setLeading(true, created.UID, created.ResourceVersion)
		return true, nil
	}
	if err != nil {
		e.setLeading(false, "", "")
		return false, fmt.Errorf("read leader lease %s/%s: %w", e.namespace, e.name, err)
	}
	if got.Labels[managedByLabel] != managedBy {
		e.setLeading(false, "", "")
		return false, fmt.Errorf("leader lease %s/%s is not managed by DiamondKube", e.namespace, e.name)
	}

	curHolder := ""
	if got.Spec.HolderIdentity != nil {
		curHolder = *got.Spec.HolderIdentity
	}
	expired := true
	if got.Spec.RenewTime != nil {
		ttl := e.duration
		if got.Spec.LeaseDurationSeconds != nil && *got.Spec.LeaseDurationSeconds > 0 {
			ttl = time.Duration(*got.Spec.LeaseDurationSeconds) * time.Second
		}
		expired = !now.Before(got.Spec.RenewTime.Add(ttl))
	}
	if curHolder != e.holder && !expired {
		e.setLeading(false, "", "")
		return false, nil
	}

	next := got.DeepCopy()
	next.Spec.HolderIdentity = &e.holder
	next.Spec.LeaseDurationSeconds = &durSec
	next.Spec.RenewTime = &microNow
	if curHolder != e.holder {
		next.Spec.AcquireTime = &microNow
	}
	updated, uErr := client.Update(ctx, next, metav1.UpdateOptions{FieldManager: managedBy})
	if apierrors.IsConflict(uErr) {
		e.setLeading(false, "", "")
		return false, nil
	}
	if uErr != nil {
		e.setLeading(false, "", "")
		return false, fmt.Errorf("renew leader lease %s/%s: %w", e.namespace, e.name, uErr)
	}
	e.setLeading(true, updated.UID, updated.ResourceVersion)
	return true, nil
}

// Release relinquishes the Lease only if still owned with the exact UID and ResourceVersion.
func (e *LeaderElector) Release(ctx context.Context) error {
	e.mu.Lock()
	leading, uid, rv := e.leading, e.uid, e.version
	e.leading, e.uid, e.version = false, "", ""
	e.mu.Unlock()
	if !leading || uid == "" || rv == "" {
		return nil
	}
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mutationLeaseTimeout)
	defer cancel()
	err := e.cluster.kube.CoordinationV1().Leases(e.namespace).Delete(rctx, e.name, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &uid, ResourceVersion: &rv},
	})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// setLeading updates the replica's local leadership state atomically.
func (e *LeaderElector) setLeading(leading bool, uid types.UID, version string) {
	e.mu.Lock()
	e.leading, e.uid, e.version = leading, uid, version
	e.mu.Unlock()
}

// RunAsLeader renews independently of reconciliation frequency. The worker is
// cancelled and joined before relinquishing leadership; loss is fatal rather
// than allowing an unconfirmed leader to continue processing cycles.
func (e *LeaderElector) RunAsLeader(ctx context.Context, run func(context.Context) error) error {
	interval := e.duration / 3
	if interval <= 0 {
		return errors.New("invalid leader renewal interval")
	}
	acquire := func(ctx context.Context) (bool, error) {
		request, cancel := context.WithTimeout(ctx, interval)
		defer cancel()
		return e.TryAcquireOrRenew(request)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		ok, err := acquire(ctx)
		if err != nil {
			return err
		}
		if ok {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
	worker, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- run(worker) }()
	for {
		select {
		case err := <-done:
			cancel()
			return errors.Join(err, e.Release(ctx))
		case <-ctx.Done():
			cancel()
			return errors.Join(<-done, ctx.Err(), e.Release(ctx))
		case <-ticker.C:
			ok, err := acquire(worker)
			if !ok || err != nil {
				cancel()
				workerErr := <-done // Join the worker before reporting leadership loss.
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err == nil {
					err = errors.New("lease no longer held")
				}
				// Cancellation is expected. Preserve any independent worker failure.
				if workerErr != nil && !errors.Is(workerErr, context.Canceled) {
					err = errors.Join(err, workerErr)
				}
				return fmt.Errorf("reconciler leadership lost: %w", err)
			}
		}
	}
}
