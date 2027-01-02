package guard

import (
	"context"
	"errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ktesting "k8s.io/client-go/testing"
	"strings"
	"testing"
	"time"

	kubefake "k8s.io/client-go/kubernetes/fake"
)

func TestLeaderElectorAcquireRenewTakeoverAndRelease(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 2, 2, 0, 0, 0, time.UTC)
	kube := kubefake.NewClientset()
	c1 := &Cluster{kube: kube}
	c2 := &Cluster{kube: kube}

	e1 := c1.NewLeaderElector("diamondkube", "", 30*time.Second)
	e2 := c2.NewLeaderElector("diamondkube", "", 30*time.Second)
	e1.now = func() time.Time { return now }
	e2.now = func() time.Time { return now }

	// Replica 1 acquires; Replica 2 stands by before expiry.
	ok, err := e1.TryAcquireOrRenew(t.Context())
	if err != nil || !ok || !e1.IsLeader() {
		t.Fatalf("e1 should acquire leader lease: ok=%v err=%v", ok, err)
	}
	ok, err = e2.TryAcquireOrRenew(t.Context())
	if err != nil || ok || e2.IsLeader() {
		t.Fatalf("e2 should stand by while e1 holds fresh lease: ok=%v err=%v", ok, err)
	}

	// Replica 1 renews cleanly.
	now = now.Add(15 * time.Second)
	ok, err = e1.TryAcquireOrRenew(t.Context())
	if err != nil || !ok || !e1.IsLeader() {
		t.Fatalf("e1 should renew leader lease: ok=%v err=%v", ok, err)
	}

	// After expiry, Replica 2 takes over cleanly.
	now = now.Add(31 * time.Second)
	ok, err = e2.TryAcquireOrRenew(t.Context())
	if err != nil || !ok || !e2.IsLeader() {
		t.Fatalf("e2 should take over expired lease: ok=%v err=%v", ok, err)
	}
	// Replica 1 releasing its stale identity must not delete Replica 2's lease.
	_ = e1.Release(t.Context())
	if e1.IsLeader() {
		t.Fatal("e1 should not report leading after release")
	}
	// Replica 2 still owns and renews its lease cleanly.
	ok, err = e2.TryAcquireOrRenew(t.Context())
	if err != nil || !ok || !e2.IsLeader() {
		t.Fatalf("e2 should retain lease after e1 stale release: ok=%v err=%v", ok, err)
	}
	if err := e2.Release(t.Context()); err != nil || e2.IsLeader() {
		t.Fatalf("e2 release failed: %v", err)
	}
}

func TestRunAsLeaderRenewsAndStopsOnLoss(t *testing.T) {
	kube := kubefake.NewClientset()
	e := (&Cluster{kube: kube}).NewLeaderElector("diamondkube", "", 3*time.Second)
	renewed := make(chan struct{}, 1)
	failRenew := make(chan struct{})
	kube.PrependReactor("update", "leases", func(action ktesting.Action) (bool, runtime.Object, error) {
		select {
		case <-failRenew:
			return true, nil, errors.New("lease unavailable")
		default:
			select {
			case renewed <- struct{}{}:
			default:
			}
			return false, nil, nil
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stopped := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- e.RunAsLeader(ctx, func(worker context.Context) error { <-worker.Done(); close(stopped); return worker.Err() })
	}()
	select {
	case <-renewed:
	case <-ctx.Done():
		t.Fatal("lease was not independently renewed")
	}
	lease, err := kube.CoordinationV1().Leases("diamondkube").Get(ctx, LeaderLeaseName, metav1.GetOptions{})
	if err != nil || lease.Spec.HolderIdentity == nil || *lease.Spec.HolderIdentity != e.Holder() {
		t.Fatalf("unexpected lease: %v, %v", lease, err)
	}
	close(failRenew)
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "leadership lost") {
			t.Fatalf("expected leadership loss, got %v", err)
		}
	case <-ctx.Done():
		t.Fatal("worker did not stop after lease loss")
	}
	select {
	case <-stopped:
	default:
		t.Fatal("worker not joined")
	}
	if e.IsLeader() {
		t.Fatal("lost leader still marked active")
	}
}
