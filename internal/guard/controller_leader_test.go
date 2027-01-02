package guard

import (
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
