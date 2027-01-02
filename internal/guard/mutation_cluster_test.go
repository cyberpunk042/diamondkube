//go:build cluster

package guard

import (
	"errors"
	"os"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// TestMutationEngineOnCluster exercises the Lease, immutable journal, before-state checkpoint,
// read-only reconciliation, explicit resolution, and retention guard against a real API server.
func TestMutationEngineOnCluster(t *testing.T) {
	c, ctx := testCluster(t)
	other, err := Connect(os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG"), "")
	if err != nil {
		t.Fatal(err)
	}
	cleanupJournal := func(holder, uid string) {
		for _, slot := range journalSlots() {
			name := journalName(holder, types.UID(uid), slot)
			if err := c.kube.CoreV1().ConfigMaps(mutationLeaseNamespace).Delete(ctx, name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
				t.Errorf("cleanup journal %s/%s: %v", mutationLeaseNamespace, name, err)
			}
		}
	}

	// 1. Lease contention, read-only inspection, and precondition-checked release.
	lease, err := c.AcquireMutationLease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := lease.Release(ctx); err != nil && !apierrors.IsNotFound(err) {
			t.Logf("cleanup lease: %v", err)
		}
	})
	if busy, err := other.AcquireMutationLease(ctx); busy != nil || !errors.Is(err, ErrBusy) {
		t.Fatalf("second client acquired or misreported contention: lease=%v err=%v", busy, err)
	}
	info, err := other.InspectMutationLease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !info.Exists || !info.ManagedByUs || info.Terminating || info.HasExpiry ||
		info.Holder != lease.holder || info.UID != string(lease.uid) || info.ResourceVersion != lease.version {
		t.Fatalf("unexpected live lease info: %+v", info)
	}
	if err := lease.Release(ctx); err != nil {
		t.Fatal(err)
	}
	after, err := other.InspectMutationLease(ctx)
	if err != nil || after.Exists {
		t.Fatalf("expected released lease, got %+v err=%v", after, err)
	}

	// 2. Interrupted mutation (Lease + intent + before-state checkpoint, no result),
	//    followed by read-only reconciliation and explicit operator resolution.
	held, err := c.AcquireMutationLease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := held.Release(ctx); err != nil && !apierrors.IsNotFound(err) {
			t.Logf("cleanup interrupted lease: %v", err)
		}
		cleanupJournal(held.holder, string(held.uid))
	})
	intent, err := c.beginMutationJournal(ctx, held, "apply")
	if err != nil {
		t.Fatal(err)
	}
	before, err := c.managed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := policyObservations(before)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.persistMutationCheckpoint(ctx, intent, "managed-policy-observation", "", observed, nil); err != nil {
		t.Fatal(err)
	}
	rec, err := other.ReconcileMutation(ctx, held.holder, string(held.uid))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != "not-recorded" || rec.EvidenceDigest == "" || rec.Lease == nil || !rec.Lease.Exists {
		t.Fatalf("unexpected reconciliation before resolution: %+v", rec)
	}
	if err := c.ResolveMutation(ctx, held.holder, string(held.uid), held.version, rec.EvidenceDigest, true); err != nil {
		t.Fatal(err)
	}
	post, err := other.InspectMutationLease(ctx)
	if err != nil || post.Exists {
		t.Fatalf("resolution did not release Lease: %+v err=%v", post, err)
	}
	recAfter, err := other.ReconcileMutation(ctx, held.holder, string(held.uid))
	if err != nil {
		t.Fatal(err)
	}
	if recAfter.Resolution == nil || recAfter.Resolution.EvidenceDigest != rec.EvidenceDigest {
		t.Fatalf("resolution evidence missing after release: %+v", recAfter)
	}

	// 3. List, archive, and verify retention age gate enforces server-assigned CreationTimestamp.
	inv, err := other.ListMutationJournal(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, g := range inv.Groups {
		if g.Holder == held.holder && g.LeaseUID == string(held.uid) {
			found = true
			if g.State != "resolved" || g.Eligible {
				t.Fatalf("unexpected retention classification: %+v", g)
			}
		}
	}
	if !found {
		t.Fatalf("resolved journal group not found in inventory: %+v", inv.Groups)
	}
	archive, err := other.ArchiveMutationJournal(ctx, held.holder, string(held.uid))
	if err != nil {
		t.Fatal(err)
	}
	if archive.Digest == "" || len(archive.Records) != 3 {
		t.Fatalf("unexpected archive: digest=%q records=%d", archive.Digest, len(archive.Records))
	}
	if err := other.PruneMutationJournal(ctx, held.holder, string(held.uid), 1, archive, true); err == nil || !strings.Contains(err.Error(), "retention") {
		t.Fatalf("expected retention rejection on fresh journal, got: %v", err)
	}
}
