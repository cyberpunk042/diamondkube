package guard

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clienttesting "k8s.io/client-go/testing"
)

// Journal retention must classify old terminal evidence before deleting any exact archived object.
// The fake API models LIST and preconditioned deletion of the shared immutable journal store.
func TestMutationJournalRetention(t *testing.T) {
	t.Parallel()
	for _, scenario := range []string{"completed", "resolved", "active", "young", "unresolved", "incomplete", "unknown", "corrupt", "stale archive", "changed live", "denied delete", "lost delete", "terminating delete", "missing timestamp", "finalizer", "lease appears"} {
		t.Run(scenario, func(t *testing.T) {
			server := &leaseTestAPI{}
			kube := server.client()
			c := &Cluster{kube: kube}
			lease, err := c.AcquireMutationLease(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			intent, err := c.beginMutationJournal(t.Context(), lease, "put-back")
			if err != nil {
				t.Fatal(err)
			}
			if scenario != "incomplete" {
				if err := c.persistMutationCheckpoint(t.Context(), intent, "repair-target-observation", "", nil, nil); err != nil {
					t.Fatal(err)
				}
			}
			if scenario == "resolved" {
				if _, err := c.finishMutationJournal(t.Context(), intent, false); err != nil {
					t.Fatal(err)
				}
				report, err := c.ReconcileMutation(t.Context(), lease.holder, string(lease.uid))
				if err != nil {
					t.Fatal(err)
				}
				if err := c.createMutationResolution(t.Context(), report); err != nil {
					t.Fatal(err)
				}
			} else if scenario != "unresolved" {
				if _, err := c.finishMutationJournal(t.Context(), intent, true); err != nil {
					t.Fatal(err)
				}
			}
			newLease := server.current.DeepCopy()
			newLease.UID = "new-lease"
			newLease.ResourceVersion = "new-version"
			if scenario != "active" {
				if err := lease.Release(t.Context()); err != nil {
					t.Fatal(err)
				}
			}
			prefix, _, _ := splitJournalName(journalName(lease.holder, lease.uid, "intent"))
			old := time.Now().UTC().Add(-60 * 24 * time.Hour)
			// Clock and server creation times in fake records need aging independently.
			for _, m := range server.journal.maps {
				m.CreationTimestamp = metav1.NewTime(old)
				for key, raw := range m.Data {
					// Replace the exact event timestamp only, without altering identity or policy digest.
					var event struct {
						At time.Time `json:"at"`
					}
					if err := json.Unmarshal([]byte(raw), &event); err != nil {
						t.Fatal(err)
					}
					m.Data[key] = strings.Replace(raw, event.At.Format(time.RFC3339Nano), old.Format(time.RFC3339Nano), 1)
				}
			}
			// Resolution links the exact before-state JSON hash; aging the fake checkpoint
			// changes it, so update the simulated historical resolution's link consistently.
			if scenario == "resolved" {
				cp := server.journal.maps[journalName(lease.holder, lease.uid, "before")]
				r := server.journal.maps[journalName(lease.holder, lease.uid, "resolution")]
				var e MutationResolution
				if err := json.Unmarshal([]byte(r.Data[mutationResolutionKey]), &e); err != nil {
					t.Fatal(err)
				}
				e.CheckpointDigest = fmt.Sprintf("%x", sha256.Sum256([]byte(cp.Data[mutationCheckpointKey])))
				b, err := json.Marshal(e)
				if err != nil {
					t.Fatal(err)
				}
				r.Data[mutationResolutionKey] = string(b)
			}
			switch scenario {
			case "young":
				server.journal.maps[journalName(lease.holder, lease.uid, "result")].CreationTimestamp = metav1.Now()
			case "unknown":
				m := server.journal.maps[journalName(lease.holder, lease.uid, "intent")].DeepCopy()
				m.Name = prefix + "-future"
				server.journal.maps[m.Name] = m
			case "corrupt":
				server.journal.maps[journalName(lease.holder, lease.uid, "before")].Immutable = nil
			case "missing timestamp":
				server.journal.maps[journalName(lease.holder, lease.uid, "before")].CreationTimestamp = metav1.Time{}
			case "finalizer":
				server.journal.maps[journalName(lease.holder, lease.uid, "before")].Finalizers = []string{"example.org/keep"}
			}
			kube.PrependReactor("list", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
				l := &corev1.ConfigMapList{}
				for _, m := range server.journal.maps {
					l.Items = append(l.Items, *m.DeepCopy())
				}
				return true, l, nil
			})
			var deleted []string
			kube.PrependReactor("delete", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
				del := a.(clienttesting.DeleteAction)
				m := server.journal.maps[del.GetName()]
				p := del.GetDeleteOptions().Preconditions
				if m == nil || p == nil || p.UID == nil || p.ResourceVersion == nil || *p.UID != m.UID || *p.ResourceVersion != m.ResourceVersion {
					return true, nil, errors.New("delete without exact preconditions")
				}
				deleted = append(deleted, m.Name)
				if scenario == "denied delete" {
					return true, nil, errors.New("denied")
				}
				if scenario == "terminating delete" {
					now := metav1.Now()
					m.DeletionTimestamp = &now
					return true, nil, nil
				}
				delete(server.journal.maps, m.Name)
				if scenario == "lost delete" {
					return true, nil, errors.New("lost response")
				}
				if scenario == "lease appears" {
					// A new Lease after the first deletion prevents further cleanup.
					server.current = newLease.DeepCopy()
				}
				return true, nil, nil
			})
			inventory, err := c.ListMutationJournal(t.Context(), 30)
			if err != nil || len(inventory.Groups) != 1 {
				t.Fatalf("inventory: %+v %v", inventory, err)
			}
			eligible := scenario == "completed" || scenario == "resolved" || scenario == "stale archive" || scenario == "changed live" ||
				scenario == "denied delete" || scenario == "lost delete" || scenario == "terminating delete" || scenario == "lease appears"
			if inventory.Groups[0].Eligible != eligible {
				t.Fatalf("unexpected eligibility: %+v", inventory.Groups[0])
			}
			archive, err := c.ArchiveMutationJournal(t.Context(), lease.holder, string(lease.uid))
			if scenario == "unknown" || scenario == "corrupt" {
				if err == nil || archive != nil || len(deleted) != 0 {
					t.Fatalf("invalid archive accepted: %+v %v", archive, err)
				}
				return
			}
			if err != nil || archive == nil || !validFingerprint(archive.Digest) {
				t.Fatalf("archive: %+v %v", archive, err)
			}
			again, err := c.ArchiveMutationJournal(t.Context(), lease.holder, string(lease.uid))
			if err != nil || again.Digest != archive.Digest {
				t.Fatalf("unstable archive digest: %+v %v", again, err)
			}
			switch scenario {
			case "stale archive":
				archive.Records[0].Record += " "
			case "changed live":
				server.journal.maps[journalName(lease.holder, lease.uid, "before")].ResourceVersion = "new-version"
			}
			err = c.PruneMutationJournal(t.Context(), lease.holder, string(lease.uid), 30, archive, true)
			success := scenario == "completed" || scenario == "resolved"
			if (err == nil) != success {
				t.Fatalf("unexpected cleanup error: %v", err)
			}
			switch {
			case success:
				if len(server.journal.maps) != 0 || len(deleted) != len(archive.Records) || !strings.HasSuffix(deleted[len(deleted)-1], "-intent") {
					t.Fatalf("unexpected deletion order or contents: %v", deleted)
				}
			case scenario == "denied delete" || scenario == "lost delete" || scenario == "terminating delete" || scenario == "lease appears":
				if len(deleted) != 1 || server.journal.maps[journalName(lease.holder, lease.uid, "intent")] == nil {
					t.Fatalf("cleanup continued after uncertainty: %v", deleted)
				}
			default:
				if len(deleted) != 0 {
					t.Fatalf("ineligible cleanup deleted records: %v", deleted)
				}
			}
		})
	}
}

// A named endpoint error must not be interpreted as absence or cleanup eligibility.
func TestMutationJournalArchiveAmbiguousRead(t *testing.T) {
	t.Parallel()
	server := &leaseTestAPI{}
	kube := server.client()
	c := &Cluster{kube: kube}
	lease, err := c.AcquireMutationLease(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.beginMutationJournal(t.Context(), lease, "restore"); err != nil {
		t.Fatal(err)
	}
	kube.PrependReactor("list", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
		return true, &corev1.ConfigMapList{Items: []corev1.ConfigMap{*server.journal.maps[journalName(lease.holder, lease.uid, "intent")].DeepCopy()}}, nil
	})
	kube.PrependReactor("get", "configmaps", func(a clienttesting.Action) (bool, runtime.Object, error) {
		if strings.HasSuffix(a.(clienttesting.GetAction).GetName(), "-before") {
			return true, nil, apierrors.NewGenericServerResponse(404, "get", corev1.Resource("configmaps"), "", "endpoint missing", 0, false)
		}
		return false, nil, nil
	})
	if archive, err := c.ArchiveMutationJournal(t.Context(), lease.holder, string(lease.uid)); archive != nil || err == nil {
		t.Fatalf("ambiguous read accepted: %+v %v", archive, err)
	}
}
