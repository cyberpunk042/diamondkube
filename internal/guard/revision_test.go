package guard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// revisionRecord builds a minimal valid Record for revision-store tests.
func revisionRecord(cluster, policyName string) *Record {
	return &Record{
		Version: recordVersion,
		Cluster: cluster,
		Answers: Choices{Profile: Dev, Strictness: Enforce, Runtime: "Off", Network: "Off", Images: "Off"},
		Places:  []string{},
		Policies: []map[string]any{{
			"apiVersion": "networking.k8s.io/v1",
			"kind":       "NetworkPolicy",
			"metadata": map[string]any{
				"name":      policyName,
				"namespace": "shop",
				"labels":    map[string]any{managedByLabel: managedBy},
			},
			"spec": map[string]any{"podSelector": map[string]any{}},
		}},
	}
}

func TestRevisionStoreSaveListAndLoad(t *testing.T) {
	t.Parallel()
	dir := RevisionsNextTo(filepath.Join(t.TempDir(), "diamondkube.yaml"))

	if got, err := ListRevisions(dir); err != nil || got != nil {
		t.Fatalf("missing store: got=%v err=%v", got, err)
	}
	first, err := SaveRevision(dir, revisionRecord("cluster-a", policyPrefix+"deny"), "  initial apply  ")
	if err != nil {
		t.Fatal(err)
	}
	if first.Seq != 1 || first.ParentDigest != "" || first.Note != "initial apply" || first.Policies != 1 {
		t.Fatalf("unexpected first revision: %+v", first)
	}
	second, err := SaveRevision(dir, revisionRecord("cluster-a", policyPrefix+"deny-v2"), "second")
	if err != nil {
		t.Fatal(err)
	}
	if second.Seq != 2 || second.ParentDigest != first.Digest || second.Digest == first.Digest {
		t.Fatalf("unexpected second revision: %+v (first=%+v)", second, first)
	}

	listed, err := ListRevisions(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 || listed[0].Seq != 2 || listed[1].Seq != 1 {
		t.Fatalf("expected newest-first order, got %+v", listed)
	}

	loaded, err := LoadRevision(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Digest != first.Digest || loaded.Record.Policies[0]["metadata"].(map[string]any)["name"] != policyPrefix+"deny" {
		t.Fatalf("loaded wrong revision: %+v", loaded)
	}
	if _, err := LoadRevision(dir, 99); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist for missing seq, got %v", err)
	}
	if _, err := LoadRevision(dir, 0); err == nil {
		t.Fatal("expected error for non-positive seq")
	}
}

func TestRevisionStoreRejectsInvalidState(t *testing.T) {
	t.Parallel()

	t.Run("mixed cluster and bad note", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := SaveRevision(dir, revisionRecord("cluster-a", policyPrefix+"deny"), "ok"); err != nil {
			t.Fatal(err)
		}
		if _, err := SaveRevision(dir, revisionRecord("cluster-b", policyPrefix+"deny"), "wrong"); err == nil || !strings.Contains(err.Error(), "another cluster") {
			t.Fatalf("expected cross-cluster rejection, got %v", err)
		}
		if _, err := SaveRevision(dir, revisionRecord("cluster-a", policyPrefix+"deny"), "line1\nline2"); err == nil {
			t.Fatal("expected control character rejection")
		}
		if _, err := SaveRevision(dir, revisionRecord("cluster-a", policyPrefix+"deny"), strings.Repeat("a", maxRevisionNote+1)); err == nil {
			t.Fatal("expected overlong note rejection")
		}
	})

	t.Run("tampered digest", func(t *testing.T) {
		dir := t.TempDir()
		s, err := SaveRevision(dir, revisionRecord("cluster-a", policyPrefix+"deny"), "")
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, s.File)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		tampered := strings.Replace(string(b), policyPrefix+"deny", policyPrefix+"evil", 1)
		if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ListRevisions(dir); err == nil || !strings.Contains(err.Error(), "digest") {
			t.Fatalf("expected digest mismatch, got %v", err)
		}
	})

	t.Run("unexpected file and broken chain", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := SaveRevision(dir, revisionRecord("cluster-a", policyPrefix+"deny"), ""); err != nil {
			t.Fatal(err)
		}
		second, err := SaveRevision(dir, revisionRecord("cluster-a", policyPrefix+"deny-2"), "")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "stray.txt"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ListRevisions(dir); err == nil || !strings.Contains(err.Error(), "unexpected") {
			t.Fatalf("expected unexpected entry error, got %v", err)
		}
		_ = os.Remove(filepath.Join(dir, "stray.txt"))

		// Remove revision 1 to break the chain starting sequence.
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if e.Name() != second.File {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
		}
		if _, err := ListRevisions(dir); err == nil || !strings.Contains(err.Error(), "chain") {
			t.Fatalf("expected broken chain error, got %v", err)
		}
	})

	t.Run("nil record refused", func(t *testing.T) {
		if _, err := SaveRevision(t.TempDir(), nil, ""); err == nil {
			t.Fatal("expected nil record rejection")
		}
	})
}

func TestDiffRevisions(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	r1 := revisionRecord("cluster-a", policyPrefix+"deny")
	r1.Policies = append(r1.Policies, map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata": map[string]any{
			"name":      policyPrefix + "keep",
			"namespace": "shop",
			"labels":    map[string]any{managedByLabel: managedBy},
		},
		"spec": map[string]any{"podSelector": map[string]any{}},
	})
	if _, err := SaveRevision(dir, r1, "first"); err != nil {
		t.Fatal(err)
	}
	r2 := revisionRecord("cluster-a", policyPrefix+"new")
	r2.Answers.Profile = Production
	r2.Policies = append(r2.Policies, map[string]any{
		"apiVersion": "networking.k8s.io/v1",
		"kind":       "NetworkPolicy",
		"metadata": map[string]any{
			"name":      policyPrefix + "keep",
			"namespace": "shop",
			"labels":    map[string]any{managedByLabel: managedBy},
		},
		"spec": map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"app": "web"}}},
	})
	if _, err := SaveRevision(dir, r2, "second"); err != nil {
		t.Fatal(err)
	}
	a, err := LoadRevision(dir, 1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadRevision(dir, 2)
	if err != nil {
		t.Fatal(err)
	}

	same, err := DiffRevisions(a, a)
	if err != nil || !same.Empty() || same.Unchanged != 2 {
		t.Fatalf("identical diff: %+v err=%v", same, err)
	}
	diff, err := DiffRevisions(a, b)
	if err != nil {
		t.Fatal(err)
	}
	if diff.Empty() || len(diff.Answers) == 0 || len(diff.Added) != 1 || len(diff.Removed) != 1 || len(diff.Changed) != 1 || diff.Unchanged != 0 {
		t.Fatalf("unexpected diff: %+v", diff)
	}
	if text := diff.Text(); !strings.Contains(text, "Added") || !strings.Contains(text, "Removed") || !strings.Contains(text, "Changed") {
		t.Fatalf("unexpected diff text:\n%s", text)
	}
	if _, err := DiffRevisions(a, nil); err == nil {
		t.Fatal("expected nil revision rejection")
	}
	other := &Revision{Cluster: "cluster-b", Record: revisionRecord("cluster-b", policyPrefix+"x")}
	if _, err := DiffRevisions(a, other); err == nil || !strings.Contains(err.Error(), "different clusters") {
		t.Fatalf("expected cross-cluster rejection, got %v", err)
	}
}

func TestRestoreRevisionChecksClusterAndRestores(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	saved, err := SaveRevision(dir, revisionRecord("cluster-a", policyPrefix+"deny"), "baseline")
	if err != nil {
		t.Fatal(err)
	}

	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := (&Cluster{}).RestoreRevision(cancelled, dir, saved.Seq); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	wrongKube := kubefake.NewClientset(&corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: "cluster-b"},
	})
	if _, err := (&Cluster{kube: wrongKube}).RestoreRevision(t.Context(), dir, saved.Seq); err == nil || !strings.Contains(err.Error(), "another cluster") {
		t.Fatalf("expected wrong cluster rejection, got %v", err)
	}

	// Matching cluster executes Restore through the full Lease + journaled lifecycle.
	kube := (&leaseTestAPI{}).client(&corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: metav1.NamespaceSystem, UID: "cluster-a"},
	})
	kube.Resources = []*metav1.APIResourceList{{
		GroupVersion: networkGVR.GroupVersion().String(),
		APIResources: []metav1.APIResource{{Name: networkGVR.Resource}},
	}}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		networkGVR: "NetworkPolicyList",
	})
	c := &Cluster{kube: kube, dyn: dyn}
	rev, err := c.RestoreRevision(t.Context(), dir, saved.Seq)
	if err != nil {
		t.Fatalf("RestoreRevision failed: %v", err)
	}
	if rev.Digest != saved.Digest {
		t.Fatalf("restored wrong digest: %s vs %s", rev.Digest, saved.Digest)
	}
	got, err := dyn.Resource(networkGVR).Namespace("shop").Get(t.Context(), policyPrefix+"deny", metav1.GetOptions{})
	if err != nil || got == nil {
		t.Fatalf("expected restored policy in shop, got %v err=%v", got, err)
	}
}
