package guard

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"

	"github.com/cyberpunk042/diamondkube/internal/play"
)

// pretend starts a pretend cluster, and connects to it as its admin and as the watcher.
func pretend(t *testing.T) (admin, watcher *Cluster) {
	t.Helper()
	p, err := play.New()
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(p)
	t.Cleanup(s.Close)
	as := func(name, user string) *Cluster {
		file := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(file, []byte(strings.Replace(string(play.Kubeconfig(s.URL)), "token: demo", "token: demo"+user, 1)), 0o600); err != nil {
			t.Fatal(err)
		}
		c, err := Connect(file, "")
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	return as("admin", ""), as("watcher", `, as: "`+watcherUser+`"`)
}

// report writes what Trivy Operator writes after a scan without findings.
func report(t *testing.T, c *Cluster, ns, name, server, repository, tag string) {
	t.Helper()
	o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": trivyGVR.GroupVersion().String(), "kind": "VulnerabilityReport",
		"metadata": map[string]any{"name": name, "namespace": ns}, "report": map[string]any{
			"updateTimestamp": time.Now().UTC().Format(time.RFC3339), "scanner": map[string]any{"name": "Trivy", "version": "0.77.0"},
			"registry": map[string]any{"server": server}, "artifact": map[string]any{"repository": repository, "tag": tag}, "vulnerabilities": []any{}}}}
	if _, err := c.dyn.Resource(trivyGVR).Namespace(ns).Create(t.Context(), o, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
}

// saveEmptyScanned initializes the list for the gate tests using an explicit read baseline.
func saveEmptyScanned(t *testing.T, c *Cluster, ctx context.Context) {
	t.Helper()
	m, _, err := c.scannedList(ctx, brandDefault)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.saveScanned(ctx, nil, listBaseline(scannedListKind, m)); err != nil {
		t.Fatal(err)
	}
}

// A failed reapply after both list writes must restore the data that live policies were reading.
func TestApplyRecoversBothImageLists(t *testing.T) {
	t.Parallel()
	c, _ := pretend(t)
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Minute)
	defer stop()
	ch := Choices{Profile: Dev, Strictness: Enforce, Network: NetworkSeparate, Exploited: ExploitedNow, ScanFirst: ScanFirstOn}
	plan := func() string {
		t.Helper()
		ws, err := c.Workloads(ctx)
		if err != nil {
			t.Fatal(err)
		}
		f, err := c.Facts(ctx, ws, ch)
		if err != nil {
			t.Fatal(err)
		}
		p, err := BuildPlan(ws, ch, f)
		if err != nil {
			t.Fatal(err)
		}
		return p.Digest
	}
	if _, _, err := c.Apply(ctx, ch, plan(), func(Event) {}); err != nil {
		t.Fatal(err)
	}
	lists := c.kube.CoreV1().ConfigMaps(WatcherSpace)
	read := func(name string) *corev1.ConfigMap {
		t.Helper()
		m, err := lists.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	refused, scanned := read(RefusedList), read(ScannedList)
	report(t, c, "catalog", "rollback-new", "registry.example.com", "rollback-new", "1")
	ch.Exploited = ExploitedLater
	applyCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	wrote := false
	_, _, err := c.Apply(applyCtx, ch, plan(), func(e Event) {
		if strings.HasPrefix(e.Message, "Wrote the list of scanned images.") {
			wrote = true
			if maps.Equal(read(ScannedList).Data, scanned.Data) || maps.Equal(read(RefusedList).Data, refused.Data) {
				t.Error("the reapply did not change both lists")
			}
			cancel()
		}
	})
	if err == nil || !wrote || strings.Contains(err.Error(), "recovery incomplete") {
		t.Fatalf("failed reapply did not recover: wrote %v, error %v", wrote, err)
	}
	if !maps.Equal(read(ScannedList).Data, scanned.Data) || !maps.Equal(read(RefusedList).Data, refused.Data) {
		t.Error("failed apply left changed list data behind")
	}

	// A watcher can write after the planning read and even after Apply has written the first list.
	// The second write must be rejected, while the first must be recovered.
	var competing *corev1.ConfigMap
	_, _, err = c.Apply(ctx, ch, plan(), func(e Event) {
		if strings.HasPrefix(e.Message, "Wrote the list of refused images.") {
			next := read(ScannedList)
			next.Data[scannedKey] += "registry.example.com/concurrent:1\n"
			competing, err = lists.Update(ctx, next, metav1.UpdateOptions{})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	if !errors.Is(err, ErrChanged) || competing == nil || strings.Contains(err.Error(), "recovery incomplete") {
		t.Fatalf("stale reapply did not reject the new evidence: %v", err)
	}
	if !maps.Equal(read(ScannedList).Data, competing.Data) || !maps.Equal(read(RefusedList).Data, refused.Data) {
		t.Error("stale reapply overwrote scanner evidence or left the first list changed")
	}
}

// Cancellation after policy writes must still allow internal rollback while Apply owns the guard.
func TestApplyMutationGuardDuringRollback(t *testing.T) {
	t.Parallel()
	c, _ := pretend(t)
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Minute)
	defer stop()
	initial, err := c.managed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ch := Choices{Profile: Dev, Strictness: Enforce}
	ws, err := c.Workloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f, err := c.Facts(ctx, ws, ch)
	if err != nil {
		t.Fatal(err)
	}
	p, err := BuildPlan(ws, ch, f)
	if err != nil {
		t.Fatal(err)
	}
	applyCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	other := &Cluster{kube: c.kube, dyn: c.dyn}
	wrote, rollingBack := false, false
	_, _, err = c.Apply(applyCtx, ch, p.Digest, func(e Event) {
		switch {
		case strings.HasPrefix(e.Message, "Waiting for Kyverno to load the policies"):
			m, err := c.managed(ctx)
			if err != nil || len(m) <= len(initial) {
				t.Fatalf("no policies were written: %v, %v", m, err)
			}
			wrote = true
			if err := other.Restore(ctx, nil); !errors.Is(err, ErrBusy) {
				t.Errorf("competing Restore was not rejected: %v", err)
			}
			cancel()
		case strings.HasPrefix(e.Message, "Putting the policies back"):
			rollingBack = true
			if err := other.RemoveAll(ctx); !errors.Is(err, ErrBusy) {
				t.Errorf("competing RemoveAll was not rejected during rollback: %v", err)
			}
		}
	})
	if !wrote || !rollingBack || err == nil || !strings.Contains(err.Error(), "Policy rollback completed") {
		t.Fatalf("Apply did not roll back: wrote %v, rollback %v, error %v", wrote, rollingBack, err)
	}
	after, err := c.managed(ctx)
	if err != nil || len(after) != len(initial) {
		t.Fatalf("policy count changed after rollback: %v, %v", after, err)
	}
	for _, old := range initial {
		if !slices.ContainsFunc(after, func(o *unstructured.Unstructured) bool { return key(o) == key(old) && asWanted(old, o) }) {
			t.Errorf("policy %s not restored", key(old))
		}
	}
	if err := c.Restore(ctx, nil); err != nil {
		t.Fatalf("guard not released after cancelled Apply: %v", err)
	}
}

// A new image waits, the scan comes, and only the watcher lets it go.
func TestScanFirst(t *testing.T) {
	t.Parallel()
	c, w := pretend(t)
	ctx, stop := context.WithTimeout(t.Context(), 3*time.Minute)
	t.Cleanup(stop)
	ws, err := c.Workloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ch := Choices{Profile: Dev, Strictness: Enforce, Network: NetworkSeparate, Exploited: ExploitedNow, ScanFirst: ScanFirstOn}
	f, err := c.Facts(ctx, ws, ch)
	if err != nil {
		t.Fatal(err)
	}
	p, err := BuildPlan(ws, ch, f)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range p.Results { // the demo's scanner has seen some of its apps
		waits := slices.ContainsFunc(r.Findings, func(f Finding) bool {
			return f.Rule == scannedRule && strings.Contains(f.Detail, "A new copy waits until it is.")
		})
		if r.Name == "product-search" && waits || r.Namespace == "trivy-system" && waits || r.Name == "models" && !waits {
			t.Errorf("%s waits: %v, %+v", r.Name, waits, r.Findings)
		}
	}
	before, r, err := c.Apply(ctx, ch, p.Digest, func(Event) {})
	if err != nil {
		t.Fatal(err)
	}
	if r.gateHolds()(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "trivy-system"}}) || !r.gateHolds()(&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "catalog"}}) || (&Record{}).gateHolds()(&corev1.Pod{}) {
		t.Error("the watcher doesn't know where pods wait")
	}
	load := func(context.Context) (*Record, error) { return r, nil }

	l, err := c.Prove(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if i := slices.IndexFunc(l, func(x Proof) bool { return x.Rule == scannedRule }); i < 0 || l[i].Outcome != "blocked" || !strings.Contains(l[i].Detail, "no node gets it") {
		t.Errorf("%+v", l)
	}

	said := func(level, title string) bool {
		t.Helper()
		v, err := c.Review(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(v.Notices, func(x Notice) bool { return x.Level == level && strings.Contains(x.Title, title) })
	}
	if !said(Broken, "New images can't start") { // nobody started the watcher
		t.Error("the check doesn't say that the watcher is missing")
	}

	parts, err := watcherParts("", "", WatcherWish{}) // its rights, without the program
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range parts {
		if strings.Contains(o.GetKind(), "Role") {
			if err := c.write(ctx, o); err != nil {
				t.Fatal(err)
			}
		}
	}

	if l, err = c.ProveNetwork(ctx); err != nil || len(l) == 0 {
		t.Errorf("our own test pod waits too, and nobody lets it go: %v", err)
	}

	const space = "catalog"
	pods := c.kube.CoreV1().Pods(space)
	start := func(name string, owner *metav1.OwnerReference, images ...string) {
		t.Helper()
		p := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name}}
		if owner != nil {
			p.OwnerReferences = []metav1.OwnerReference{*owner}
		}
		for i, image := range images {
			p.Spec.Containers = append(p.Spec.Containers, corev1.Container{Name: fmt.Sprint("c", i), Image: image})
		}
		if _, err := pods.Create(ctx, p, metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	waits := func(name string) bool {
		t.Helper()
		p, err := pods.Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return gateOf(p) >= 0
	}
	release := func(want int) {
		t.Helper()
		if n, err := w.release(ctx, load); err != nil || n != want {
			t.Fatalf("%d pods may start, not %d: %v", n, want, err)
		}
	}

	const known = "ghcr.io/example-shop/product-search:2.3.1"
	start("fresh", nil, "registry.example.com/fresh:1")
	release(0)
	if !waits("fresh") {
		t.Fatal("it doesn't wait for its scan")
	}
	remove := []byte(`[{"op":"remove","path":"/spec/schedulingGates"}]`)
	if _, err := pods.Patch(ctx, "fresh", types.JSONPatchType, remove, metav1.PatchOptions{}); err == nil || !strings.Contains(err.Error(), "Only DiamondKube's watcher") {
		t.Errorf("anyone can let it start: %v", err)
	}
	swap := []byte(`[{"op":"replace","path":"/spec/containers/0/image","value":"evil"}]`)
	if _, err := w.kube.CoreV1().Pods(space).Patch(ctx, "fresh", types.JSONPatchType, swap, metav1.PatchOptions{}); err == nil || !strings.Contains(err.Error(), "may only take the gate") {
		t.Errorf("the watcher can do more than let it start: %v", err)
	}
	report(t, c, space, "pod-fresh", "registry.example.com", "fresh", "1")
	release(1)
	if waits("fresh") {
		t.Error("it still waits after its scan")
	}
	start("again", nil, "registry.example.com/fresh:1")
	if waits("again") {
		t.Error("an image that was scanned waits again")
	}

	// The scan finds that attackers know how to break into it. The rule against those has the last word.
	if _, err := pods.Create(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "holed"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "a", Image: known}}}}, metav1.CreateOptions{}); err == nil {
		t.Error("an exploited image may exist")
	}

	// A mesh puts its proxy into the pod, but not into the app's own definition. So the scanner never sees it there.
	rs, err := c.kube.AppsV1().ReplicaSets(space).List(ctx, metav1.ListOptions{})
	if err != nil || len(rs.Items) == 0 {
		t.Fatal(err)
	}
	own, yes := rs.Items[0], true
	report(t, c, space, "own", "registry.example.com", "own", "1")
	own.Spec.Template.Spec.Containers[0].Image = "registry.example.com/own:1"
	if _, err := c.kube.AppsV1().ReplicaSets(space).Update(ctx, &own, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	start("meshed", &metav1.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: own.Name, UID: "1", Controller: &yes}, "registry.example.com/own:1", "registry.example.com/proxy:1")
	stands := func() []corev1.Pod {
		t.Helper()
		l, err := c.kube.CoreV1().Pods(WatcherSpace).List(ctx, metav1.ListOptions{LabelSelector: standInLabel})
		if err != nil {
			t.Fatal(err)
		}
		return l.Items
	}
	release(0)
	release(0)
	if l := stands(); len(l) != 1 || l[0].Spec.Containers[0].Image != "registry.example.com/proxy:1" || len(l[0].Spec.SchedulingGates) != 1 {
		t.Fatalf("%+v", l)
	}
	report(t, c, WatcherSpace, "pod-stand-in", "registry.example.com", "proxy", "1")
	release(1)
	if l := stands(); waits("meshed") || len(l) != 0 {
		t.Errorf("it still waits, or the pod that stood in is still there: %+v", l)
	}

	// Its registry needs a password that the scanner doesn't have. An exception also lets go what already waits.
	start("private", nil, "registry.example.com/private:1")
	release(0)
	ch.Exceptions = []Exception{{Namespace: space, Account: "default", Images: []string{"registry.example.com/private"}, Rules: []string{scannedRule}, Why: "The scanner has no password for it."}}
	if ws, err = c.Workloads(ctx); err != nil {
		t.Fatal(err)
	}
	if f, err = c.Facts(ctx, ws, ch); err != nil {
		t.Fatal(err)
	}
	if p, err = BuildPlan(ws, ch, f); err != nil {
		t.Fatal(err)
	}
	if _, r, err = c.Apply(ctx, ch, p.Digest, func(Event) {}); err != nil {
		t.Fatal(err)
	}
	release(1)
	if waits("private") {
		t.Error("an exception doesn't let it go")
	}

	// Without the list, everything starts, and the check says so.
	if err := c.removeScanned(ctx); err != nil {
		t.Fatal(err)
	}
	start("blind", nil, "registry.example.com/blind:1")
	if waits("blind") || !said(Broken, "New images start without a scan") {
		t.Error("a missing list isn't reported, or stops everything")
	}
	saveEmptyScanned(t, c, ctx)

	// Undo lets go what still waits, and takes the watcher's right back.
	start("last", nil, "registry.example.com/last:1")
	if !waits("last") {
		t.Error("it doesn't wait")
	}
	if err := c.Restore(ctx, before); err != nil {
		t.Fatal(err)
	}
	if waits("last") {
		t.Error("after Undo, it would wait forever")
	}
	if _, err := c.kube.RbacV1().ClusterRoleBindings().Get(ctx, releaseRole, metav1.GetOptions{}); err == nil {
		t.Error("the watcher keeps its right")
	}
}

// The list keeps what's gone for a while, and stays small enough for a config map.
func TestScannedList(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	const digest = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
	old := []scannedImage{{Image: "docker.io/library/old:1", Seen: now.Add(-day)}, {Image: "docker.io/library/ancient:1", Seen: now.Add(-forgetAfter)}}
	s := &scans{by: map[string]*scan{}}
	s.add(&scan{image: "docker.io/library/nginx:1.29", digest: digest, at: now})
	l := withScans(old, s, now)
	for image, want := range map[string]bool{"nginx:1.29": true, "docker.io/library/nginx:1.29": true, "nginx@" + digest: true, "nginx:1.28@" + digest: true,
		"old:1": true, proberImage: true, "ancient:1": false, "nginx": false, "nginx:1.2": false, "": false, "nginx:1.29@sha256:" + strings.Repeat("2", 64): false} {
		if got := wasScanned(l, image); got != want {
			t.Errorf("%q was scanned: %v", image, got)
		}
	}
	d, err := scannedData(l, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"nginx:1.29", "docker.io/library/nginx:1.29", digest, "old:1"} {
		if !strings.Contains(d[scannedKey], "\n"+line+"\n") {
			t.Errorf("%s isn't on a line of its own in %s", line, d[scannedKey])
		}
	}
	if d, err := scannedData(nil, now); err != nil || !strings.Contains(d[scannedKey], strings.Split(proberImage, "@")[1]) || strings.Count(d[scannedKey], "sha256:") != 1 {
		t.Errorf("our own test image, and only that, is on every list: %q, %v", d[scannedKey], err)
	}
	many := make([]scannedImage, 9000)
	for i := range many {
		many[i] = scannedImage{Image: fmt.Sprintf("registry.example.com/some/longer/name/app-%d:1.%d", i, i), Digest: digest, Seen: now}
	}
	if d, err = scannedData(many, now); err != nil || len(d[scannedKey])+len(d[imagesKey]) >= maxListSize || len(d[scannedKey]) < maxListSize/5 {
		t.Errorf("%d and %d bytes, %v", len(d[scannedKey]), len(d[imagesKey]), err)
	}
}

// The demo must enforce the same identity preconditions as a real API server.
func TestPretendMutationLeasePreconditions(t *testing.T) {
	t.Parallel()
	c, _ := pretend(t)
	ctx := t.Context()
	lease, err := c.AcquireMutationLease(ctx)
	if err != nil {
		t.Fatal(err)
	}
	client := c.kube.CoordinationV1().Leases(mutationLeaseNamespace)
	obj, err := client.Get(ctx, mutationLeaseName, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	obj.Annotations = map[string]string{"test": "changed"}
	if _, err := client.Update(ctx, obj, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := lease.Release(ctx); !apierrors.IsConflict(err) {
		t.Fatalf("changed lease was released: %v", err)
	}
	if _, err := client.Get(ctx, mutationLeaseName, metav1.GetOptions{}); err != nil {
		t.Fatalf("lease was lost: %v", err)
	}
}

// A narrowly scoped Role must grant the named delete, not arbitrary Lease deletion.
// The pretend API uses the same name restriction for reviews and actual requests.
func TestPretendMutationLeasePermissions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		createNames []string
		deleteNames []string
		allowed     bool
	}{
		{name: "exact delete", deleteNames: []string{mutationLeaseName}, allowed: true},
		{name: "wrong delete name", deleteNames: []string{"another-lease"}},
		{name: "name-restricted create", createNames: []string{mutationLeaseName}, deleteNames: []string{mutationLeaseName}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			admin, _ := pretend(t)
			ctx := t.Context()
			const user = "lease-writer"
			role := &rbacv1.Role{
				ObjectMeta: metav1.ObjectMeta{Name: user, Namespace: mutationLeaseNamespace},
				Rules: []rbacv1.PolicyRule{
					{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, Verbs: []string{"create"}, ResourceNames: tc.createNames},
					{APIGroups: []string{"coordination.k8s.io"}, Resources: []string{"leases"}, Verbs: []string{"delete"}, ResourceNames: tc.deleteNames},
				},
			}
			if _, err := admin.kube.RbacV1().Roles(mutationLeaseNamespace).Create(ctx, role, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
			binding := &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: user, Namespace: mutationLeaseNamespace},
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: user},
				Subjects:   []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "User", Name: user}},
			}
			if _, err := admin.kube.RbacV1().RoleBindings(mutationLeaseNamespace).Create(ctx, binding, metav1.CreateOptions{}); err != nil {
				t.Fatal(err)
			}
			cfg := rest.CopyConfig(admin.cfg)
			cfg.Impersonate = rest.ImpersonationConfig{UserName: user}
			kube, err := kubernetes.NewForConfig(cfg)
			if err != nil {
				t.Fatal(err)
			}
			c := &Cluster{kube: kube}
			lease, err := c.AcquireMutationLease(ctx)
			if tc.allowed {
				if err != nil {
					t.Fatal(err)
				}
				if err := lease.Release(ctx); err != nil {
					t.Fatal(err)
				}
				if err := kube.CoordinationV1().Leases(mutationLeaseNamespace).Delete(ctx, "another-lease", metav1.DeleteOptions{}); !apierrors.IsForbidden(err) {
					t.Fatalf("unrelated Lease deletion was not forbidden: %v", err)
				}
			} else if err == nil || lease != nil {
				t.Fatalf("unconfirmed permission allowed acquisition: %v, %v", lease, err)
			}
			if _, err := admin.kube.CoordinationV1().Leases(mutationLeaseNamespace).Get(ctx, mutationLeaseName, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
				t.Fatalf("a Lease was left behind: %v", err)
			}
		})
	}
}
