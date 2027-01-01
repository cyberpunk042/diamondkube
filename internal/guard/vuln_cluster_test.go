//go:build cluster

package guard

import (
	"context"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const holedImage = "mirror.gcr.io/library/nginx:1.25.1-alpine" // CVE-2023-44487 and CVE-2023-4863

// A real scanner looks at an old image, and a real Kyverno refuses it.
func TestExploited(t *testing.T) {
	want := os.Getenv("DIAMONDKUBE_TEST_SCANNER")
	if want == "" {
		t.Skip("set DIAMONDKUBE_TEST_SCANNER to the scanner that this cluster has")
	}
	c, ctx := testCluster(t)
	const space = "holes"
	kubectl(t, `
apiVersion: v1
kind: Namespace
metadata: {name: `+space+`}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: old-shop, namespace: `+space+`}
spec:
  selector: {matchLabels: {app: old-shop}}
  template:
    metadata: {labels: {app: old-shop}}
    spec: {containers: [{name: web, image: "`+holedImage+`"}]}
---
apiVersion: v1
kind: Service
metadata: {name: old-shop, namespace: `+space+`}
spec: {type: NodePort, selector: {app: old-shop}, ports: [{port: 80}]}
`, "apply", "-f", "-")
	t.Cleanup(func() { kubectl(t, "", "delete", "namespace", space, "--wait=false") })

	// The scanner needs a while.
	var v *Vulnerabilities
	app := func() *AppRisk {
		i := slices.IndexFunc(v.Apps, func(a AppRisk) bool { return a.Namespace == space })
		if i < 0 {
			t.Fatalf("the app is missing: %+v", v.Apps)
		}
		return &v.Apps[i]
	}
	for end := time.Now().Add(9 * time.Minute); ; time.Sleep(3 * time.Second) {
		var err error
		if v, err = c.Vulnerabilities(ctx); err != nil {
			t.Fatal(err)
		}
		if app().Scanned {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the scanner has no report about " + holedImage)
		}
	}
	a := app()
	has := func(id string) bool {
		return slices.ContainsFunc(a.Images[0].Holes, func(h Hole) bool { return h.ID == id && h.Fixed != "" && h.Installed != "" })
	}
	if v.Scanner != want || v.Apps[0].Exploited == 0 || a.Outside == "" || !has("CVE-2023-44487") || !has("CVE-2023-4863") {
		t.Fatalf("%s: %+v", v.Scanner, a)
	}
	newer := a.Images[0].Newer
	if newer == nil || !strings.HasPrefix(newer.Image, "mirror.gcr.io/library/nginx:1.") || newer.Image == holedImage {
		t.Fatalf("no newer image: %+v", newer)
	}
	refusals, _, err := c.refused(ctx)
	if err != nil {
		t.Fatal(err)
	}
	digest := matchRefused(refusals, holedImage).Digest

	refused := func(image string) string {
		t.Helper()
		_, err := c.kube.CoreV1().Pods(space).Create(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{GenerateName: "try-"},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "a", Image: image}}}}, metav1.CreateOptions{DryRun: []string{"All"}})
		if err != nil && !strings.Contains(err.Error(), exploitedRule) {
			t.Fatalf("%s: %v", image, err)
		}
		if err != nil {
			return "refused"
		}
		return "allowed"
	}
	expect := func(when string, w map[string]string) {
		t.Helper()
		for image, x := range w {
			if got := refused(image); got != x {
				t.Errorf("%s: %s was %s, not %s", when, image, got, x)
			}
		}
	}
	on := func(ch Choices) (*Plan, *Record) {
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
		before, r, err := c.Apply(ctx, ch, p.Digest, func(Event) {})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := c.Restore(context.Background(), before); err != nil {
				t.Error(err)
			}
		})
		return p, r
	}
	t.Cleanup(func() {
		if err := c.removeRefused(context.Background()); err != nil {
			t.Error(err)
		}
	})
	proof := func() string {
		t.Helper()
		l, err := c.Prove(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range l {
			if p.Rule == exploitedRule {
				return p.Outcome
			}
		}
		return "not tested"
	}

	// Two weeks to update it. The test image shows that the rule already works.
	ch := Choices{Profile: Dev, Strictness: Enforce, Exploited: ExploitedLater}
	p, _ := on(ch)
	i := slices.IndexFunc(p.Results, func(r WorkloadResult) bool { return r.Namespace == space })
	if f := p.Results[i].Findings; len(f) != 1 || f[0].Rule != exploitedRule || f[0].From == "" {
		t.Fatalf("%+v", f)
	}
	expect("in two weeks", map[string]string{holedImage: "allowed", exploitedTest: "refused"})
	if got := proof(); got != "blocked" {
		t.Errorf("the test attack was %s", got)
	}

	// Changing the grace period changes live admission data before any policy changes.
	// Cancel just after that write and verify that the old rule still enforces the old data.
	listBefore, err := c.kube.CoreV1().ConfigMaps(WatcherSpace).Get(ctx, RefusedList, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ch.Exploited = ExploitedNow
	ws, err := c.Workloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	facts, err := c.Facts(ctx, ws, ch)
	if err != nil {
		t.Fatal(err)
	}
	failedPlan, err := BuildPlan(ws, ch, facts)
	if err != nil {
		t.Fatal(err)
	}
	failedCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	wrote := false
	_, _, err = c.Apply(failedCtx, ch, failedPlan.Digest, func(e Event) {
		if strings.HasPrefix(e.Message, "Wrote the list of refused images.") {
			wrote = true
			cancel()
		}
	})
	if !wrote || err == nil {
		t.Fatalf("failed apply did not reach the list write and then fail: %v", err)
	}
	listAfter, err := c.kube.CoreV1().ConfigMaps(WatcherSpace).Get(ctx, RefusedList, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !maps.Equal(listBefore.Data, listAfter.Data) {
		t.Fatal("failed apply changed the previously enforced refused-image list")
	}
	expect("after failed immediate enforcement", map[string]string{holedImage: "allowed", exploitedTest: "refused"})

	_, r := on(ch)
	expect("now", map[string]string{holedImage: "refused", "mirror.gcr.io/library/nginx@" + digest: "refused", "mirror.gcr.io/library/nginx:9@" + digest: "refused",
		newer.Image: "allowed", "mirror.gcr.io/library/nginx:1.25.1": "allowed", exploitedTest: "refused"})

	// The fix is an image that Kyverno lets in.
	fixes, err := c.Fixes(ctx, ch, nil)
	if err != nil {
		t.Fatal(err)
	}
	i = slices.IndexFunc(fixes, func(f Fix) bool { return f.Namespace == space })
	if i < 0 || !strings.Contains(fixes[i].Patch, newer.Image) || fixes[i].Accepted != "yes" || len(fixes[i].Left) > 0 {
		t.Errorf("%+v", fixes)
	}

	said := func(level, title string) bool {
		t.Helper()
		v, err := c.Review(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(v.Notices, func(n Notice) bool { return n.Level == level && strings.Contains(n.Title, title) })
	}
	if !said(Warning, "CVE-2023-44487 is known to be exploited") || said(Broken, "exploited vulnerabilities aren't refused") {
		t.Error("the check doesn't say what's wrong, or says too much")
	}

	// Without its list the rule refuses nothing. The check and the test attack both have to notice.
	if err := c.kube.CoreV1().ConfigMaps(WatcherSpace).Delete(ctx, RefusedList, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	expect("without the list", map[string]string{holedImage: "allowed"})
	if !said(Broken, "exploited vulnerabilities aren't refused") || proof() != "allowed" {
		t.Error("nobody notices that the list is gone")
	}

	// The watcher fills an empty list, but doesn't make one: it has no right to.
	if err := c.refreshRefused(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := c.kube.CoreV1().ConfigMaps(WatcherSpace).Get(ctx, RefusedList, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Errorf("the list is back by itself: %v", err)
	}
	if _, err := c.kube.CoreV1().ConfigMaps(WatcherSpace).Create(ctx, &corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: RefusedList, Labels: map[string]string{listLabel: listName}}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if !said(Broken, "exploited vulnerabilities aren't refused") {
		t.Error("nobody notices that the list is empty")
	}
	if err := c.refreshRefused(ctx, 0); err != nil {
		t.Fatal(err)
	}
	expect("after the watcher", map[string]string{holedImage: "refused", newer.Image: "allowed"})
}

func must[T any](v T, err error) func(t *testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// The scanner's own namespace denies by default too, and it still scans what starts after that.
func TestScansGoOn(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_SCANNER") != trivyOperator {
		t.Skip("needs Trivy Operator")
	}
	c, ctx := testCluster(t)
	p, _, _ := apply(t, c, ctx, Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkApp})
	t.Cleanup(func() { _ = c.Restore(ctx, nil) })
	i := slices.IndexFunc(p.Network, func(n NamespaceNetwork) bool { return n.Namespace == "trivy-system" })
	if i < 0 || !p.Network[i].Deny || !p.Network[i].Separate {
		t.Fatalf("the scanner's namespace stays open: %+v", p.Network)
	}
	kubectl(t, "", "create", "namespace", "scan-me")
	t.Cleanup(func() { kubectl(t, "", "delete", "namespace", "scan-me", "--wait=false") })
	kubectl(t, "", "create", "deployment", "late", "-n", "scan-me", "--image=docker.io/library/busybox:1.38.0", "--", "sleep", "100000")
	for end := time.Now().Add(6 * time.Minute); ; time.Sleep(3 * time.Second) {
		v, err := c.Vulnerabilities(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(v.Apps, func(a AppRisk) bool { return a.Namespace == "scan-me" && a.Scanned }) {
			return
		}
		if time.Now().After(end) {
			t.Fatal("the scanner no longer scans")
		}
	}
}
