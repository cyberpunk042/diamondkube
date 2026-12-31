//go:build cluster

package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// Needs a registry filled by demo/sign.sh, and the folder with its keys.
func TestImages(t *testing.T) {
	registry, keys := os.Getenv("DIAMONDKUBE_TEST_REGISTRY"), os.Getenv("DIAMONDKUBE_TEST_KEYS")
	if registry == "" {
		t.Skip("DIAMONDKUBE_TEST_REGISTRY is not set")
	}
	key, err := os.ReadFile(filepath.Join(keys, "you.pub"))
	if err != nil {
		t.Fatal(err)
	}
	c, ctx := testCluster(t)
	const ns = "signing"
	if _, err := c.kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.kube.CoreV1().Namespaces().Delete(ctx, ns, metav1.DeleteOptions{}) })
	deployment := func(name, image string) *appsv1.Deployment {
		spec := compliantPod()
		spec["containers"].([]any)[0].(map[string]any)["image"] = image
		d := &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: appsv1.DeploymentSpec{
			Replicas: new(int32), Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": name}}}}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(spec, &d.Spec.Template.Spec); err != nil {
			t.Fatal(err)
		}
		d.Spec.Template.Labels = map[string]string{"app": name}
		return d
	}
	problems := map[string]string{"signed": "", "unsigned": "has no signature", "stranger": "not by the signer you chose", "moved": "has no signature", "missing": "doesn't exist"}
	for name := range problems {
		if _, err := c.kube.AppsV1().Deployments(ns).Create(ctx, deployment(name, registry+"/shop/"+name+":1.0"), metav1.CreateOptions{}); err != nil {
			t.Fatal(err)
		}
	}

	ch := Choices{Profile: Production, Strictness: Enforce, Images: ImagesKnown, SignedPlaces: []string{registry + "/shop/"}, SignKey: string(key)}
	p, ws, _ := apply(t, c, ctx, ch)
	checked := 0
	for i, w := range ws {
		err := c.tryPod(ctx, w.Namespace, w.Pod["spec"].(map[string]any))
		if refused := err != nil; refused != p.Results[i].Blocked {
			t.Errorf("%s/%s: preview blocked=%v, cluster said: %v", w.Namespace, w.Name, p.Results[i].Blocked, err)
		}
		if w.Namespace != ns {
			continue
		}
		checked++
		detail := ""
		for _, f := range p.Results[i].Findings {
			detail += f.Detail
		}
		t.Logf("%-9s %s", w.Name, detail)
		if want := problems[w.Name]; (want == "") != (detail == "") || !strings.Contains(detail, want) {
			t.Errorf("%s: %q, want %q", w.Name, detail, want)
		}
	}
	if checked != len(problems) {
		t.Errorf("checked %d apps", checked)
	}

	ps, err := c.Prove(ctx)
	if err != nil {
		t.Fatal(err)
	}
	blocked := 0
	for _, x := range ps {
		t.Logf("%-45s %s", x.Name, x.Outcome)
		if x.Outcome == "blocked" {
			blocked++
		} else {
			t.Errorf("%s: %s: %s", x.Name, x.Outcome, x.Detail)
		}
	}
	if blocked != len(Rules)+2 {
		t.Errorf("blocked %d of %d", blocked, len(Rules)+2)
	}

	// The cluster pins what it checked, so moving the tag later changes nothing.
	dry := metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}
	if d, err := c.kube.AppsV1().Deployments(ns).Create(ctx, deployment("pinned", registry+"/shop/signed:1.0"), dry); err != nil {
		t.Error(err)
	} else if i := d.Spec.Template.Spec.Containers[0].Image; !strings.Contains(i, "@sha256:") {
		t.Errorf("%s isn't pinned", i)
	}

	// An app that was there before keeps its tag until its containers change. Its new pods are pinned.
	old, err := c.kube.AppsV1().Deployments(ns).Get(ctx, "signed", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "pinned"}, Spec: old.Spec.Template.Spec}
	if got, err := c.kube.CoreV1().Pods(ns).Create(ctx, pod, dry); err != nil {
		t.Error(err)
	} else if !strings.Contains(got.Spec.Containers[0].Image, "@sha256:") {
		t.Errorf("the pod's image %s isn't pinned", got.Spec.Containers[0].Image)
	}
	change := metav1.UpdateOptions{DryRun: dry.DryRun}
	for what, pinned := range map[string]bool{"restart": false, "new setting": true} {
		d := old.DeepCopy()
		if pinned {
			d.Spec.Template.Spec.Containers[0].Env = []corev1.EnvVar{{Name: "A", Value: "b"}}
		} else {
			d.Spec.Template.Annotations = map[string]string{"kubectl.kubernetes.io/restartedAt": "now"}
		}
		if got, err := c.kube.AppsV1().Deployments(ns).Update(ctx, d, change); err != nil {
			t.Error(err)
		} else if i := got.Spec.Template.Spec.Containers[0].Image; strings.Contains(i, "@sha256:") != pinned {
			t.Errorf("after a %s, the image is %s", what, i)
		}
	}

	// kubectl debug adds a container to a running pod. It must follow the same rules.
	running, err := c.kube.CoreV1().Pods("frontend").List(ctx, metav1.ListOptions{LabelSelector: "app=storefront"})
	if err != nil || len(running.Items) == 0 {
		t.Fatalf("no storefront: %v", err)
	}
	safe := &corev1.SecurityContext{AllowPrivilegeEscalation: new(bool)} // the other rules look at it too
	for image, ok := range map[string]bool{"signed:1.0": true, "unsigned:1.0": false, "../evil/app:1": false} {
		pod := running.Items[0].DeepCopy()
		image = strings.Replace(registry+"/shop/"+image, "shop/../", "", 1)
		pod.Spec.EphemeralContainers = append(pod.Spec.EphemeralContainers, corev1.EphemeralContainer{EphemeralContainerCommon: corev1.EphemeralContainerCommon{Name: "debug", Image: image, SecurityContext: safe}})
		_, err := c.kube.CoreV1().Pods(pod.Namespace).UpdateEphemeralContainers(ctx, pod.Name, pod, metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}})
		if (err == nil) != ok {
			t.Errorf("debug with %s: %v", image, err)
		}
	}

	// Report-only rules must not change or refuse anything.
	ch.Strictness = AuditOnly
	apply(t, c, ctx, ch)
	d, err := c.kube.AppsV1().Deployments(ns).Create(ctx, deployment("free", registry+"/shop/unsigned:1.0"), dry)
	if err != nil {
		t.Error(err)
	} else if i := d.Spec.Template.Spec.Containers[0].Image; strings.Contains(i, "@") {
		t.Errorf("report only changed the image to %s", i)
	}
}

// Kyverno has to judge every signer and proof as our preview does. The images are those of demo/sign.sh.
func TestSignersOnTheCluster(t *testing.T) {
	registry := os.Getenv("DIAMONDKUBE_TEST_REGISTRY")
	if registry == "" {
		t.Skip("DIAMONDKUBE_TEST_REGISTRY is not set")
	}
	c, ctx := testCluster(t)
	for _, x := range signerCases(t, os.Getenv("DIAMONDKUBE_TEST_KEYS")) {
		if x.name == "a key" || x.name == "proof of build" { // the others include them
			continue
		}
		ch := x.choices(registry)
		var ws []Workload
		for image := range x.images {
			spec := compliantPod()
			spec["containers"].([]any)[0].(map[string]any)["image"] = registry + "/shop/" + image + ":1.0"
			ws = append(ws, Workload{Namespace: "frontend", Kind: "Deployment", Name: image, Pod: map[string]any{"spec": spec}})
		}
		f, err := c.Facts(ctx, ws, ch)
		if err != nil {
			t.Fatal(err)
		}
		apply(t, c, ctx, ch)
		for _, w := range ws {
			why := f.Images.Problems[registry+"/shop/"+w.Name+":1.0"]
			if want := x.images[w.Name]; (why == "") != (want == "") {
				t.Errorf("%s, %s: the preview says %q, want %q", x.name, w.Name, why, want)
			}
			err := c.tryPod(ctx, "frontend", w.Pod["spec"].(map[string]any))
			if (err == nil) != (why == "") {
				t.Errorf("%s, %s: the preview says %q, the cluster %v", x.name, w.Name, why, err)
			}
			t.Logf("%-16s %-16s %q", x.name, w.Name, why)
		}
	}
}

// Flux publishes images that GitHub Actions signed.
func TestGitHubSignature(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_GITHUB") == "" {
		t.Skip("DIAMONDKUBE_TEST_GITHUB is not set. It needs Sigstore's servers")
	}
	c, ctx := testCluster(t)
	const image = "ghcr.io/fluxcd/source-controller:v1.7.0"
	spec := compliantPod()
	spec["containers"].([]any)[0].(map[string]any)["image"] = image
	ws := []Workload{{Namespace: "frontend", Kind: "Deployment", Name: "x", Pod: map[string]any{"spec": spec}}}
	for who, ok := range map[string]bool{"fluxcd": true, "fluxcd/source-controller": true, "fluxcd/flux2": false, "someone-else": false} {
		ch := Choices{Profile: Dev, Strictness: Enforce, Images: ImagesSigned, SignedPlaces: []string{"ghcr.io/fluxcd/"}, SignGitHub: who}
		f, err := c.Facts(ctx, ws, ch)
		if err != nil {
			t.Fatal(err)
		}
		why := f.Images.Problems[image]
		t.Logf("%-16s %q", who, why)
		if (why == "") != ok {
			t.Errorf("signed by %s: %q", who, why)
		}
		apply(t, c, ctx, ch)
		if err := c.tryPod(ctx, "frontend", spec); (err == nil) != ok {
			t.Errorf("signed by %s: the cluster said %v", who, err)
		}
	}
}

// Kyverno's project publishes an image with GitHub's own proof of how it was built, from its branch main.
func TestGitHubProof(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_GITHUB") == "" {
		t.Skip("DIAMONDKUBE_TEST_GITHUB is not set. It needs Sigstore's servers")
	}
	c, ctx := testCluster(t)
	const image = "ghcr.io/kyverno/test-images/cosign:github-attestation"
	spec := compliantPod()
	spec["containers"].([]any)[0].(map[string]any)["image"] = image
	ws := []Workload{{Namespace: "frontend", Kind: "Deployment", Name: "x", Pod: map[string]any{"spec": spec}}}
	for name, tt := range map[string]struct {
		from   string
		proofs []string
		ok     bool
	}{
		"built from main":     {"main", []string{ProofBuild}, true},
		"another branch":      {"release", []string{ProofBuild}, false},
		"only from tags":      {onlyTags, []string{ProofBuild}, false},
		"no list of contents": {"main", []string{ProofBuild, ProofContents}, false},
	} {
		ch := Choices{Profile: Dev, Strictness: Enforce, Images: ImagesSigned, SignedPlaces: []string{"ghcr.io/kyverno/"}, SignGitHub: "kyverno/test-images", SignFrom: tt.from, Proofs: tt.proofs}
		f, err := c.Facts(ctx, ws, ch)
		if err != nil {
			t.Fatal(err)
		}
		p := f.Images.Proofs[0]
		t.Logf("%-20s %+v", name, p)
		if (p.Problem == "") != tt.ok || tt.ok && (p.Repository != "kyverno/test-images" || p.Commit == "") {
			t.Errorf("%s: %+v", name, p)
		}
		apply(t, c, ctx, ch)
		if err := c.tryPod(ctx, "frontend", spec); (err == nil) != tt.ok {
			t.Errorf("%s: the cluster said %v", name, err)
		}
	}
}

// A pod that already runs when its rule is turned on must still be able to finish.
func TestRunningJobFinishes(t *testing.T) {
	c, ctx := testCluster(t)
	const ns = "finishing"
	if _, err := c.kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.kube.CoreV1().Namespaces().Delete(ctx, ns, metav1.DeleteOptions{}) })
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "weak"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "a", Image: "docker.io/library/busybox:1.38.0", Command: []string{"sleep", "600"}}}}}
	if _, err := c.kube.CoreV1().Pods(ns).Create(ctx, pod, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	apply(t, c, ctx, Choices{Profile: Production, Strictness: Enforce})
	for range 5 { // the kubelet may change the pod at the same time
		cur, err := c.kube.CoreV1().Pods(ns).Get(ctx, "weak", metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		// This is what a job's controller does when a pod finishes.
		cur.Finalizers = append(cur.Finalizers, "example.com/test")
		if cur, err = c.kube.CoreV1().Pods(ns).Update(ctx, cur, metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}}); err == nil {
			cur.Finalizers, cur.Spec.Containers[0].Image = nil, "docker.io/library/busybox:1.37.0"
			cur.ResourceVersion = ""
			if _, err = c.kube.CoreV1().Pods(ns).Update(ctx, cur, metav1.UpdateOptions{DryRun: []string{metav1.DryRunAll}}); err == nil || !strings.Contains(err.Error(), policyPrefix) {
				t.Errorf("a weak pod could still change its image: %v", err)
			}
			return
		}
		if strings.Contains(err.Error(), policyPrefix) {
			t.Fatalf("housekeeping was refused: %v", err)
		}
		time.Sleep(time.Second)
	}
	t.Error("the pod kept changing")
}
