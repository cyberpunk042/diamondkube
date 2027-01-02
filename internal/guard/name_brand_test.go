package guard

import (
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// brandWorkload is one app for the brand tests.
func brandWorkload() Workload {
	return Workload{Namespace: "shop", Kind: "Deployment", Name: "web",
		Pod: map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "a", "image": "mine.example/shop/web:1"}}}}}
}

// A setup can say what to call what it makes. The names carry the brand; the mark never changes.
func TestBrandNamesThePolicies(t *testing.T) {
	t.Parallel()
	c := Choices{Profile: Production, Strictness: Enforce, Network: NetworkDeny, Name: "acme"}
	p, err := BuildPlan([]Workload{brandWorkload()}, c, Facts{})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range p.policies {
		if !strings.HasPrefix(o.GetName(), "acme-") {
			t.Errorf("%s %s kept the default name", o.GetKind(), o.GetName())
		}
		if o.GetLabels()[managedByLabel] != managedBy {
			t.Errorf("%s %s lost the mark", o.GetKind(), o.GetName())
		}
	}
}

// Without a name, or with the default one, the plan is exactly what it always was.
func TestBrandDefaultKeepsThePlan(t *testing.T) {
	t.Parallel()
	base := Choices{Profile: Production, Strictness: Enforce, Network: NetworkDeny}
	want, err := BuildPlan([]Workload{brandWorkload()}, base, Facts{})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", brandDefault} {
		c := base
		c.Name = name
		got, err := BuildPlan([]Workload{brandWorkload()}, c, Facts{})
		if err != nil {
			t.Fatal(err)
		}
		if got.YAML != want.YAML || got.Digest != want.Digest {
			t.Errorf("Name %q changed the plan", name)
		}
	}
}

// A name that Kubernetes can't hold is refused before anything is made.
func TestBrandValidation(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"Acme!", strings.Repeat("a-", 40)} {
		c := Choices{Profile: Production, Strictness: Enforce, Name: bad}
		if err := c.Validate(); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	good := Choices{Profile: Production, Strictness: Enforce, Name: "acme-1"}
	if err := good.Validate(); err != nil {
		t.Error("a good name was refused")
	}
}

// A refusal message names the policy that stopped the pod, whatever brand it carries.
func TestBrandWhyRefused(t *testing.T) {
	t.Parallel()
	for _, said := range []string{
		"admission webhook denied the request: ValidatingPolicy " + policyPrefix + "no-privilege-gain",
		"admission webhook denied the request: ValidatingPolicy acme-no-privilege-gain",
	} {
		by, reasons := WhyRefused(said)
		if by == "" || len(reasons) == 0 {
			t.Errorf("%q explains nothing", said)
		}
	}
	if by, _ := WhyRefused("nothing to see here"); by != "" {
		t.Error("an unrelated message was blamed on a rule")
	}
}

// Branded clusters must manage, update, delete and report their own lists, namespace and watcher notes
// without touching default diamondkube resources.
func TestBrandUsesBrandedResources(t *testing.T) {
	t.Parallel()
	const brand = "acme"
	brandedRefused := brand + "-exploited"
	brandedScanned := brand + "-scanned"
	brandedWatcher := brand + "-watcher"

	cm := func(ns, name string, labels, data map[string]string) *corev1.ConfigMap {
		return &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: labels},
			Data:       data,
		}
	}
	kube := kubefake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: WatcherSpace}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: brand, Labels: map[string]string{managedByLabel: managedBy}}},
		cm(WatcherSpace, RefusedList, map[string]string{listLabel: listName}, nil),
		cm(brand, brandedRefused, map[string]string{listLabel: listName}, nil),
		cm(WatcherSpace, ScannedList, map[string]string{listLabel: scannedName}, nil),
		cm(brand, brandedScanned, map[string]string{listLabel: scannedName}, nil),
		cm(WatcherSpace, WatcherNotes, nil, map[string]string{notesKey: "default"}),
		cm(brand, brandedWatcher, nil, map[string]string{notesKey: "branded"}),
	)
	c := &Cluster{kube: kube, dyn: dynfake.NewSimpleDynamicClient(runtime.NewScheme()), brand: brand}

	// ownSpace must inspect the branded namespace, not the unmanaged default one.
	if err := c.ownSpace(t.Context()); err != nil {
		t.Fatalf("ownSpace checked wrong namespace: %v", err)
	}

	// updateScanned must write to m.Namespace, not WatcherSpace.
	scanned, err := kube.CoreV1().ConfigMaps(brand).Get(t.Context(), brandedScanned, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.updateScanned(t.Context(), scanned, []scannedImage{{Image: "sha256:abc", Seen: time.Now()}}); err != nil {
		t.Fatalf("updateScanned: %v", err)
	}
	gotDefault, _ := kube.CoreV1().ConfigMaps(WatcherSpace).Get(t.Context(), ScannedList, metav1.GetOptions{})
	if gotDefault.Data[scannedKey] != "" {
		t.Fatalf("updateScanned modified default list: %q", gotDefault.Data[scannedKey])
	}
	gotBranded, _ := kube.CoreV1().ConfigMaps(brand).Get(t.Context(), brandedScanned, metav1.GetOptions{})
	if !strings.Contains(gotBranded.Data[scannedKey], "sha256:abc") {
		t.Fatalf("updateScanned did not update branded list: %q", gotBranded.Data[scannedKey])
	}

	// NotesInCluster must read and write acme/acme-watcher, leaving default untouched.
	notes := c.NotesInCluster()
	if got, err := notes.Load(t.Context()); err != nil || string(got) != "branded" {
		t.Fatalf("notes.Load = %q, %v; want branded", got, err)
	}
	if err := notes.Save(t.Context(), []byte("updated")); err != nil {
		t.Fatalf("notes.Save: %v", err)
	}
	if cm, _ := kube.CoreV1().ConfigMaps(WatcherSpace).Get(t.Context(), WatcherNotes, metav1.GetOptions{}); cm.Data[notesKey] != "default" {
		t.Fatalf("notes.Save modified default notes: %q", cm.Data[notesKey])
	}
	if cm, _ := kube.CoreV1().ConfigMaps(brand).Get(t.Context(), brandedWatcher, metav1.GetOptions{}); cm.Data[notesKey] != "updated" {
		t.Fatalf("notes.Save did not update branded notes: %q", cm.Data[notesKey])
	}

	// removeRefused and removeScanned must delete only the branded lists.
	if err := c.removeRefused(t.Context()); err != nil {
		t.Fatalf("removeRefused: %v", err)
	}
	if err := c.removeScanned(t.Context()); err != nil {
		t.Fatalf("removeScanned: %v", err)
	}
	for _, kept := range [][2]string{{WatcherSpace, RefusedList}, {WatcherSpace, ScannedList}} {
		if _, err := kube.CoreV1().ConfigMaps(kept[0]).Get(t.Context(), kept[1], metav1.GetOptions{}); err != nil {
			t.Fatalf("default list %s/%s was removed: %v", kept[0], kept[1], err)
		}
	}
	for _, gone := range [][2]string{{brand, brandedRefused}, {brand, brandedScanned}} {
		if _, err := kube.CoreV1().ConfigMaps(gone[0]).Get(t.Context(), gone[1], metav1.GetOptions{}); !apierrors.IsNotFound(err) {
			t.Fatalf("branded list %s/%s was not removed: %v", gone[0], gone[1], err)
		}
	}

	// reviewRefused and reviewScanned must name the branded config maps when missing.
	refusedReview := &Review{}
	refusedPolicy := &unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"name": policyPrefix + exploitedRule}}}
	if err := c.reviewRefused(t.Context(), refusedReview, &Record{Answers: Choices{Exploited: ExploitedNow}}, map[string]*unstructured.Unstructured{"a": refusedPolicy}); err != nil {
		t.Fatalf("reviewRefused: %v", err)
	}
	if text := refusedReview.Text("test"); !strings.Contains(text, brandedRefused) || !strings.Contains(text, brand) || strings.Contains(text, RefusedList) {
		t.Fatalf("reviewRefused named wrong list:\n%s", text)
	}
	scannedReview := &Review{}
	scannedPolicy := &unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"name": waitPolicy}}}
	if err := c.reviewScanned(t.Context(), scannedReview, &Record{Answers: Choices{ScanFirst: ScanFirstOn}}, map[string]*unstructured.Unstructured{"a": scannedPolicy}); err != nil {
		t.Fatalf("reviewScanned: %v", err)
	}
	if text := scannedReview.Text("test"); !strings.Contains(text, brandedScanned) || !strings.Contains(text, brand) || strings.Contains(text, ScannedList) {
		t.Fatalf("reviewScanned named wrong list:\n%s", text)
	}

	// Missing branded watcher notes must report the branded names.
	if err := kube.CoreV1().ConfigMaps(brand).Delete(t.Context(), brandedWatcher, metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := notes.Load(t.Context()); err == nil || !strings.Contains(err.Error(), brandedWatcher) || strings.Contains(err.Error(), WatcherNotes) {
		t.Fatalf("missing notes error named wrong object: %v", err)
	}
}

// watched must read history from the branded watcher ConfigMap, not the default one.
func TestBrandHistoryUsesBrandedNotes(t *testing.T) {
	t.Parallel()
	const brand = "acme"
	cm := func(ns, name, facet string) *corev1.ConfigMap {
		return &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
			Data:       map[string]string{notesKey: `{"diamond":{"changes":[{"facet":"` + facet + `","level":"baseline"}]}}`},
		}
	}
	kube := kubefake.NewClientset(
		cm(WatcherSpace, WatcherNotes, "default-facet"),
		cm(brand, brand+"-watcher", "branded-facet"),
	)
	got, err := (&Cluster{kube: kube, brand: brand}).watched(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Facet != "branded-facet" {
		t.Fatalf("watched = %+v, want single branded-facet shift", got)
	}
}

// standIn and removeScanned must operate in the branded namespace rather than WatcherSpace.
func TestBrandStandInPodsUseBrandedNamespace(t *testing.T) {
	t.Parallel()
	const brand = "acme"
	p := standIn("registry.example.com/proxy:1", brand)
	if p.Namespace != brand || !strings.HasPrefix(p.GenerateName, brand+"-scan-") {
		t.Fatalf("standIn used wrong brand: ns=%q gen=%q", p.Namespace, p.GenerateName)
	}
	def := standIn("registry.example.com/proxy:1")
	if def.Namespace != WatcherSpace || def.GenerateName != "diamondkube-scan-" {
		t.Fatalf("default standIn changed: ns=%q gen=%q", def.Namespace, def.GenerateName)
	}
	p.Name = brand + "-scan-1"
	kube := kubefake.NewClientset(
		p,
		&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: WatcherSpace, Name: "default-scan-1", Labels: map[string]string{standInLabel: "yes"}}},
	)
	gatePolicy := &unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"name": waitPolicy}}}
	dyn := dynfake.NewSimpleDynamicClient(runtime.NewScheme())
	if err := (&Cluster{kube: kube, dyn: dyn, brand: brand}).settleGate(t.Context(), []*unstructured.Unstructured{gatePolicy}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := kube.CoreV1().Pods(brand).Get(t.Context(), p.Name, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("branded stand-in pod was not deleted: %v", err)
	}
	if _, err := kube.CoreV1().Pods(WatcherSpace).Get(t.Context(), "default-scan-1", metav1.GetOptions{}); err != nil {
		t.Fatalf("default namespace pod should have been left untouched: %v", err)
	}
}

// trafficMap must read and update the branded learner ConfigMap, leaving the default untouched.
func TestBrandTrafficMapUsesBrandedConfigMap(t *testing.T) {
	t.Parallel()
	const brand = "acme"
	brandedName := brand + "-" + strings.TrimPrefix(TrafficNotes, brandDefault+"-")
	kube := kubefake.NewClientset(
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: WatcherSpace, Name: TrafficNotes}, Data: map[string]string{trafficKey: "default"}},
		&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: brand, Name: brandedName}, Data: map[string]string{trafficKey: "branded"}},
	)
	k := (&Cluster{kube: kube, brand: brand}).TrafficInCluster()
	got, err := k.Load(t.Context())
	if err != nil || string(got) != "branded" {
		t.Fatalf("Load = (%q, %v), want branded", got, err)
	}
	if err := k.Save(t.Context(), []byte("updated")); err != nil {
		t.Fatal(err)
	}
	def, err := kube.CoreV1().ConfigMaps(WatcherSpace).Get(t.Context(), TrafficNotes, metav1.GetOptions{})
	if err != nil || def.Data[trafficKey] != "default" {
		t.Fatalf("default ConfigMap should remain untouched: %+v err=%v", def, err)
	}
}

// prometheus monitoring helpers must keep default names byte-identical and honor custom brands.
func TestBrandPrometheusHelpers(t *testing.T) {
	t.Parallel()
	const brand = "acme"
	p := picker{namespace: "monitoring"}
	sm := serviceMonitor(p, brand)
	if sm.GetName() != brand+"-watcher" {
		t.Fatalf("branded ServiceMonitor name = %q, want %s-watcher", sm.GetName(), brand)
	}
	spec := sm.Object["spec"].(map[string]any)
	nsSel := spec["namespaceSelector"].(map[string]any)["matchNames"].([]any)
	if len(nsSel) != 1 || nsSel[0] != brand {
		t.Fatalf("branded ServiceMonitor namespaceSelector = %v, want [%s]", nsSel, brand)
	}
	dash, err := dashboard(brand)
	if err != nil {
		t.Fatal(err)
	}
	if dash.GetNamespace() != brand || !strings.HasPrefix(dash.GetName(), brand+"-") {
		t.Fatalf("branded dashboard metadata = %s/%s", dash.GetNamespace(), dash.GetName())
	}
	defSM := serviceMonitor(p)
	if defSM.GetName() != WatcherNotes {
		t.Fatalf("default ServiceMonitor name changed: %q", defSM.GetName())
	}
	ar := alertRules(p, true, brand)
	if ar.GetName() != brand+"-watcher" {
		t.Fatalf("branded PrometheusRule name = %q, want %s-watcher", ar.GetName(), brand)
	}
}
