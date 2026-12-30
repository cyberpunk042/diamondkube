package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

func TestLoosens(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][2]bool{
		`{ingress: [{}]}`: {true, false},
		`{policyTypes: [Ingress], ingress: [{from: [{namespaceSelector: {}}]}]}`:                                                 {true, false},
		`{policyTypes: [Ingress], ingress: [{from: [{ipBlock: {cidr: 10.0.0.0/8}}]}]}`:                                           {true, false},
		`{policyTypes: [Ingress], ingress: [{from: [{podSelector: {}}]}]}`:                                                       {false, false},
		`{policyTypes: [Ingress], ingress: [{from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: shop}}}]}]}`: {false, false},
		`{policyTypes: [Ingress]}`:               {false, false}, // refuses everything
		`{policyTypes: [Egress], ingress: [{}]}`: {false, false}, // its ingress part doesn't count
		`{policyTypes: [Egress], egress: [{}]}`:  {false, true},
		`{egress: [{}]}`:                         {false, true},
		`{policyTypes: [Egress], egress: [{to: [{ipBlock: {cidr: 0.0.0.0/0}}]}]}`:                           {false, true},
		`{policyTypes: [Egress], egress: [{to: [{ipBlock: {cidr: 0.0.0.0/0, except: [169.254.0.0/16]}}]}]}`: {false, false},
		`{policyTypes: [Egress], egress: [{to: [{ipBlock: {cidr: 0.0.0.0/0, except: [10.0.0.0/8]}}]}]}`:     {false, true},
		`{policyTypes: [Egress], egress: [{ports: [{port: 53, protocol: UDP}]}]}`:                           {false, false},
		`{policyTypes: [Egress], egress: [{ports: [{port: 1, endPort: 100, protocol: TCP}]}]}`:              {false, true},
		`{policyTypes: [Egress], egress: [{to: [{namespaceSelector: {}}]}]}`:                                {false, false},
	} {
		p := networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop"}}
		if err := yaml.UnmarshalStrict([]byte(text), &p.Spec); err != nil {
			t.Fatal(text, err)
		}
		if in, cloud := loosens(p); [2]bool{in, cloud} != want {
			t.Errorf("%s: %v %v, want %v", text, in, cloud, want)
		}
	}
}

func testRecord(t *testing.T, ws []Workload, c Choices) (*Record, *Plan) {
	t.Helper()
	p, err := BuildPlan(ws, c, Facts{Network: newNetwork(), Images: ImageFacts{Places: []string{"docker.io/library/"}}})
	if err != nil {
		t.Fatal(err)
	}
	r := &Record{Version: recordVersion, Cluster: "one", Answers: p.Choices, Places: p.places}
	for _, o := range p.policies {
		r.Policies = append(r.Policies, o.Object)
	}
	return r, p
}

func TestRecordFile(t *testing.T) {
	t.Parallel()
	w := Workload{Namespace: "shop", Kind: "Deployment", Name: "web", Selector: map[string]string{"app": "web"}, Pod: map[string]any{"spec": compliantPod()}}
	r, _ := testRecord(t, []Workload{w}, Choices{Profile: Production, Strictness: Enforce, Runtime: RuntimeBlock, Network: NetworkSeparate, Images: ImagesKnown})
	path := filepath.Join(t.TempDir(), "diamondkube.yaml")
	if err := r.Save(path); err != nil {
		t.Fatal(err)
	}
	back, err := LoadRecord(path)
	if err != nil {
		t.Fatal(err)
	}
	if !same(r, back) {
		t.Errorf("it came back different: %v", diff("file", r, back))
	}
	// Kubernetes refuses 9.0 where it wants 9.
	for _, o := range back.policies() {
		if o.GetKind() == "KubeArmorPolicy" {
			if _, ok, err := unstructured.NestedInt64(o.Object, "spec", "severity"); !ok || err != nil {
				t.Errorf("severity isn't a whole number: %v", err)
			}
		}
	}
	if err := r.Save(path); err != nil {
		t.Errorf("saving again: %v", err)
	}
	r.Cluster = "two"
	if err := r.Save(path); err == nil {
		t.Error("it replaced another cluster's file")
	}
	good, _ := os.ReadFile(path)
	for name, text := range map[string]string{
		"something else": "a: b\n", "empty": "", "a newer file": strings.Replace(string(good), "version: 1", "version: 2", 1),
		"another kind of object": strings.Replace(string(good), "kind: NetworkPolicy", "kind: ClusterRole", 1),
		"someone else's policy":  strings.Replace(string(good), "managed-by: diamondkube", "managed-by: helm", 1),
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadRecord(path); err == nil {
			t.Errorf("%s was accepted", name)
		}
		if err := r.Save(path); err == nil {
			t.Errorf("%s was replaced", name)
		}
	}
}

func TestReviewApps(t *testing.T) {
	t.Parallel()
	app := func(ns, name string, change func(spec, container map[string]any)) Workload {
		spec := compliantPod()
		c := spec["containers"].([]any)[0].(map[string]any)
		c["command"] = []any{"/app"}
		if change != nil {
			change(spec, c)
		}
		return Workload{Namespace: ns, Kind: "Deployment", Name: name, Selector: map[string]string{"app": name}, Pod: map[string]any{"spec": spec}}
	}
	weak := func(_, c map[string]any) { securityContext(c)["readOnlyRootFilesystem"] = false }
	before := []Workload{app("shop", "web", nil), app("tools", "job", weak)}
	ch := Choices{Profile: Production, Strictness: Progressive, Runtime: RuntimeBlock, Network: NetworkSeparate}
	r, _ := testRecord(t, before, ch)
	saved := map[string]*unstructured.Unstructured{}
	for _, o := range r.policies() {
		saved[key(o)] = o
	}
	relabelled := app("shop", "web", nil)
	relabelled.Selector = map[string]string{"app": "web2"}
	for name, x := range map[string]struct {
		now  []Workload
		want map[string]string // title to level
	}{
		"nothing changed": {before, nil},
		"a new app":       {append(before[:1:1], app("shop", "refunds", nil), before[1]), map[string]string{"refunds in shop isn't limited while it runs": Warning}},
		"a new namespace": {[]Workload{app("extra", "x", nil), before[0], before[1]}, map[string]string{"x in extra isn't limited while it runs": Warning, "extra has no network limits": Warning}},
		"a fixed app":     {[]Workload{before[0], app("tools", "job", nil)}, map[string]string{"You can be stricter in tools": Tip}},
		"a weak app":      {[]Workload{app("shop", "web", weak), before[1]}, map[string]string{"web in shop can't restart": Warning}},
		"a new shell": {[]Workload{app("shop", "web", func(_, c map[string]any) { c["command"] = []any{"sh", "-c", "/app"} }), before[1]},
			map[string]string{"web in shop may need something you block": Warning}},
		"new labels": {[]Workload{relabelled, before[1]}, map[string]string{"web in shop isn't limited while it runs": Broken}},
	} {
		_, p := testRecord(t, x.now, ch)
		v := &Review{}
		reviewApps(v, p, x.now, saved, saved, map[string]bool{})
		got := map[string]string{}
		for _, n := range v.Notices {
			got[n.Title] = n.Level
		}
		if len(got) != len(x.want) || (len(got) > 0 && !same(got, x.want)) {
			t.Errorf("%s: %v, want %v", name, got, x.want)
		}
	}
}

func TestDiff(t *testing.T) {
	t.Parallel()
	a := map[string]any{"n": int64(1), "l": []any{"x"}, "gone": true}
	b := map[string]any{"n": float64(1), "l": []any{"x", "y"}, "new": "v"}
	got := strings.Join(diff("spec", a, b), "\n")
	want := "spec.gone was removed: true\nspec.l was [\"x\"] and is now [\"x\",\"y\"]\nspec.new was added: \"v\""
	if got != want {
		t.Errorf("got:\n%s", got)
	}
	long := strings.Repeat("a", 200)
	if got := diff("x", long+"1 && 2", long+"3")[0]; !strings.Contains(got, "1 && 2") || !strings.Contains(got, `a3"`) {
		t.Errorf("a change late in a long value isn't visible: %s", got)
	}
	v := &Review{}
	v.add(Broken, "a\x1b[31m", "b\n::error::x")
	if out := v.Text("c"); strings.Contains(out, "\x1b") || strings.Contains(out, "\n::") {
		t.Errorf("%q could control a terminal", out)
	}
}

func TestOwnNamespaceIsNoNews(t *testing.T) {
	t.Parallel()
	p := &Plan{policies: []*unstructured.Unstructured{denyAll(WatcherSpace, true)}}
	for _, x := range []struct {
		ws   []Workload
		want int
	}{{nil, 0}, {[]Workload{{Namespace: WatcherSpace, Name: WatcherNotes}}, 1}} {
		v := &Review{}
		reviewApps(v, p, x.ws, nil, nil, nil)
		if len(v.Notices) != x.want {
			t.Errorf("with %d apps: %+v", len(x.ws), v.Notices)
		}
	}
}
