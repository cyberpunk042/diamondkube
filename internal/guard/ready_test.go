package guard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestRanges(t *testing.T) {
	t.Parallel()
	for s, bad := range map[string]string{"10.0.4.0/24": "", "2001:db8::/56": "", "10.0.4.7/32": "", "10.0.4.7/24": "Did you mean 10.0.4.0/24?", "0.0.0.0/0": "too wide", "10.0.0.0/8": "too wide", "2001::/16": "too wide", "here": "isn't a range"} {
		err := validRange(s)
		if bad == "" && err != nil || bad != "" && (err == nil || !strings.Contains(err.Error(), bad)) {
			t.Errorf("%s: %v", s, err)
		}
	}
}

// A rule must allow the range for each port where Kubernetes answers, and for nothing else.
func TestRangeInRules(t *testing.T) {
	t.Parallel()
	n := denyNetwork()
	n.api = []address{{"10.0.0.7", 6443}, {"10.0.4.0/24", 6443}}
	n.talks["web"] = "it asks"
	if got := n.addresses(); !slices.Equal(got, []string{"10.0.0.7/32", "10.0.4.0/24"}) {
		t.Errorf("got %v", got)
	}
	_, ps := networkFor([]Workload{{Namespace: "web", Name: "web"}}, Choices{Network: NetworkDeny}, n)
	found := 0
	for _, p := range ps {
		egress, _, _ := unstructured.NestedSlice(p.Object, "spec", "egress")
		for _, r := range egress {
			if b, _ := json.Marshal(r); strings.Contains(string(b), "10.0.4.0/24") {
				found++
				if !strings.Contains(string(b), "6443") {
					t.Errorf("the range is open on every port: %v", r)
				}
			}
		}
	}
	if found != 1 {
		t.Errorf("the range is in %d rules", found)
	}
}

func TestLost(t *testing.T) {
	t.Parallel()
	known := []netip.Prefix{netip.MustParsePrefix("10.0.0.7/32"), netip.MustParsePrefix("10.0.4.0/24")}
	if got := lost([]address{{"10.0.0.7", 6443}, {"10.0.4.99", 6443}, {"10.0.5.1", 6443}}, known); !slices.Equal(got, []string{"10.0.5.1:6443"}) {
		t.Errorf("got %v", got)
	}
}

func TestWithout(t *testing.T) {
	t.Parallel()
	pod := func(node, ns, app string, ready, host bool) corev1.Pod {
		s := corev1.ConditionFalse
		if ready {
			s = corev1.ConditionTrue
		}
		return corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Labels: map[string]string{"app": app}}, Spec: corev1.PodSpec{NodeName: node, HostNetwork: host},
			Status: corev1.PodStatus{Phase: corev1.PodRunning, Conditions: []corev1.PodCondition{{Type: corev1.PodReady, Status: s}}}}
	}
	pods := []corev1.Pod{pod("a", "x", "guard", true, true), pod("b", "x", "guard", false, true), pod("a", "shop", "web", true, false), pod("b", "shop", "web", true, false),
		pod("c", "shop", "web", true, false), pod("d", "kube-system", "dns", true, false), pod("e", "shop", "agent", true, true)}
	if got, there := without("app=guard", pods); !there || !slices.Equal(got, []string{"b", "c"}) { // d has no apps of yours, and nothing limits e's network
		t.Errorf("got %v", got)
	}
	if _, there := without("app=other", pods); there {
		t.Error("it saw what isn't there")
	}
}

func TestLargeSetup(t *testing.T) {
	t.Parallel()
	small := []byte("small: true\n")
	text, packed, err := setupParts(small)
	if text != string(small) || packed != nil || err != nil {
		t.Fatalf("a small one stays readable: %v", err)
	}
	large := []byte(strings.Repeat("- a rule that looks like many others\n", 100_000))
	text, packed, err = setupParts(large)
	if text != "" || len(packed) == 0 || len(packed) > 700<<10 || err != nil {
		t.Fatalf("%d bytes, %v", len(packed), err)
	}
	if got, err := setupOf(&corev1.ConfigMap{BinaryData: map[string][]byte{packedKey: packed}}); err != nil || !bytes.Equal(got, large) {
		t.Errorf("it isn't the same after unpacking: %v", err)
	}
	if _, err := setupOf(&corev1.ConfigMap{BinaryData: map[string][]byte{packedKey: []byte("broken")}}); err == nil {
		t.Error("a broken one must not look like an empty setup")
	}
	noise := make([]byte, 2<<20)
	_, _ = rand.Read(noise)
	if _, _, err := setupParts(noise); err == nil {
		t.Error("the cluster can't store this")
	}
}

// Rules go in one at a time where the order matters. Only the network of a paused namespace, and
// KubeArmor's rules, may go in together.
func TestOneByOne(t *testing.T) {
	t.Parallel()
	rule := func(kind, ns, name string) *unstructured.Unstructured {
		o := &unstructured.Unstructured{Object: map[string]any{"kind": kind}}
		o.SetNamespace(ns)
		o.SetName(name)
		return o
	}
	l := []*unstructured.Unstructured{rule("NetworkPolicy", "open", "a"), rule("NetworkPolicy", "open", "b")}
	for i := range 20 {
		l = append(l, rule("NetworkPolicy", "paused", fmt.Sprint(i)))
	}
	l = append(l, rule("ValidatingPolicy", "", "c"), rule("ValidatingPolicy", "", "d"))
	way := passage{paused: map[string]bool{"NetworkPolicy/paused/" + pausePolicy: true}}
	var mu sync.Mutex
	var done []string
	now, most := 0, 0
	err := oneByOne(t.Context(), l, way, func(_ context.Context, o *unstructured.Unstructured) error {
		mu.Lock()
		now++
		if o.GetNamespace() != "paused" && now > 1 {
			t.Errorf("%s ran next to another one", o.GetName())
		}
		most = max(most, now)
		mu.Unlock()
		time.Sleep(time.Millisecond)
		mu.Lock()
		now--
		done = append(done, o.GetName())
		mu.Unlock()
		return nil
	})
	if err != nil || len(done) != 24 || strings.Join(done[:2], "") != "ab" || strings.Join(done[22:], "") != "cd" {
		t.Errorf("wrong order: %v %v", done, err)
	}
	if most < 2 || most > 8 {
		t.Errorf("%d at a time", most)
	}
	n := 0
	stop := errors.New("no")
	if err := oneByOne(t.Context(), l, passage{}, func(context.Context, *unstructured.Unstructured) error { n++; return stop }); !errors.Is(err, stop) || n != 1 {
		t.Errorf("it went on after a problem: %d, %v", n, err)
	}
}

func TestAsWanted(t *testing.T) {
	t.Parallel()
	made := func() *unstructured.Unstructured {
		return &unstructured.Unstructured{Object: map[string]any{"kind": "NetworkPolicy", "metadata": map[string]any{"name": "a", "labels": map[string]any{managedByLabel: managedBy}}, "spec": map[string]any{"podSelector": map[string]any{}}}}
	}
	have := made()
	have.SetResourceVersion("7")
	if !asWanted(made(), have) {
		t.Error("it's the same rule")
	}
	for what, change := range map[string]func(){
		"spec": func() {
			have.Object["spec"] = map[string]any{"podSelector": map[string]any{"matchLabels": map[string]any{"a": "b"}}}
		},
		"label": func() { have.SetLabels(map[string]string{}) },
		"note":  func() { have.SetAnnotations(map[string]string{"x": "y"}) },
	} {
		have = made()
		if change(); asWanted(made(), have) {
			t.Errorf("another %s must be written again", what)
		}
	}
}

func TestKyvernoFits(t *testing.T) {
	t.Parallel()
	part := func(limit string, died bool) corev1.Pod {
		p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "guards", Labels: map[string]string{"app.kubernetes.io/component": "reports-controller", "app.kubernetes.io/part-of": "kv-kyverno", "app.kubernetes.io/instance": "kv", "app.kubernetes.io/version": "3.10.0"}},
			Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Resources: corev1.ResourceRequirements{Limits: corev1.ResourceList{"memory": resource.MustParse(limit)}}}}}}
		if died {
			p.Status.ContainerStatuses = []corev1.ContainerStatus{{Name: "c", LastTerminationState: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{Reason: "OOMKilled"}}}}
		}
		return p
	}
	for _, x := range []struct {
		limit string
		died  bool
		more  int
		want  string
	}{{"128Mi", false, 10, Good}, {"128Mi", true, 10, Gap}, {"128Mi", false, manyPods, Gap}, {"2Gi", false, manyPods, Good}} {
		got, command := "", ""
		(&Cluster{}).kyvernoFits(append(make([]corev1.Pod, x.more), part(x.limit, x.died)), func(_, _, kind string, s *Step, _ string, _ ...any) {
			if got = kind; s != nil {
				command = s.Command
			}
		})
		if got != x.want || got == Gap && !strings.Contains(command, "helm upgrade kv oci://ghcr.io/kyverno/charts/kyverno --version 3.10.0 -n guards --reuse-values --wait --set reportsController.resources.limits.memory=") {
			t.Errorf("%+v: %s, %s", x, got, command)
		}
	}
}

// A closed namespace must stay closed while its rules change, and an app that's allowed before and after
// must stay connected.
func TestPassage(t *testing.T) {
	t.Parallel()
	deny := func(ns string) *unstructured.Unstructured {
		return networkPolicy(ns, denyPolicy, map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Ingress", "Egress"}})
	}
	lets := func(ns, app, from string) *unstructured.Unstructured {
		return networkPolicy(ns, policyPrefix+"app-"+app, map[string]any{"podSelector": selects(map[string]string{"app": app}), "policyTypes": []any{"Ingress"}, "ingress": []any{map[string]any{"from": []any{from}}}})
	}
	separate := func(ns string) *unstructured.Unstructured {
		return networkPolicy(ns, separatePolicy, map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Ingress"}})
	}
	calls := access("a", noCalls, map[string]any{})
	names := func(p passage) string {
		l := []string{}
		for _, o := range p.temporary {
			types, _, _ := unstructured.NestedStringSlice(o.Object, "spec", "policyTypes")
			l = append(l, o.GetKind()+"/"+o.GetNamespace()+"/"+o.GetName()+" "+strings.Join(types, "+"))
		}
		slices.Sort(l)
		return strings.Join(l, ", ")
	}
	const all, more = "NetworkPolicy/a/" + pausePolicy + " Ingress+Egress", "NetworkPolicy/a/" + pausePolicy + " Egress"
	for _, x := range []struct {
		name     string
		from, to []*unstructured.Unstructured
		want     string
		last     int // old rules that may only leave at the end
	}{
		{"closing", nil, []*unstructured.Unstructured{deny("a")}, all, 0},
		{"opening", []*unstructured.Unstructured{deny("a")}, nil, all, 0},
		{"nothing changes", []*unstructured.Unstructured{deny("a"), lets("a", "x", "1")}, []*unstructured.Unstructured{deny("a"), lets("a", "x", "1")}, "", 2},
		{"one rule changes, one goes", []*unstructured.Unstructured{deny("a"), lets("a", "x", "1"), lets("a", "y", "1")}, []*unstructured.Unstructured{deny("a"), lets("a", "x", "2")}, "NetworkPolicy/a/" + pausePolicy + "-app-x Ingress", 3},
		{"another namespace closes", []*unstructured.Unstructured{deny("b")}, []*unstructured.Unstructured{deny("b"), deny("a")}, all, 1},
		{"from half closed to closed", []*unstructured.Unstructured{separate("a")}, []*unstructured.Unstructured{deny("a")}, more, 1},
		{"calls stay refused", []*unstructured.Unstructured{calls}, []*unstructured.Unstructured{calls}, "", 1},
		{"calls are refused", nil, []*unstructured.Unstructured{calls}, "AuthorizationPolicy/a/" + pausePolicy + " ", 0},
		{"left over from before", []*unstructured.Unstructured{pause("a", true, true)}, []*unstructured.Unstructured{deny("a")}, all, 0},
	} {
		p := passageFor(x.from, x.to)
		n := 0
		for _, o := range x.from {
			if p.last(o) {
				n++
			}
		}
		if got := names(p); got != x.want || n != x.last {
			t.Errorf("%s: %q and %d, but want %q and %d", x.name, got, n, x.want, x.last)
		}
	}
}
