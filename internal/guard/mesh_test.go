package guard

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/intstr"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
)

// meshNetwork is a cluster with Istio, where only "old" isn't in the mesh.
func meshNetwork() *Network {
	n := denyNetwork()
	n.services["istio-system/istiod"] = corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "istio-system", Name: "istiod"},
		Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "istiod"}, Ports: []corev1.ServicePort{{Port: 15012, Protocol: "TCP", TargetPort: intstr.FromInt32(15012)}}}}
	n.istio = &istio{root: "istio-system", control: []string{"istio-system/istiod"}, ambient: true, out: map[string]string{"old": "It isn't in the mesh."},
		waypoints: map[string]string{}, access: map[string]string{}, accessBy: map[string]string{}, encryption: map[string]string{}, strict: map[string]bool{}}
	return n
}

func meshApps() []Workload {
	app := func(ns, name string) Workload {
		l := map[string]string{"app": name}
		return Workload{Namespace: ns, Kind: "Deployment", Name: name, Selector: l, Labels: l, Pod: map[string]any{"spec": map[string]any{"containers": []any{
			map[string]any{"name": "a", "image": "x", "ports": []any{map[string]any{"name": "http", "containerPort": int64(9000)}}}}}}}
	}
	return []Workload{app("payments", "api"), app("web", "web"), app("old", "old")}
}

func specOf(ps []*unstructured.Unstructured, kind, ns, name string) map[string]any {
	for _, o := range ps {
		if o.GetKind() == kind && o.GetNamespace() == ns && o.GetName() == name {
			return o.Object["spec"].(map[string]any)
		}
	}
	return nil
}

func mesh(t *testing.T, ws []Workload, n *Network, c Choices) (map[string]NamespaceMesh, []*unstructured.Unstructured) {
	t.Helper()
	rs, ps, err := meshFor(ws, c, n)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]NamespaceMesh{}
	for _, r := range rs {
		by[r.Namespace] = r
	}
	return by, ps
}

func TestMeshRules(t *testing.T) {
	t.Parallel()
	n := meshNetwork()
	n.use("payments", "api", "web", "web mentions it.")
	by, ps := mesh(t, meshApps(), n, Choices{Mesh: MeshLimit})
	if r := by["payments"]; !r.Encrypt || !r.Limit || len(r.Plain) != 0 || len(r.Open) != 1 || !slices.Equal(r.Open[0].From, []string{"web"}) {
		t.Errorf("%+v", r)
	}
	if r := by["old"]; r.Encrypt || r.Limit || r.Join != "kubectl label namespace old istio.io/dataplane-mode=ambient" {
		t.Errorf("%+v", r)
	}
	want := `map[action:ALLOW rules:[map[from:[map[source:map[namespaces:[web]]]] to:[map[operation:map[ports:[8080]]]]]] selector:map[matchLabels:map[app:api]]]`
	if got := fmt.Sprint(specOf(ps, "AuthorizationPolicy", "payments", callsPrefix+"api")); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if none := specOf(ps, "AuthorizationPolicy", "payments", noCalls); none == nil || none["rules"] != nil || none["selector"] != nil {
		t.Errorf("the rule that closes must allow nothing: %v", none)
	}
	if specOf(ps, "PeerAuthentication", "payments", strictPolicy) == nil || specOf(ps, "PeerAuthentication", "old", strictPolicy) != nil {
		t.Error("only namespaces in the mesh can require encryption")
	}

	// Only encryption leaves who may call alone.
	if by, ps = mesh(t, meshApps(), n, Choices{Mesh: MeshEncrypt}); by["payments"].Limit || slices.ContainsFunc(ps, func(o *unstructured.Unstructured) bool { return o.GetKind() != "PeerAuthentication" }) {
		t.Errorf("%+v", by["payments"])
	}
	if _, _, err := meshFor(meshApps(), Choices{Mesh: MeshEncrypt}, newNetwork()); err == nil {
		t.Error("there's no Istio")
	}
}

// A caller that can't prove who it is needs a door, but only on the port that it uses.
func TestMeshDoors(t *testing.T) {
	t.Parallel()
	for _, from := range []string{"", "old"} {
		n := meshNetwork()
		n.services["payments/api"] = service("payments", "api", corev1.ServicePort{Port: 80, Protocol: "TCP", TargetPort: intstr.FromString("http")})
		n.use("payments", "api", from, "Something needs it.")
		by, ps := mesh(t, meshApps(), n, Choices{Mesh: MeshLimit})
		if r := by["payments"]; len(r.Plain) != 1 || len(r.Plain[0].From) != 0 || (from == "") != (len(r.Open[0].From) == 0) {
			t.Errorf("%q: %+v", from, r)
		}
		want := `map[portLevelMtls:map[9000:map[mode:PERMISSIVE]] selector:map[matchLabels:map[app:api]]]`
		if got := fmt.Sprint(specOf(ps, "PeerAuthentication", "payments", plainPrefix+"api")); got != want {
			t.Errorf("%q: got  %s\nwant %s", from, got, want)
		}
		// Only if anyone may call can those in the mesh use it too, whoever they are.
		who := ""
		if from != "" {
			who = "from:[map[source:map[notPrincipals:[*]]]] "
		}
		want = "map[action:ALLOW rules:[map[" + who + "to:[map[operation:map[ports:[9000]]]]]] selector:map[matchLabels:map[app:api]]]"
		if s := fmt.Sprint(specOf(ps, "AuthorizationPolicy", "payments", callsPrefix+"api")); s != want {
			t.Errorf("%q: %s", from, s)
		}
		// If someone else requires encryption, ours must not make a hole in it.
		n.istio.strict["payments"] = true
		if by, ps := mesh(t, meshApps(), n, Choices{Mesh: MeshLimit}); !by["payments"].Already || specOf(ps, "PeerAuthentication", "payments", plainPrefix+"api") != nil {
			t.Errorf("%q: %+v", from, by["payments"])
		}
	}

	// A gateway of Istio proves who it is, although its namespace isn't in the mesh.
	n := meshNetwork()
	n.routes([]route{{namespace: "payments", targets: []string{"api"}, gateways: []string{"old/door"}}}, func(string) ([]string, bool) { return []string{"old"}, true })
	if by, _ := mesh(t, meshApps(), n, Choices{Mesh: MeshLimit}); len(by["payments"].Plain) != 0 || !slices.Equal(by["payments"].Open[0].From, []string{"old"}) {
		t.Errorf("%+v", by["payments"])
	}
}

func TestMeshLeavesOthersAlone(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		name           string
		change         func(*Network, *Choices)
		encrypt, limit bool
	}{
		{"other limits", func(n *Network, _ *Choices) { n.istio.access["payments"] = "theirs" }, true, false},
		{"limits for the mesh", func(n *Network, _ *Choices) { n.istio.access[""] = "theirs" }, true, false},
		{"other encryption", func(n *Network, _ *Choices) { n.istio.encryption["payments"] = "theirs" }, false, false},
		{"only report", func(_ *Network, c *Choices) { c.AuditNamespaces = []string{"payments"} }, false, false},
		{"unknown callers", func(n *Network, _ *Choices) { n.shared["payments"] = "Something." }, false, false},
		{"a waypoint", func(n *Network, _ *Choices) { n.istio.waypoints["payments/api"] = "payments/w" }, true, false},
		{"metrics from outside", func(n *Network, _ *Choices) {
			n.metrics["payments"], n.collectors = metrics{"m", true}, []string{"old"}
		}, false, false},
		{"metrics from inside", func(n *Network, _ *Choices) {
			n.metrics["payments"], n.collectors = metrics{"m", true}, []string{"web"}
		}, true, true},
	} {
		n, c := meshNetwork(), Choices{Mesh: MeshLimit}
		x.change(n, &c)
		by, ps := mesh(t, meshApps(), n, c)
		r := by["payments"]
		if r.Encrypt != x.encrypt || r.Limit != x.limit || (!r.Encrypt && r.EncryptWhy == "") || (!r.Limit && r.LimitWhy == "") {
			t.Errorf("%s: %+v", x.name, r)
		}
		if (specOf(ps, "AuthorizationPolicy", "payments", noCalls) != nil) != x.limit {
			t.Errorf("%s: the rules don't match the preview", x.name)
		}
	}

	rule := func(ns string, spec map[string]any) unstructured.Unstructured { return *access(ns, "x", spec) }
	theirs := func(o unstructured.Unstructured) unstructured.Unstructured { o.SetLabels(nil); return o }
	m := meshNetwork().istio
	m.limits(rule("a", map[string]any{"action": "ALLOW"}))
	m.limits(theirs(rule("b", map[string]any{"action": "DENY"})))
	m.limits(theirs(rule("c", map[string]any{})))
	m.limits(theirs(rule("istio-system", map[string]any{})))
	if len(m.access) != 2 || m.access["c"] == "" || m.access[""] == "" {
		t.Errorf("%v", m.access)
	}
}

// In ambient mode, calls arrive at port 15008, and health checks from one special address.
func TestNetworkFitsAmbient(t *testing.T) {
	t.Parallel()
	n := meshNetwork()
	n.use("payments", "api", "web", "web mentions it.")
	rs, ps := networkFor(meshApps(), Choices{Network: NetworkDeny}, n)
	for _, r := range rs {
		if !r.Deny || !r.Separate {
			t.Errorf("%+v", r)
		}
	}
	in := fmt.Sprint(specOf(ps, "NetworkPolicy", "payments", openPrefix+"api"))
	out := fmt.Sprint(specOf(ps, "NetworkPolicy", "web", outPolicy))
	if !strings.Contains(in, "15008") || !strings.Contains(out, "port:8080 protocol:TCP] map[port:15008") || !strings.Contains(out, "15012") {
		t.Errorf("%s\n%s", in, out)
	}
	if h := fmt.Sprint(specOf(ps, "NetworkPolicy", "payments", healthPolicy)); !strings.Contains(h, "169.254.7.127/32") {
		t.Errorf("health checks: %s", h)
	}
	o, err := n.forNewNamespaces(false)
	if err != nil {
		t.Fatal(err)
	}
	if s := fmt.Sprint(o.Object); !strings.Contains(s, healthPolicy) || !strings.Contains(s, "15012") {
		t.Error("new namespaces don't fit the mesh")
	}

	n.istio.ambient = false // only sidecars
	_, ps = networkFor(meshApps(), Choices{Network: NetworkDeny}, n)
	for _, p := range ps {
		if s := fmt.Sprint(p.Object); strings.Contains(s, "15008") || p.GetName() == healthPolicy {
			t.Errorf("a sidecar needs no such opening: %s", s)
		}
	}
}

func TestMeshRoutes(t *testing.T) {
	t.Parallel()
	r := virtualService(unstructured.Unstructured{Object: map[string]any{"metadata": map[string]any{"namespace": "web", "name": "v"}, "spec": map[string]any{
		"hosts": []any{"shop.example.com", "web"}, "gateways": []any{"door", "mesh", "edge/main"},
		"http": []any{map[string]any{"route": []any{map[string]any{"destination": map[string]any{"host": "api.payments.svc.cluster.local"}}},
			"mirror": map[string]any{"host": "copy"}}},
		"tcp": []any{map[string]any{"route": []any{map[string]any{"destination": map[string]any{"host": "db"}}}}},
	}}})
	if !slices.Equal(r.targets, []string{"api.payments.svc.cluster.local", "copy", "db"}) || !slices.Equal(r.gateways, []string{"web/door", "mesh", "edge/main"}) {
		t.Errorf("%+v", r)
	}

	n := meshNetwork()
	n.services["web/web"] = service("web", "web", corev1.ServicePort{Port: 80, Protocol: "TCP"})
	n.use("web", "web", "old", "old mentions it.")
	n.routes([]route{r}, func(g string) ([]string, bool) { return map[string][]string{"edge/main": {"edge"}}[g], true })
	var from []string
	for _, u := range n.uses["payments/api"] {
		from = append(from, u.from)
	}
	slices.Sort(from)
	// "door" isn't Istio's, so anyone may come through it. "old" calls web, which the route sends on.
	if !slices.Equal(from, []string{"", "edge", "old", "web"}) {
		t.Errorf("%v", n.uses["payments/api"])
	}

	// Behind a waypoint, callers need the waypoint, and the waypoint needs the service.
	n = meshNetwork()
	n.services["edge/w"] = service("edge", "w", corev1.ServicePort{Port: 15008, Protocol: "TCP"})
	n.istio.waypoints["payments/api"] = "edge/w"
	n.use("payments", "api", "web", "web mentions it.")
	n.throughIstio()
	if len(n.uses["edge/w"]) != 1 || n.uses["edge/w"][0].from != "web" || len(n.uses["payments/api"]) != 2 || !n.uses["payments/api"][1].proxy {
		t.Errorf("%+v", n.uses)
	}
}

func TestWhoIsInTheMesh(t *testing.T) {
	t.Parallel()
	ns := func(name string, l map[string]string) corev1.Namespace {
		return corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: l}}
	}
	pod := func(ns, name string, in bool) corev1.Pod {
		p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}}
		if in {
			p.Annotations = map[string]string{"ambient.istio.io/redirection": "enabled"}
		}
		return p
	}
	ambient := map[string]string{"istio.io/dataplane-mode": "ambient"}
	out := outOfMesh([]corev1.Namespace{ns("in", ambient), ns("half", ambient), ns("empty", ambient), ns("no", nil), ns("waits", map[string]string{"istio-injection": "enabled"}), ns("own", nil)},
		[]corev1.Pod{pod("in", "a", true), pod("half", "a", true), pod("half", "b", false), pod("no", "a", false), pod("waits", "a", false), pod("own", "a", true)})
	if len(out) != 3 || !strings.Contains(out["half"], "b isn't in the mesh") || !strings.Contains(out["waits"], "Restart") || out["no"] == "" {
		t.Errorf("%v", out)
	}
}

// Istio's sidecar isn't in the app's own definition, but Kyverno sees it.
func TestSidecarCountsInThePreview(t *testing.T) {
	t.Parallel()
	ws := []Workload{{Namespace: "web", Kind: "Deployment", Name: "web", Selector: map[string]string{"app": "web"}, Pod: map[string]any{"spec": compliantPod()}}}
	root := int64(0)
	sidecar := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "web", Labels: map[string]string{"app": "web"}}, Spec: corev1.PodSpec{
		InitContainers: []corev1.Container{{Name: "istio-init", Image: "docker.io/istio/proxyv2:1.32.2", SecurityContext: &corev1.SecurityContext{RunAsUser: &root}}}}}
	plan := func() WorkloadResult {
		p, err := BuildPlan(ws, Choices{Profile: Production, Strictness: Enforce}, Facts{Seen: Seen{}, Network: nil})
		if err != nil {
			t.Fatal(err)
		}
		return p.Results[0]
	}
	if r := plan(); r.Blocked {
		t.Fatalf("%+v", r)
	}
	addSidecars(ws, nil, []corev1.Pod{sidecar})
	r := plan()
	if !r.Blocked || !slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Rule == "no-root" && f.Detail == sidecarBreaks(Workload{}) }) {
		t.Errorf("%+v", r)
	}
	if len(ws[0].Pod["spec"].(map[string]any)) != len(compliantPod()) {
		t.Error("the app's own definition changed")
	}
}

// App by app, an app only accepts the accounts that need it.
func TestMeshAppByApp(t *testing.T) {
	t.Parallel()
	n, ws := meshNetwork(), meshApps()
	cron := ws[1]
	cron.Name, cron.Selector, cron.Labels = "cron", map[string]string{"app": "cron"}, map[string]string{"app": "cron"}
	cron.Pod = map[string]any{"spec": map[string]any{"serviceAccountName": "cron", "containers": []any{map[string]any{"name": "a", "image": "x"}}}}
	ws = append(ws, cron)
	n.use("payments", "api", "web", "web mentions it.")
	n.callers["payments/api"] = map[string]string{"web/Deployment/cron": "Its own definition mentions it."}
	by, ps := mesh(t, ws, n, Choices{Mesh: MeshApp, Links: []Link{{From: "payments/Deployment/api", To: "web/Deployment/cron", Port: 7000}}})
	if r := by["payments"]; !r.Apps || len(r.Open) != 1 || !slices.Equal(r.Open[0].From, []string{"cron in web"}) || len(r.Shared) != 1 || r.Shared[0].Fix != "kubectl create serviceaccount api -n payments\nkubectl set serviceaccount deployment api api -n payments" {
		t.Errorf("%+v", r)
	}
	if specOf(ps, "AuthorizationPolicy", "payments", insideCalls) != nil {
		t.Error("the whole namespace may still call")
	}
	if s := fmt.Sprint(specOf(ps, "AuthorizationPolicy", "payments", callsPrefix+"app-deployment-api")); !strings.Contains(s, "*/ns/web/sa/cron") || strings.Contains(s, "*/ns/web/sa/default") || strings.Contains(s, "namespaces") || !strings.Contains(s, "*/ns/payments/sa/default") {
		t.Error(s)
	}
	if s := fmt.Sprint(specOf(ps, "AuthorizationPolicy", "web", Link{From: "payments/Deployment/api", To: "web/Deployment/cron", Port: 7000}.ruleName(linkPrefix+"calls-"))); !strings.Contains(s, "*/ns/payments/sa/default") || !strings.Contains(s, "7000") {
		t.Error(s)
	}
	if specOf(ps, "AuthorizationPolicy", "payments", noCalls) == nil {
		t.Error("nothing refuses the rest")
	}

	// Istio's own proxy isn't an app that we know, so its namespace is named.
	n.uses["payments/api"] = append(n.uses["payments/api"], use{from: "door", why: "A gateway sends visitors to it.", proxy: true})
	_, ps = mesh(t, ws, n, Choices{Mesh: MeshApp})
	if s := fmt.Sprint(specOf(ps, "AuthorizationPolicy", "payments", callsPrefix+"app-deployment-api")); !strings.Contains(s, "namespaces:[door]") {
		t.Error(s)
	}
}

func TestKeepTestsOutReportsCleanupFailure(t *testing.T) {
	t.Parallel()
	newDyn := func(errFor map[string]error) *dynfake.FakeDynamicClient {
		d := dynfake.NewSimpleDynamicClient(runtime.NewScheme())
		d.PrependReactor("delete", "*", func(a clienttesting.Action) (bool, runtime.Object, error) {
			if err, ok := errFor[a.GetResource().Resource]; ok {
				return true, nil, err
			}
			return true, nil, apierrors.NewNotFound(schema.GroupResource{Resource: a.GetResource().Resource}, meshTest)
		})
		return d
	}

	newKube := func() *kubefake.Clientset {
		kube := kubefake.NewClientset()
		kube.Resources = []*metav1.APIResourceList{{
			GroupVersion: accessGVR.GroupVersion().String(),
			APIResources: []metav1.APIResource{{Name: accessGVR.Resource}},
		}}
		return kube
	}

	c := &Cluster{kube: newKube(), dyn: newDyn(nil)}
	if err := c.keepTestsOut(context.Background(), "shop"); err != nil {
		t.Fatalf("NotFound should be ignored, got: %v", err)
	}

	netErr := errors.New("network delete denied")
	accessErr := errors.New("authpolicy delete denied")
	c = &Cluster{
		kube: newKube(),
		dyn: newDyn(map[string]error{
			networkGVR.Resource: netErr,
			accessGVR.Resource:  accessErr,
		}),
	}
	err := c.keepTestsOut(context.Background(), "shop")
	if !errors.Is(err, netErr) || !errors.Is(err, accessErr) || !strings.Contains(err.Error(), "shop/"+meshTest) {
		t.Fatalf("cleanup errors lost: %v", err)
	}

	proofs := c.attackMesh(context.Background(), "shop", nil, nil, nil, true, true, false, "")
	if len(proofs) == 0 || proofs[len(proofs)-1].Rule != "cleanup" || proofs[len(proofs)-1].Outcome != "invalid" {
		t.Fatalf("attackMesh did not report cleanup failure: %+v", proofs)
	}
}
