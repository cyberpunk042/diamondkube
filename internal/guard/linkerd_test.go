package guard

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/intstr"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// linkerdNetwork is the same cluster as meshNetwork, with Linkerd instead of Istio.
func linkerdNetwork() *Network {
	n := meshNetwork()
	n.istio = nil
	delete(n.services, "istio-system/istiod")
	n.services["linkerd/linkerd-policy"] = corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "linkerd", Name: "linkerd-policy"},
		Spec: corev1.ServiceSpec{Selector: map[string]string{"linkerd.io/control-plane-component": "destination"}, Ports: []corev1.ServicePort{{Port: 8090, Protocol: "TCP", TargetPort: intstr.FromInt32(8090)}}}}
	n.linkerd = &linkerd{home: "linkerd", control: []string{"linkerd/linkerd-policy"}, fallback: "all-unauthenticated", opaque: "25,3306,6379",
		out: map[string]string{"old": "It isn't in the mesh."}, rules: map[string]string{}, rulesBy: map[string]string{}, spaces: map[string]map[string]string{}, doors: map[string]bool{}}
	return n
}

func TestLinkerdRules(t *testing.T) {
	t.Parallel()
	n := linkerdNetwork()
	n.use("payments", "api", "web", "web mentions it.")
	by, ps := mesh(t, meshApps(), n, Choices{Mesh: MeshLimit})
	if r := by["payments"]; !r.Encrypt || !r.Limit || len(r.Plain) != 0 || len(r.Open) != 1 || !slices.Equal(r.Open[0].From, []string{"web"}) {
		t.Errorf("%+v", r)
	}
	if r := by["old"]; r.Encrypt || !strings.HasPrefix(r.Join, "kubectl annotate namespace old linkerd.io/inject=enabled") {
		t.Errorf("%+v", r)
	}
	// The app names 9000, and its service sends calls to 8080.
	name := appPolicyName(meshApps()[0])
	for port, want := range map[string]string{"9000": "map[identityRefs:[map[kind:Namespace name:payments]]]", "8080": "map[identityRefs:[map[kind:Namespace name:payments] map[kind:Namespace name:web]]]"} {
		if got := fmt.Sprint(specOf(ps, "MeshTLSAuthentication", "payments", name+"-"+port)); got != want {
			t.Errorf("%s: got  %s\nwant %s", port, got, want)
		}
		want = "map[accessPolicy:deny podSelector:map[matchLabels:map[app:api]] port:" + port + " proxyProtocol:unknown]"
		if got := fmt.Sprint(specOf(ps, "Server", "payments", name+"-"+port)); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
	// What refuses comes last. Otherwise a caller is cut off until its permission arrives.
	last := ""
	for _, o := range ps {
		if o.GetNamespace() == "payments" {
			if last == "Server" && o.GetKind() != "Server" {
				t.Errorf("%s comes after a Server", o.GetName())
			}
			last = o.GetKind()
		}
		if gvr, ok := gvrOf(o); !ok || gvr.Group != serverGVR.Group {
			t.Errorf("%s goes to %v", o.GetKind(), gvr)
		}
	}

	// Encryption alone lets in whoever is in the mesh.
	by, ps = mesh(t, meshApps(), n, Choices{Mesh: MeshEncrypt})
	if by["payments"].Limit || fmt.Sprint(specOf(ps, "MeshTLSAuthentication", "payments", name+"-8080")) != "map[identities:[*]]" || specOf(ps, "Server", "payments", proxyPolicy) != nil {
		t.Errorf("%+v", by["payments"])
	}
	// Only reporting refuses nothing.
	by, ps = mesh(t, meshApps(), n, Choices{Mesh: MeshLimit, AuditNamespaces: []string{"payments"}})
	if !by["payments"].Report || specOf(ps, "Server", "payments", name+"-8080")["accessPolicy"] != "audit" || specOf(ps, "Server", "web", appPolicyName(meshApps()[1])+"-9000")["accessPolicy"] != "deny" {
		t.Errorf("%+v", by["payments"])
	}
}

// A caller that can't prove who it is needs a door, but only on the port that it uses.
func TestLinkerdDoors(t *testing.T) {
	t.Parallel()
	name := appPolicyName(meshApps()[0])
	for _, from := range []string{"", "old"} {
		n := linkerdNetwork()
		n.use("payments", "api", from, "Someone needs it.")
		by, ps := mesh(t, meshApps(), n, Choices{Mesh: MeshLimit})
		if len(by["payments"].Plain) != 1 {
			t.Errorf("%+v", by["payments"])
		}
		if specOf(ps, "AuthorizationPolicy", "payments", name+"-8080"+anyoneEnding) == nil || specOf(ps, "AuthorizationPolicy", "payments", name+"-9000"+anyoneEnding) != nil {
			t.Error("only port 8080 has a caller without an identity")
		}
		if specOf(ps, "NetworkAuthentication", "payments", anyonePolicy) == nil || specOf(ps, "NetworkAuthentication", "web", anyonePolicy) != nil {
			t.Error("only payments needs that")
		}
		// Pods that already refuse such callers keep doing so.
		n.linkerd.spaces["payments"] = map[string]string{defaultPolicy: "all-authenticated"}
		if by, _ = mesh(t, meshApps(), n, Choices{Mesh: MeshLimit}); len(by["payments"].Plain) != 0 {
			t.Errorf("ours would loosen it: %+v", by["payments"].Plain)
		}
		// Unless that caller only gets in because of us. Refusing everything else must not close that door.
		n.linkerd.doors["payments/"+name+"-8080"] = true
		if by, _ = mesh(t, meshApps(), n, Choices{Mesh: MeshLimit}); len(by["payments"].Plain) != 1 {
			t.Errorf("%+v", by["payments"].Plain)
		}
		n.linkerd.spaces["payments"], n.linkerd.doors = map[string]string{defaultPolicy: "deny"}, map[string]bool{}
		if by, _ = mesh(t, meshApps(), n, Choices{Mesh: MeshLimit}); len(by["payments"].Plain) != 1 {
			t.Errorf("%+v", by["payments"].Plain)
		}
	}

	// An app that goes around Linkerd can't prove who it is either.
	n, ws := linkerdNetwork(), meshApps()
	n.use("payments", "api", "web", "web mentions it.")
	ws[1].Annotations = map[string]string{linkerdConfig + "skip-outbound-ports": "8000-8100"}
	if by, _ := mesh(t, ws, n, Choices{Mesh: MeshLimit}); len(by["payments"].Plain) != 1 {
		t.Errorf("%+v", by["payments"])
	}
	// And where calls go around the proxy of the app itself, a rule would be a false promise.
	ws[1].Annotations, ws[0].Annotations = nil, map[string]string{linkerdConfig + "skip-inbound-ports": "8080"}
	by, ps := mesh(t, ws, n, Choices{Mesh: MeshLimit})
	if specOf(ps, "Server", "payments", name+"-8080") != nil || len(by["payments"].Plain) != 1 {
		t.Errorf("%+v", by["payments"])
	}
}

// A Server replaces the list of ports where the app speaks first. Losing that would break MySQL.
func TestLinkerdProtocols(t *testing.T) {
	t.Parallel()
	db := meshApps()[0]
	for _, x := range []struct {
		app, space, service string
		port                int
		want                string
	}{
		{"", "", "", 3306, "opaque"}, {"", "", "", 8080, "unknown"}, {"9000", "", "", 9000, "opaque"}, {"9000", "", "", 3306, "unknown"},
		{"", "7000-7010", "", 7005, "opaque"}, {"", "", "9000", 9000, "opaque"}, {"1", "9000", "", 9000, "unknown"}, {"", "x, 9000", "", 9000, "opaque"},
	} {
		m := linkerdNetwork().linkerd
		note := func(s string) map[string]string {
			if s == "" {
				return nil
			}
			return map[string]string{linkerdConfig + "opaque-ports": s}
		}
		db.Annotations, m.spaces["payments"] = note(x.app), note(x.space)
		if got := m.protocol(db, x.port, []corev1.Service{{ObjectMeta: metav1.ObjectMeta{Annotations: note(x.service)}}}); got != x.want {
			t.Errorf("%+v: %s", x, got)
		}
	}
}

func TestLinkerdLinksAndRest(t *testing.T) {
	t.Parallel()
	n, ws := linkerdNetwork(), meshApps()
	links := []Link{{From: "web/Deployment/web", To: ws[0].id(), Port: 9001}, {From: "old/Deployment/old", To: ws[0].id(), Port: 9002}, {From: Anyone, To: ws[0].id(), Port: 9003}}
	by, ps := mesh(t, ws, n, Choices{Mesh: MeshApp, Links: links})
	name := appPolicyName(ws[0])
	if got := fmt.Sprint(specOf(ps, "MeshTLSAuthentication", "payments", name+"-9001")); !strings.Contains(got, "kind:ServiceAccount name:default namespace:web") {
		t.Error(got)
	}
	for _, p := range []string{"9002", "9003"} {
		if specOf(ps, "AuthorizationPolicy", "payments", name+"-"+p+anyoneEnding) == nil {
			t.Errorf("port %s isn't open", p)
		}
	}
	r := by["payments"]
	for _, want := range []string{defaultPolicy + "=deny " + closedNote + "= --overwrite", `kubectl patch deployment api -n payments -p '{"spec":{"template":{"spec":{"containers":[{"name":"a","ports":[{"containerPort":8080},{"containerPort":9001},{"containerPort":9002},{"containerPort":9003}]}]}}}}'`} {
		if !strings.Contains(r.RestFix, want) {
			t.Errorf("no %s in %s", want, r.RestFix)
		}
	}
	if len(r.Open) != 3 || len(r.Plain) != 2 || !r.Apps || len(r.Shared) == 0 {
		t.Errorf("%+v", r)
	}
	n.linkerd.spaces["payments"] = map[string]string{defaultPolicy: "deny"}
	if by, _ = mesh(t, ws, n, Choices{Mesh: MeshApp, Links: links}); !strings.Contains(by["payments"].Rest, "refuses calls to these apps now and then") || strings.Contains(by["payments"].RestFix, "annotate") {
		t.Error(by["payments"].Rest)
	}
	// The service's port counts too, although only the namespace itself uses it.
	if by, _ = mesh(t, ws, n, Choices{Mesh: MeshApp}); !strings.Contains(by["payments"].RestFix, `"ports":[{"containerPort":8080}]`) {
		t.Error(by["payments"].RestFix)
	}
	ws[0].Pod["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["ports"] = []any{map[string]any{"containerPort": int64(9000)}, map[string]any{"containerPort": int64(8080)}}
	if by, _ = mesh(t, ws, n, Choices{Mesh: MeshApp}); by["payments"].Rest != "" {
		t.Error(by["payments"].Rest)
	}
	// Someone else's rules win or add up, so ours can't be next to them.
	n.linkerd.rules["payments"] = "It already has a Server."
	if by, _ = mesh(t, ws, n, Choices{Mesh: MeshApp}); by["payments"].Encrypt {
		t.Errorf("%+v", by["payments"])
	}
}

func TestLinkerdForeignRules(t *testing.T) {
	t.Parallel()
	o := func(kind, target string, labels map[string]string) unstructured.Unstructured {
		x := unstructured.Unstructured{Object: map[string]any{"kind": kind, "spec": map[string]any{"targetRef": map[string]any{"kind": target}}}}
		x.SetNamespace("shop")
		x.SetName("theirs")
		x.SetLabels(labels)
		return x
	}
	for _, x := range []struct {
		o     unstructured.Unstructured
		stops bool
	}{
		{o("Server", "", nil), true}, {o("ServerAuthorization", "", nil), true}, {o("AuthorizationPolicy", "Namespace", nil), true},
		{o("AuthorizationPolicy", "Server", nil), false}, {o("Server", "", map[string]string{managedByLabel: managedBy}), false},
	} {
		m := linkerdNetwork().linkerd
		if m.limits(x.o); (m.rules["shop"] != "") != x.stops {
			t.Errorf("%s: %q", x.o.GetKind(), m.rules["shop"])
		}
	}
}

// Whoever followed our commands gets no answer without our rules, so they have to stay until that's undone.
func TestUndoKeepsLinkerdAnswering(t *testing.T) {
	t.Parallel()
	server := func(ns string) *unstructured.Unstructured {
		return linkerdObject(serverGVR, "Server", ns, "x", map[string]any{})
	}
	for name, x := range map[string]struct {
		notes   map[string]string
		started string
		to      Snapshot
		want    string
	}{
		"closed with our commands":  {map[string]string{closedNote: "", defaultPolicy: "deny"}, "deny", nil, "kubectl annotate namespace shop " + defaultPolicy + "-\nkubectl rollout restart"},
		"it had another setting":    {map[string]string{closedNote: "all-authenticated"}, "deny", nil, defaultPolicy + "=all-authenticated --overwrite"},
		"opened, but not restarted": {map[string]string{closedNote: ""}, "deny", nil, defaultPolicy + "-"},
		"opened again":              {map[string]string{closedNote: ""}, "all-unauthenticated", nil, ""},
		"a team's own setting":      {map[string]string{defaultPolicy: "deny"}, "deny", nil, ""},
		"our rules stay":            {map[string]string{closedNote: ""}, "deny", Snapshot{server("shop")}, ""},
	} {
		c := &Cluster{kube: kubefake.NewClientset(
			&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop", Annotations: x.notes}},
			&corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "a", Namespace: "shop"}, Spec: corev1.PodSpec{InitContainers: []corev1.Container{{Name: "linkerd-proxy",
				Env: []corev1.EnvVar{{Name: "LINKERD2_PROXY_INBOUND_DEFAULT_POLICY", Value: x.started}}}}}})}
		err := c.stillAnswer(t.Context(), Snapshot{server("shop"), server("gone")}, x.to)
		if got := fmt.Sprint(err); (err != nil) != (x.want != "") || !strings.Contains(got, x.want) && err != nil {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestOutOfLinkerd(t *testing.T) {
	t.Parallel()
	ns := func(name, inject string) corev1.Namespace {
		return corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Annotations: map[string]string{linkerdInject: inject}}}
	}
	pod := func(ns, name string, in bool) corev1.Pod {
		p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}}}
		if in {
			p.Spec.InitContainers = []corev1.Container{{Name: "linkerd-proxy"}}
		}
		return p
	}
	out := outOfLinkerd([]corev1.Namespace{ns("a", "enabled"), ns("b", "enabled"), ns("c", ""), ns("d", ""), ns("e", "enabled")},
		[]corev1.Pod{pod("a", "a1", true), pod("b", "b1", true), pod("b", "b2", false), pod("c", "c1", false), pod("d", "d1", true)})
	if out["a"] != "" || !strings.HasPrefix(out["b"], "b2 isn't in the mesh yet") || out["c"] == "" || out["d"] != "" || out["e"] != "" {
		t.Errorf("%v", out)
	}
}

// Every call between apps in the mesh arrives at one port, and every proxy needs its control plane.
func TestLinkerdNetworkRules(t *testing.T) {
	t.Parallel()
	n := linkerdNetwork()
	n.linkerd.viz = "linkerd-viz"
	n.use("payments", "api", "web", "web mentions it.")
	_, ps := networkFor(meshApps(), Choices{Network: NetworkDeny}, n)
	var text []string
	for _, o := range ps {
		if o.GetNamespace() == "payments" {
			text = append(text, fmt.Sprint(o.GetName(), o.Object["spec"]))
		}
	}
	all := strings.Join(text, "\n")
	for _, want := range []string{"port:4143", "port:8090", "port:4190", vizPolicy} {
		if !strings.Contains(all, want) {
			t.Errorf("no %s in\n%s", want, all)
		}
	}
	if strings.Contains(all, "15008") {
		t.Error("that's Istio's port")
	}
}
