package guard

import (
	"encoding/json"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/yaml"
)

func waysNetwork() (*Network, []Workload) {
	shop := Workload{Namespace: "shop", Kind: "Deployment", Name: "web", Selector: map[string]string{"app": "web"}, Labels: map[string]string{"app": "web", "version": "2"}, Pod: map[string]any{
		"spec": map[string]any{"containers": []any{map[string]any{"image": "shop/web:1", "ports": []any{
			map[string]any{"name": "http", "containerPort": int64(8080)}, map[string]any{"containerPort": int64(9090)}}}}}}}
	front := toolApp("traefik", "traefik", "docker.io/rancher/mirrored-library-traefik:3.7.1")
	n := denyNetwork()
	s := service("shop", "web", corev1.ServicePort{Port: 80, Protocol: "TCP", TargetPort: intstr.FromString("http")})
	s.Spec.Selector = map[string]string{"app": "web"}
	n.services["shop/web"] = s
	n.spaces = nil
	n.classes = map[string]string{"traefik": "Traefik"}
	n.gates = map[string]string{"edge/plain": "Traefik"}
	n.fronts = map[string][]string{"Traefik": {"traefik"}}
	n.labels = map[string]map[string]string{"shop": {"team": "sales"}}
	n.doors = []Door{
		{ID: "ingress/traefik", Title: "Traefik"}, {ID: "ingress/odd", Title: "Odd"},
		{ID: "gateway/edge/both", listeners: []listener{{name: "plain", protocol: "HTTP", from: "All"}, {name: "safe", protocol: "HTTPS", host: "*.example.com", from: "All"}}},
		{ID: "gateway/edge/plain", listeners: []listener{{name: "plain", protocol: "HTTP", from: "All"}}},
		{ID: "gateway/edge/own", listeners: []listener{{name: "plain", protocol: "HTTP", from: "Same"}}},
		{ID: "gateway/edge/sales", listeners: []listener{{name: "plain", protocol: "HTTP", from: "Selector", selector: labels.SelectorFromSet(labels.Set{"team": "sales"})}}},
		{ID: "gateway/edge/other", listeners: []listener{{name: "safe", protocol: "HTTPS", host: "*.example.org", from: "All"}}},
		{ID: "gateway/edge/tcp", listeners: []listener{{name: "db", protocol: "TCP", from: "All"}}},
	}
	return n, []Workload{shop, front}
}

func TestWaysIn(t *testing.T) {
	t.Parallel()
	n, ws := waysNetwork()
	for _, x := range []struct {
		door, host string
		port       int32
		cert       string
		problem    string
		has        []string // in what we write, or in the notes
		hasNot     string
	}{
		{"ingress/traefik", "shop.example.com", 8080, "", "", []string{"kind: Ingress", "ingressClassName: traefik", "number: 80", "without encryption"}, "opens to everyone"},
		{"ingress/traefik", "shop.example.com", 8080, "shop-cert", "", []string{"secretName: shop-cert"}, "without encryption"},
		{"ingress/odd", "shop.example.com", 8080, "", "", []string{"opens to everyone"}, ""},
		{"gateway/edge/both", "shop.example.com", 8080, "", "", []string{"kind: HTTPRoute", "sectionName: safe", "port: 80", "Only with encryption"}, "sectionName: plain"},
		{"gateway/edge/both", "shop.example.net", 8080, "", "", []string{"sectionName: plain", "without encryption"}, "sectionName: safe"},
		{"gateway/edge/plain", "shop.example.com", 8080, "", "", []string{"sectionName: plain", "without encryption"}, "opens to everyone"},
		{"gateway/edge/sales", "shop.example.com", 8080, "", "", []string{"sectionName: plain", "opens to everyone"}, ""},
		{"gateway/edge/own", "shop.example.com", 8080, "", "doesn't accept routes from shop", nil, ""},
		{"gateway/edge/other", "shop.example.com", 8080, "", "only takes these names: *.example.org", nil, ""},
		{"gateway/edge/tcp", "shop.example.com", 8080, "", "no part that takes websites", nil, ""},
		{"gateway/edge/gone", "shop.example.com", 8080, "", "isn't there now", nil, ""},
		{"gateway/edge/plain", "shop.example.com", 9090, "", "kubectl expose deployment/web -n shop --port=9090", nil, ""},
	} {
		w := Way{Door: x.door, Host: x.host, To: "shop/Deployment/web", Port: x.port, Cert: x.cert}
		if err := w.validate(); err != nil {
			t.Fatal(err)
		}
		ps, states := n.waysFor([]Way{w}, ws)
		s := states[0]
		if x.problem != "" {
			if !strings.Contains(s.Problem, x.problem) || len(ps) > 0 {
				t.Errorf("%s: %q, and wrote %d", x.door, s.Problem, len(ps))
			}
			continue
		}
		if s.Problem != "" || len(ps) != 1 {
			t.Errorf("%s: %q", x.door, s.Problem)
			continue
		}
		b, _ := yaml.Marshal(ps[0].Object)
		all := string(b) + strings.Join(s.Notes, "\n")
		for _, h := range x.has {
			if !strings.Contains(all, h) {
				t.Errorf("%s %s: no %q in\n%s", x.door, x.host, h, all)
			}
		}
		if x.hasNot != "" && strings.Contains(all, x.hasNot) {
			t.Errorf("%s %s: %q in\n%s", x.door, x.host, x.hasNot, all)
		}
	}
}

func TestWayRefusesNonsense(t *testing.T) {
	t.Parallel()
	good := Way{Door: "ingress/traefik", Host: "*.shop.example.com", To: "shop/Deployment/web", Port: 80}
	if err := good.validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Way){
		"door":                    func(w *Way) { w.Door = "service/x" },
		"no host":                 func(w *Way) { w.Host = "" },
		"host with a path":        func(w *Way) { w.Host = "shop.example.com/x" },
		"host in the wrong place": func(w *Way) { w.Host = "shop.*.com" },
		"app":                     func(w *Way) { w.To = "shop" },
		"port":                    func(w *Way) { w.Port = 0 },
		"secret":                  func(w *Way) { w.Cert = "a\nb" },
		"a gateway's secret":      func(w *Way) { w.Door, w.Cert = "gateway/a/b", "x" },
	} {
		w := good
		if change(&w); w.validate() == nil {
			t.Errorf("%s: it took %+v", name, w)
		}
	}
}

// The rules must fit a way in from the start, and let only what lets visitors in reach the app.
func TestOnlyTheDoorReachesTheApp(t *testing.T) {
	t.Parallel()
	for door, want := range map[string]string{"ingress/traefik": `"kubernetes.io/metadata.name":{"operator":"In"`, "ingress/odd": ""} {
		n, ws := waysNetwork()
		n.findTools(ws)
		ways := []Way{{Door: door, Host: "shop.example.com", To: "shop/Deployment/web", Port: 8080}}
		n.addWays(ways, ws)
		_, ps := networkFor(ws, Choices{Network: NetworkApp, Ways: ways}, n)
		found := false
		for _, p := range ps {
			if p.GetNamespace() != "shop" || p.GetName() != openPrefix+"web" {
				continue
			}
			found = true
			b, _ := json.Marshal(p.Object["spec"])
			if s := string(b); (want == "") == strings.Contains(s, `"from"`) || (want != "" && !strings.Contains(s, "traefik")) || !strings.Contains(s, `"port":"http"`) {
				t.Errorf("%s: %s", door, s)
			}
		}
		if !found {
			t.Errorf("%s: nothing lets it reach the app", door)
		}
	}
}

func TestFindsWhatLetsVisitorsIn(t *testing.T) {
	t.Parallel()
	pod := func(ns, image, gate string, host bool) corev1.Pod {
		p := corev1.Pod{Spec: corev1.PodSpec{HostNetwork: host, Containers: []corev1.Container{{Image: image}}}}
		p.Namespace, p.Labels = ns, map[string]string{}
		if gate != "" {
			p.Labels[gatewayName] = gate
		}
		return p
	}
	n := newNetwork()
	n.findFronts([]corev1.Pod{pod("kube-system", "rancher/mirrored-library-traefik:3.7.1", "", false), pod("edge", "envoy:1", "door", false), pod("shop", "shop/web:1", "", false),
		pod("ingress-nginx", "registry.k8s.io/ingress-nginx/controller:v1", "", false), pod("ingress-nginx", "registry.k8s.io/ingress-nginx/controller:v1", "", true)})
	if got := n.fronts["Traefik"]; len(got) != 1 || got[0] != "kube-system" {
		t.Errorf("K3s' own Traefik: %v", got)
	}
	if got := n.fronts[gatewayDoor+"edge/door"]; len(got) != 1 || got[0] != "edge" {
		t.Errorf("a gateway with pods of its own: %v", got)
	}
	if got := n.fronts["ingress-nginx"]; got != nil {
		t.Errorf("one of its pods uses its node's network: %v", got)
	}
}

// The tools that took over from ingress-nginx differ in which pods meet the visitors, and how you find them.
func TestKnowsEachToolThatLetsVisitorsIn(t *testing.T) {
	t.Parallel()
	pod := func(ns string, l map[string]string, images ...string) corev1.Pod {
		p := corev1.Pod{}
		p.Namespace, p.Labels = ns, l
		for _, i := range images {
			p.Spec.Containers = append(p.Spec.Containers, corev1.Container{Image: i})
		}
		return p
	}
	n := newNetwork()
	n.findFronts([]corev1.Pod{
		pod("projectcontour", nil, "ghcr.io/projectcontour/contour:v1.34.0", "docker.io/envoyproxy/envoy:distroless-v1.40.2"),
		pod("contour-control", nil, "ghcr.io/projectcontour/contour:v1.34.0"),
		pod("kong", nil, "kong/kubernetes-ingress-controller:3.5", "kong:3.9"),
		pod("kong-control", nil, "kong/kubernetes-ingress-controller:3.5"),
		pod("haproxy", nil, "haproxytech/kubernetes-ingress:3.2"),
		pod("nginx", nil, "nginx/nginx-ingress:5.8.2"),
		pod("web", nil, "docker.io/library/nginx:1.30"),
		pod("envoy-gateway-system", map[string]string{envoyGateName: "door", envoyGateSpace: "edge", gatewayName: "door"}, "envoyproxy/envoy:v1.40"),
	})
	for class, want := range map[string]string{
		"projectcontour.io/gateway-controller": "projectcontour", "ingress-controllers.konghq.com/kong": "kong", "konghq.com/kic-gateway-controller": "kong",
		"haproxy.org/ingress-controller": "haproxy", "haproxy.org/ingress-controller/second": "haproxy", "nginx.org/ingress-controller": "nginx",
		"example.com/unknown": "", "": "",
	} {
		if got := strings.Join(n.fronts[frontOf(class)], " "); got != want {
			t.Errorf("%s: visitors come from %q, want %q", class, got, want)
		}
	}
	if got := n.fronts[gatewayDoor+"edge/door"]; len(got) != 1 || got[0] != "envoy-gateway-system" {
		t.Errorf("Envoy Gateway keeps its pods in its own namespace: %v", got)
	}
}

// Traefik's service can be one for inside only, behind a tunnel or your own load balancer. Visitors still
// have to reach it once it has a route. Its metrics are nobody's business.
func TestOpensWhatLetsVisitorsIn(t *testing.T) {
	t.Parallel()
	for _, routed := range []bool{false, true} {
		n, ws := waysNetwork()
		p := corev1.Pod{}
		p.Namespace, p.Labels = "traefik", map[string]string{"app": "traefik"}
		n.frontPods = map[string][]corev1.Pod{"Traefik": {p}}
		for _, name := range []string{"web", "metrics", "admin-api"} {
			s := service("traefik", "traefik-"+name, corev1.ServicePort{Name: name, Port: 80, Protocol: "TCP", TargetPort: intstr.FromInt32(8000)})
			s.Spec.Selector = map[string]string{"app": "traefik"}
			n.services["traefik/traefik-"+name] = s
		}
		if routed {
			n.addWays([]Way{{Door: "ingress/traefik", Host: "shop.example.com", To: "shop/Deployment/web", Port: 8080}}, ws)
		}
		_, ps := networkFor(ws, Choices{Network: NetworkDeny}, n)
		if open := specOf(ps, "NetworkPolicy", "traefik", openPrefix+"traefik-web") != nil; open != routed {
			t.Errorf("a route: %v, open: %v", routed, open)
		}
		for _, own := range []string{"metrics", "admin-api"} {
			if specOf(ps, "NetworkPolicy", "traefik", openPrefix+"traefik-"+own) != nil {
				t.Errorf("%s: open", own)
			}
		}
	}
}
