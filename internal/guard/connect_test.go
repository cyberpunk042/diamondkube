package guard

import (
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func linkOf(ps []*unstructured.Unstructured, kind, ns, side string) map[string]any {
	for _, o := range ps {
		if o.GetKind() == kind && o.GetNamespace() == ns && strings.HasPrefix(o.GetName(), linkPrefix+side) {
			return o.Object["spec"].(map[string]any)
		}
	}
	return nil
}

func TestLinkValidate(t *testing.T) {
	t.Parallel()
	for l, ok := range map[Link]bool{
		{From: "a/Deployment/x", To: "b/Deployment/y", Port: 1}: true,
		{From: "a", To: "b/Deployment/y", Port: 1}:              true,
		{From: Anyone, To: "b/Deployment/y", Port: 1}:           true,
		{From: "a", To: "b", Port: 1}:                           false, // to a whole namespace is more than anyone needs
		{From: "a", To: Anyone, Port: 1}:                        false,
		{From: "A b", To: "b/Deployment/y", Port: 1}:            false,
		{From: "a\n", To: "b/Deployment/y", Port: 1}:            false,
		{From: "", To: "b/Deployment/y", Port: 1}:               false,
	} {
		if err := l.validate(); (err == nil) != ok {
			t.Errorf("%+v: %v", l, err)
		}
	}
}

// A connection opens both sides, at every level of the network rules, and nothing where a side isn't
// closed: there, a rule that allows would be the first one, and refuse the rest.
func TestLinksAtEveryLevel(t *testing.T) {
	t.Parallel()
	ws, n := shopFacts()
	n.spaces = []string{"a", "b"}
	links := []Link{{From: "a/Deployment/quiet", To: "b/Deployment/admin", Port: 9000}, {From: "a", To: "b/Deployment/admin", Port: 9001}, {From: Anyone, To: "a/Deployment/db", Port: 5432}}
	for _, x := range []struct {
		network string
		in, out int // rules of ours
	}{{NetworkCloud, 0, 0}, {NetworkSeparate, 3, 0}, {NetworkDeny, 3, 2}, {NetworkApp, 2, 1}} { // app by app, two apps are in their own rules
		_, ps := networkFor(ws, Choices{Network: x.network, Links: links}, n)
		in, out := 0, 0
		for _, o := range ps {
			if strings.HasPrefix(o.GetName(), linkPrefix+"in-") {
				in++
			}
			if strings.HasPrefix(o.GetName(), linkPrefix+"out-") {
				out++
			}
		}
		if in != x.in || out != x.out {
			t.Errorf("%s: %d in, %d out", x.network, in, out)
		}
	}
	_, ps := networkFor(ws, Choices{Network: NetworkDeny, Links: links[:1]}, n)
	if s := linkOf(ps, "NetworkPolicy", "b", "in-"); !same(s["podSelector"], map[string]any{"matchLabels": map[string]any{"app": "admin"}}) ||
		!same(s["ingress"], []any{map[string]any{"from": []any{fromApp(ws[3])}, "ports": []any{port(int64(9000), "TCP")}}}) {
		t.Errorf("%v", s)
	}
	if s := linkOf(ps, "NetworkPolicy", "a", "out-"); !same(s["podSelector"], map[string]any{"matchLabels": map[string]any{"app": "quiet"}}) {
		t.Errorf("%v", s)
	}
	_, ps = networkFor(ws, Choices{Network: NetworkDeny, Links: links[2:]}, n)
	if s := linkOf(ps, "NetworkPolicy", "a", "in-"); !same(s["ingress"], []any{map[string]any{"ports": []any{port(int64(5432), "TCP")}}}) {
		t.Errorf("everyone, but only on that port: %v", s)
	}
}

// Someone else's rules keep a namespace out of our hands, and a missing app opens nothing.
func TestLinksStayOut(t *testing.T) {
	t.Parallel()
	ws, n := shopFacts()
	n.foreign["b"] = "It has rules of its own."
	_, ps := networkFor(ws, Choices{Network: NetworkDeny, Links: []Link{{From: "a/Deployment/quiet", To: "b/Deployment/admin", Port: 9000}, {From: "a/Deployment/gone", To: "a/Deployment/db", Port: 1}}}, n)
	if linkOf(ps, "NetworkPolicy", "b", "") != nil || linkOf(ps, "NetworkPolicy", "a", "in-") != nil {
		t.Error("it opened a side that isn't ours")
	}
	if linkOf(ps, "NetworkPolicy", "a", "out-") == nil {
		t.Error("the caller's side is closed, so it needs a rule")
	}
}

// A caller in the mesh proves who it is. One outside it can't, so only the port is opened, and without
// encryption.
func TestLinksAcrossTheMesh(t *testing.T) {
	t.Parallel()
	in, out, anyone, space := Link{From: "web/Deployment/web", To: "payments/Deployment/api", Port: 7000}, Link{From: "old/Deployment/old", To: "payments/Deployment/api", Port: 7001},
		Link{From: Anyone, To: "payments/Deployment/api", Port: 7002}, Link{From: "web", To: "payments/Deployment/api", Port: 7003}
	for _, mode := range []string{MeshLimit, MeshApp} {
		for _, strict := range []bool{false, true} {
			n, ws := meshNetwork(), meshApps()
			n.istio.strict["payments"] = strict // someone else's
			by, ps := mesh(t, ws, n, Choices{Mesh: mode, Links: []Link{in, out, anyone, space}})
			rules := map[string]any{}
			for _, o := range ps {
				if o.GetKind() == "AuthorizationPolicy" && strings.HasPrefix(o.GetName(), linkPrefix) {
					r := o.Object["spec"].(map[string]any)["rules"].([]any)[0].(map[string]any)
					rules[r["to"].([]any)[0].(map[string]any)["operation"].(map[string]any)["ports"].([]any)[0].(string)] = r["from"]
				}
			}
			if len(rules) != 4 || !same(rules["7000"], fromAccounts(identity(ws[1]))) || !same(rules["7001"], fromStrangers()) || rules["7002"] != nil || !same(rules["7003"], fromMesh("web")) {
				t.Errorf("%s: %v", mode, rules)
			}
			ports := specOf(ps, "PeerAuthentication", "payments", plainPrefix+"api")["portLevelMtls"].(map[string]any)
			if ports["7000"] != nil || ports["7001"] == nil || ports["7002"] == nil || ports["7003"] != nil {
				t.Errorf("%s: only callers that can't encrypt need this: %v", mode, ports)
			}
			if len(by["payments"].Plain) < 2 {
				t.Errorf("the preview doesn't show the doors: %+v", by["payments"])
			}
		}
	}
}

func TestLinkStates(t *testing.T) {
	t.Parallel()
	n, ws := meshNetwork(), meshApps()
	node := meshApps()[1]
	node.Name, node.Pod = "node", map[string]any{"spec": map[string]any{"hostNetwork": true, "containers": []any{map[string]any{"name": "a", "image": "x"}}}}
	ws = append(ws, node)
	for l, want := range map[Link]string{
		{From: "web/Deployment/web", To: "payments/Deployment/api", Port: 1}:  "",
		{From: "old/Deployment/old", To: "payments/Deployment/api", Port: 1}:  "Your network rules still only let old in old in.",
		{From: "web/Deployment/web", To: "old/Deployment/old", Port: 1}:       "old isn't in the mesh, so these calls aren't encrypted.",
		{From: "web/Deployment/web", To: "web/Deployment/gone", Port: 1}:      "!gone in web isn't there now.",
		{From: "nowhere", To: "payments/Deployment/api", Port: 1}:             "!There's no namespace nowhere now.",
		{From: "web/Deployment/web", To: "web/Deployment/node", Port: 1}:      "!node uses its node's network",
		{From: "web/Deployment/node", To: "payments/Deployment/api", Port: 1}: "open to everyone",
	} {
		p, err := BuildPlan(ws, Choices{Profile: Production, Strictness: Enforce, Network: NetworkDeny, Mesh: MeshLimit, Links: []Link{l}}, Facts{Network: n})
		if err != nil {
			t.Fatal(err)
		}
		s := p.Links[0]
		got := strings.Join(s.Notes, " ")
		if s.Problem != "" {
			got = "!" + s.Problem
		}
		if (want == "" && got != "") || !strings.Contains(got, want) {
			t.Errorf("%s: %q, not %q", l.words(), got, want)
		}
	}
}

// Outside the "App by app" level, a single app can still get a place outside the cluster.
func TestSitesForOneApp(t *testing.T) {
	t.Parallel()
	ws, n := shopFacts()
	_, ps := networkFor(ws, Choices{Network: NetworkDeny, Sites: map[string][]string{"a/Deployment/web": {"203.0.113.7:5432"}}}, n)
	s := linkOf(ps, "NetworkPolicy", "a", "sites-")
	if s == nil || !same(s["podSelector"], map[string]any{"matchLabels": map[string]any{"app": "web"}}) || !same(s["egress"], toAddresses([]string{"203.0.113.7:5432"})) {
		t.Errorf("%v", s)
	}
}

func TestListens(t *testing.T) {
	t.Parallel()
	w := Workload{Pod: map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"ports": []any{
		map[string]any{"containerPort": int64(9000)}, map[string]any{"containerPort": int64(53), "protocol": "UDP"}, map[string]any{"containerPort": int64(80), "protocol": "TCP"}}}}}}}
	if got := listens(w); len(got) != 2 || got[0] != 80 || got[1] != 9000 {
		t.Error(got)
	}
}
