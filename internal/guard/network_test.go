package guard

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func testNetwork() *Network {
	n := newNetwork()
	for _, s := range [][2]string{{"shop", "web"}, {"shop", "db"}, {"shop", "api"}, {"pay", "api"}} {
		n.services[s[0]+"/"+s[1]] = corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: s[0], Name: s[1]},
			Spec: corev1.ServiceSpec{Selector: map[string]string{"app": s[1]},
				Ports: []corev1.ServicePort{{Protocol: "TCP", Port: 80, TargetPort: intstr.FromString("http")}}},
		}
	}
	return n
}

func TestMentions(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]string{
		"http://db.shop:5432":                    "shop/db",
		"db.shop.svc.cluster.local":              "shop/db",
		`{"url":"postgres://u:p@db.shop.svc/x"}`: "shop/db",
		"db-0.db.shop.svc":                       "shop/db", // one pod of a StatefulSet
		"db.shopping":                            "",
		"mydb.shop":                              "",
		"db":                                     "",
		"unknown.shop":                           "",
	} {
		n := testNetwork()
		n.mentions(text, "pay", "x")
		got := ""
		for k := range n.uses {
			got += k
		}
		if got != want {
			t.Errorf("%q: found %q, want %q", text, got, want)
		}
	}
	n := testNetwork()
	if n.mentions("db.shop", "shop", "x"); len(n.uses) != 0 {
		t.Error("use inside a namespace needs no exception")
	}
}

func TestNetworkPlan(t *testing.T) {
	t.Parallel()
	ws := []Workload{{Namespace: "pay", Name: "a"}, {Namespace: "shop", Name: "b"}, {Namespace: "shop", Name: "c"}}
	n := testNetwork()
	n.use("shop", "web", "pay", "mentioned")
	n.use("shop", "web", "", "public")
	n.use("shop", "db", "pay", "mentioned")
	n.use("shop", "gone", "", "public")
	rs, ps := networkFor(ws, Choices{Network: NetworkSeparate}, n)
	if len(rs) != 2 || !rs[1].Separate || !rs[1].Cloud || len(rs[1].Open) != 2 {
		t.Fatalf("%+v", rs)
	}
	if db, web := rs[1].Open[0], rs[1].Open[1]; strings.Join(db.From, ",") != "pay" || len(web.From) != 0 || web.Why != "public" {
		t.Errorf("db: %+v, web: %+v", db, web)
	}
	var names []string
	for _, p := range ps {
		names = append(names, p.GetNamespace()+"/"+p.GetName())
	}
	// The limit must come after its exceptions.
	want := "pay/diamondkube-no-cloud-credentials pay/diamondkube-same-namespace-only shop/diamondkube-no-cloud-credentials shop/diamondkube-open-db shop/diamondkube-open-web shop/diamondkube-same-namespace-only"
	if got := strings.Join(names, " "); got != want {
		t.Errorf("policies: %s", got)
	}

	if _, ps := networkFor(ws, Choices{Network: NetworkCloud}, n); len(ps) != 2 {
		t.Errorf("cloud only: %d policies", len(ps))
	}
	if rs, ps := networkFor(ws, Choices{Network: NetworkOff}, n); len(rs)+len(ps) != 0 {
		t.Error("off must do nothing")
	}
}

// Policies add up, so ours must never touch a namespace that has rules of its own.
func TestNetworkHoldsBack(t *testing.T) {
	t.Parallel()
	ws := []Workload{{Namespace: "pay"}, {Namespace: "shop"}}
	check := func(name string, ch Choices, edit func(*Network), separate, cloud bool) {
		n := testNetwork()
		edit(n)
		ch.Network = NetworkSeparate
		rs, _ := networkFor(ws, ch, n)
		if !rs[0].Separate || rs[1].Separate != separate || rs[1].Cloud != cloud {
			t.Errorf("%s: %+v", name, rs)
		}
		if (rs[1].SeparateWhy == "") != separate || (rs[1].CloudWhy == "") != cloud {
			t.Errorf("%s: missing reason: %+v", name, rs[1])
		}
	}
	check("own rules", Choices{}, func(n *Network) { n.foreign["shop"] = "x" }, false, false)
	check("metrics", Choices{}, func(n *Network) { n.shared["shop"] = "x" }, false, true)
	check("cloud account", Choices{}, func(n *Network) { n.cloud["shop"] = "x" }, true, false)
	check("report only", Choices{AuditNamespaces: []string{"shop"}}, func(*Network) {}, false, false)

	n := testNetwork()
	n.foreign[""] = "x"
	if _, ps := networkFor(ws, Choices{Network: NetworkSeparate}, n); len(ps) != 0 {
		t.Error("cluster-wide rules must hold back everywhere")
	}
}

func TestRegistryStaysOpenToKyverno(t *testing.T) {
	t.Parallel()
	n := testNetwork()
	api := n.services["shop/api"]
	api.Spec.ClusterIP = "10.43.0.50"
	n.services["shop/api"] = api
	n.registries([]string{"10.43.0.50:5000/a/", "db.shop.svc.cluster.local:5000/a/", "ghcr.io/shop/"}, "kyverno", "x")
	for k, want := range map[string]int{"shop/api": 1, "shop/db": 1, "shop/web": 0, "pay/api": 0} {
		if got := n.uses[k]; len(got) != want || (want == 1 && got[0].from != "kyverno") {
			t.Errorf("%s: %+v", k, got)
		}
	}
}
