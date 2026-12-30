package guard

import (
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func shopFacts() ([]Workload, *Network) {
	ap := func(ns, name string, env ...any) Workload {
		l := map[string]string{"app": name}
		return Workload{Namespace: ns, Kind: "Deployment", Name: name, Selector: l, Labels: l,
			Pod: map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": name, "image": "x/db", "env": env}}}}}
	}
	val := func(v string) any { return map[string]any{"name": "TO", "value": v} }
	set := map[string]any{"name": "S", "valueFrom": map[string]any{"configMapKeyRef": map[string]any{"name": "settings", "key": "k"}}}
	ws := []Workload{
		ap("a", "web", val("http://api.b:8080")), ap("a", "db"), ap("a", "worker", val("db")), ap("a", "quiet"), ap("a", "reader", set),
		ap("a", "old", val("tcp://$(CACHE_MAIN_SERVICE_HOST)")), ap("a", "cache-main"), ap("b", "api"), ap("b", "admin"),
	}
	n := newNetwork()
	n.dns = []string{"kube-system/dns"}
	for _, x := range []struct {
		ns, name string
		port     int32
	}{{"a", "web", 80}, {"a", "db", 5432}, {"a", "cache-main", 6379}, {"b", "api", 8080}} {
		n.services[x.ns+"/"+x.name] = corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: x.ns, Name: x.name},
			Spec: corev1.ServiceSpec{Selector: map[string]string{"app": x.name}, Ports: []corev1.ServicePort{{Port: x.port, TargetPort: intstr.FromInt32(x.port), Protocol: "TCP"}}}}
	}
	n.services["kube-system/dns"] = corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "kube-system", Name: "dns"}, Spec: corev1.ServiceSpec{Selector: map[string]string{"k": "dns"}, Ports: []corev1.ServicePort{{Port: 53, Protocol: "UDP"}}}}
	n.use("a", "web", "", "It's open outside the cluster.")
	n.use("b", "api", "a", "web in a mentions it.")
	n.findCallers(ws, []corev1.ConfigMap{{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "settings"}, Data: map[string]string{"k": "postgres://db:5432/x"}}})
	return ws, n
}

func TestFindCallers(t *testing.T) {
	t.Parallel()
	_, n := shopFacts()
	for k, want := range map[string][]string{
		"a/db":         {"a/Deployment/reader", "a/Deployment/worker"}, // not itself, nor everyone whose image is called db
		"a/cache-main": {"a/Deployment/old"},
		"b/api":        {"a/Deployment/web"},
		"a/web":        nil,
	} {
		var got []string
		for id := range n.callers[k] {
			got = append(got, id)
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Errorf("%s: %v, not %v", k, got, want)
		}
	}
}

func TestAppByApp(t *testing.T) {
	t.Parallel()
	ws, n := shopFacts()
	c := Choices{Network: NetworkApp, Links: []Link{{From: "a/Deployment/quiet", To: "b/Deployment/admin", Port: 9000, Seen: true}}}
	out, ps := networkFor(ws, c, n)
	var ordinary []networkingv1.NetworkPolicy
	for _, o := range ps {
		var p networkingv1.NetworkPolicy
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, &p); err != nil {
			t.Fatal(err)
		}
		ordinary = append(ordinary, p)
		if how := broad(p, func(ns string) bool { return ns == "a" || ns == "b" }); how != "" {
			t.Errorf("%s/%s is too broad: %s", p.Namespace, p.Name, how)
		}
	}
	for _, r := range out {
		if len(r.Apps) == 0 || r.AppsWhy != "" || !r.Deny || !r.Separate {
			t.Errorf("%+v", r)
		}
	}
	find := func(ns, name string) *networkingv1.NetworkPolicy {
		i := slices.IndexFunc(ordinary, func(p networkingv1.NetworkPolicy) bool {
			return p.Namespace == ns && p.Name == appPrefix+"deployment-"+name
		})
		if i < 0 {
			t.Fatal("no rule for", name)
		}
		return &ordinary[i]
	}
	callers := func(ns, name string) (who []string) {
		for _, r := range find(ns, name).Spec.Ingress {
			for _, f := range r.From {
				if a := f.PodSelector.MatchLabels["app"]; a != name {
					who = append(who, a)
				}
			}
		}
		return who
	}
	if got := callers("a", "db"); !slices.Equal(got, []string{"reader", "worker"}) {
		t.Error("db:", got)
	}
	if got := callers("b", "api"); !slices.Equal(got, []string{"web"}) {
		t.Error("api:", got)
	}
	if got := callers("b", "admin"); !slices.Equal(got, []string{"quiet"}) {
		t.Error("admin:", got)
	}
	if got := callers("a", "quiet"); got != nil {
		t.Error("quiet:", got)
	}
	// What a visitor needs stays open, and a whole namespace never is.
	names := []string{}
	for _, p := range ordinary {
		names = append(names, p.Namespace+"/"+p.Name)
	}
	if !slices.Contains(names, "a/"+openPrefix+"web") || slices.Contains(names, "b/"+openPrefix+"api") || slices.Contains(names, "a/"+separatePolicy) {
		t.Error(names)
	}

	// An address outside opens for one app only, and a website's name only counts with Cilium.
	c.Sites = map[string][]string{"a/Deployment/web": {"203.0.113.0/24:8443", "api.example.com"}, "a/Deployment/db": {"api.example.com"}}
	n.appTalks["a/Deployment/web"], n.talks["a"] = "x", "x"
	n.api = []address{{"10.0.0.1", 6443}}
	count := func(ps []*unstructured.Unstructured, kind, text string) (names []string) {
		for _, o := range ps {
			if b, _ := o.MarshalJSON(); o.GetKind() == kind && strings.Contains(string(b), text) {
				names = append(names, o.GetNamespace()+"/"+strings.TrimPrefix(o.GetName(), policyPrefix))
			}
		}
		slices.Sort(names)
		return names
	}
	_, ps = networkFor(ws, c, n)
	if got := count(ps, "NetworkPolicy", "203.0.113.0/24"); !slices.Equal(got, []string{"a/app-deployment-web"}) {
		t.Error("the address:", got)
	}
	if got := count(ps, "NetworkPolicy", "10.0.0.1"); !slices.Equal(got, []string{"a/app-deployment-web"}) {
		t.Error("Kubernetes:", got)
	}
	if got := count(ps, "CiliumNetworkPolicy", ""); got != nil {
		t.Error("without Cilium:", got)
	}
	n.cilium = &cilium{}
	_, ps = networkFor(ws, c, n)
	if got := count(ps, "CiliumNetworkPolicy", "api.example.com"); !slices.Equal(got, []string{"a/app-deployment-db", "a/app-deployment-web"}) {
		t.Error("the website:", got)
	}
	if got := count(ps, "CiliumNetworkPolicy", "kube-apiserver"); !slices.Equal(got, []string{"a/app-deployment-web"}) {
		t.Error("Kubernetes with Cilium:", got)
	}
	n.cilium = nil

	// A pod without labels can't be named, so its namespace keeps one rule together.
	ws[8].Selector = nil
	out, _ = networkFor(ws, c, n)
	for _, r := range out {
		if (r.Namespace == "b") != (r.AppsWhy != "") {
			t.Errorf("%+v", r)
		}
	}
	for _, l := range []Link{{}, {From: "a/Deployment/x", To: "a/Deployment/x", Port: 1}, {From: "a/Deployment/x", To: "a/Deployment/y"}, {From: "a/Deployment/x\n", To: "b/Deployment/y", Port: 1}} {
		if l.validate() == nil {
			t.Errorf("%+v is accepted", l)
		}
	}
}

func TestBroad(t *testing.T) {
	t.Parallel()
	apps := func(ns string) bool { return ns == "a" || ns == "b" }
	for _, x := range []struct{ spec, want string }{
		{`{"ingress":[{"from":[{"podSelector":{}}]}]}`, "in"},
		{`{"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"b"}}}]}]}`, "in"},
		{`{"ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"monitoring"}}}]}]}`, ""},
		{`{"ingress":[{"from":[{"namespaceSelector":{}}]}]}`, "in"},
		{`{"ingress":[{}]}`, ""}, // for visitors. The facet says which ones these are
		{`{"egress":[{"to":[{"ipBlock":{"cidr":"0.0.0.0/0"}}]}]}`, "outside"},
		{`{"egress":[{"to":[{"ipBlock":{"cidr":"203.0.113.0/24"}}]}]}`, "out"}, // for a whole namespace
		{`{"podSelector":{"matchLabels":{"app":"x"}},"egress":[{"to":[{"ipBlock":{"cidr":"203.0.113.0/24"}}]}]}`, ""},
		{`{"egress":[{"to":[{"ipBlock":{"cidr":"10.0.0.7/32"}}]}]}`, ""},
		{`{"egress":[{}]}`, "out"},
		{`{"egress":[{"to":[{"podSelector":{"matchLabels":{"app":"x"}}}]}]}`, ""},
	} {
		o := &unstructured.Unstructured{}
		if err := o.UnmarshalJSON([]byte(`{"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","spec":` + x.spec + `}`)); err != nil {
			t.Fatal(err)
		}
		var p networkingv1.NetworkPolicy
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, &p); err != nil {
			t.Fatal(err)
		}
		if got := broad(p, apps); got != x.want {
			t.Errorf("%s: %q, not %q", x.spec, got, x.want)
		}
	}
}

func TestSockets(t *testing.T) {
	t.Parallel()
	const text = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1
   1: 0A01A8C0:D2F0 0100000A:1538 01 00000000:00000000 02:00000A1B 00000000     0        0 2 2
  sl  local_address                         remote_address                        st
   0: 0000000000000000FFFF00000A01A8C0:1F90 0000000000000000FFFF00000200000A:C001 06 0 0
   1: broken line here xx`
	var got []string
	for _, s := range sockets(text) {
		x := s.local.String() + " " + s.remote.String()
		if s.listens {
			x += " listens"
		}
		got = append(got, x)
	}
	if want := "0.0.0.0:8080 0.0.0.0:0 listens|192.168.1.10:54000 10.0.0.1:5432|192.168.1.10:8080 10.0.0.2:49153"; strings.Join(got, "|") != want {
		t.Errorf("%q", got)
	}
}
