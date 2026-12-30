package guard

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func ciliumNetwork() *Network {
	n := denyNetwork()
	n.cilium = &cilium{wide: true}
	dns := n.services["kube-system/kube-dns"]
	dns.Spec.Ports = append(dns.Spec.Ports, corev1.ServicePort{Port: 9153, Protocol: "TCP", TargetPort: intstr.FromInt32(9153)})
	n.services["kube-system/kube-dns"] = dns
	n.services["agents/collector"] = service("agents", "collector", corev1.ServicePort{Port: 80, Protocol: "TCP", TargetPort: intstr.FromString("in")})
	n.onNode["agents/collector"] = true
	n.portNames["agents/collector"] = map[string]int32{"in": 4317}
	n.talks["web"] = "web has permission to use Kubernetes."
	return n
}

func ciliumPlan(t *testing.T, n *Network, c Choices) (*Plan, map[string]string) {
	t.Helper()
	c.Profile, c.Strictness = Production, Enforce
	p, err := BuildPlan([]Workload{toolApp("web", "web", "shop/web:1"), toolApp("payments", "api", "shop/api:1")}, c, Facts{Network: n})
	if err != nil {
		t.Fatal(err)
	}
	specs := map[string]string{}
	for _, o := range p.policies {
		b, _ := json.Marshal(o.Object["spec"])
		specs[key(o)] = string(b)
	}
	return p, specs
}

func TestCiliumDeny(t *testing.T) {
	t.Parallel()
	n := ciliumNetwork()
	n.use("agents", "collector", "web", "web mentions it.")
	p, specs := ciliumPlan(t, n, Choices{Network: NetworkDeny, Sites: map[string][]string{"web": {"db.example.com:5432", "api.example.com", "api.example.com", "*.example.org"}, "payments": {}}})

	reach := specs["CiliumNetworkPolicy/web/"+reachPolicy]
	for _, want := range []string{`"enableDefaultDeny":{"egress":false,"ingress":false}`, `{"toEntities":["kube-apiserver"],"toPorts":[{"ports":[{"port":"443","protocol":"TCP"},{"port":"6443","protocol":"TCP"}]}]}`,
		`{"toEntities":["host","remote-node"],"toPorts":[{"ports":[{"port":"4317","protocol":"TCP"}]}]}`} {
		if !strings.Contains(reach, want) {
			t.Errorf("%s isn't in %s", want, reach)
		}
	}
	if s := specs["CiliumNetworkPolicy/payments/"+reachPolicy]; s != "" {
		t.Errorf("payments doesn't use Kubernetes: %s", s)
	}
	if s := specs["NetworkPolicy/web/"+outPolicy]; s == "" || strings.Contains(s, "0.0.0.0/0") {
		t.Errorf("an app on a node must not open every address: %s", s)
	}
	sites := specs["CiliumNetworkPolicy/web/"+sitesPolicy]
	for _, want := range []string{`{"matchName":"api.example.com"}],"toPorts":[{"ports":[{"port":"443"`, `{"matchName":"db.example.com"}],"toPorts":[{"ports":[{"port":"5432"`, `{"matchPattern":"*.example.org"}`, `"dns":[{"matchPattern":"*"}]`} {
		if !strings.Contains(sites, want) {
			t.Errorf("%s isn't in %s", want, sites)
		}
	}
	if strings.Contains(sites, "9153") || strings.Count(sites, "matchName") != 2 {
		t.Errorf("only name lookups and each website once: %s", sites)
	}
	if specs["CiliumNetworkPolicy/payments/"+sitesPolicy] != "" || len(p.Choices.Sites) != 1 {
		t.Error("payments has no websites")
	}

	if p.Global != "Cilium" || !p.ByName {
		t.Fatalf("%q %q %q", p.Global, p.GlobalWhy, p.ByNameWhy)
	}
	out := specs["CiliumClusterwideNetworkPolicy//"+refuseOut]
	for ns, open := range map[string]bool{"kube-system": true, "kyverno": true, "longhorn-system": true, "vault": true, "web": false, "payments": false} {
		if strings.Contains(out, `"`+ns+`"`) != open {
			t.Errorf("%s open should be %v: %s", ns, open, out)
		}
	}
	if !strings.Contains(out, `"operator":"Exists"`) || !strings.Contains(out, `"egress":[{}]`) || strings.Contains(out, "enableDefaultDeny") {
		t.Errorf("it doesn't close what it should: %s", out)
	}
	if s := specs["CiliumClusterwideNetworkPolicy//"+newReach]; !strings.Contains(s, "kube-apiserver") || !strings.Contains(s, `"web"`) || !strings.Contains(s, `"egress":false`) {
		t.Errorf("new namespaces: %s", s)
	}

	n.useCilium(&cilium{wide: true, off: "It ignores them."})
	if p, specs := ciliumPlan(t, n, Choices{Network: NetworkDeny}); p.Global != "" || p.ByName || strings.Contains(strings.Join(slices.Collect(maps.Keys(specs)), " "), "Network") {
		t.Errorf("rules that nothing follows: %q %v", p.Global, slices.Collect(maps.Keys(specs)))
	}
	n = ciliumNetwork()
	n.useCilium(&cilium{old: "It's too old."})
	if p, _ := ciliumPlan(t, n, Choices{Network: NetworkDeny}); p.Network[0].Deny || !p.Network[0].Separate || p.Network[0].DenyWhy != "It's too old." {
		t.Errorf("%+v", p.Network[0])
	}
	n = ciliumNetwork()

	// A platform that makes its own namespaces would lose the next one.
	n.spaces = append(n.spaces, "gke-managed-system")
	if p, _ := ciliumPlan(t, n, Choices{Network: NetworkDeny}); p.Global != "" || !strings.Contains(p.GlobalWhy, "gke-managed-system") {
		t.Errorf("%q %q", p.Global, p.GlobalWhy)
	}
}

func TestCiliumCloud(t *testing.T) {
	t.Parallel()
	n := ciliumNetwork()
	_, specs := ciliumPlan(t, n, Choices{Network: NetworkCloud})
	s := specs["CiliumNetworkPolicy/web/"+cloudPolicy]
	if !strings.Contains(s, `"egressDeny":[{"toCIDR":["169.254.169.254/32","fd00:ec2::254/128"]}]`) || !strings.Contains(s, `"egress":false`) || specs["NetworkPolicy/web/"+cloudPolicy] != "" {
		t.Errorf("%v", specs)
	}
}

func TestCiliumNames(t *testing.T) {
	t.Parallel()
	n := ciliumNetwork()
	c := Choices{Profile: Production, Strictness: Enforce, Network: NetworkDeny, Sites: map[string][]string{"web": {"api.example.com"}}}
	refused := func(why string) {
		t.Helper()
		p, err := BuildPlan(nil, c, Facts{Network: n})
		if err != nil {
			t.Fatal(err)
		}
		if p.ByName || !strings.Contains(p.ByNameWhy, why) || slices.ContainsFunc(p.policies, func(o *unstructured.Unstructured) bool { return o.GetName() == sitesPolicy }) {
			t.Errorf("want %q, got %q", why, p.ByNameWhy)
		}
		v := &Review{}
		reviewApps(v, p, nil, nil, nil, nil)
		if !strings.Contains(v.Text("test"), "can't reach the websites you allowed by name") {
			t.Errorf("the check doesn't say so: %s", v.Text("test"))
		}
	}
	n.cilium.noNames = "off here"
	refused("off here")
	n.cilium.noNames, n.dnsCache = "", true
	refused("through your nodes")
	n.cilium, n.dnsCache = nil, false
	refused("needs Cilium")

	for s, ok := range map[string]bool{"api.example.com": true, "*.example.com": true, "a.example.com:8443": true, "example.com:0": false, "example.com:65536": false,
		"*": false, "*.com": false, "com": false, "https://example.com": false, "example.com/x": false, "10.0.0.1": true, "203.0.113.0/24:5432": true, "[2001:db8::1]:443": true, "2001:db8::/32": true, "0.0.0.0/0": false, "10.0.0.1:0": false, "169.254.0.0/16": false, "169.254.169.254:80": false, "::/0": false, "a*.example.com": false, "Example.com": false, "": false, "example.com:": false} {
		if (validSite(s) == nil) != ok {
			t.Errorf("%q should be valid: %v", s, ok)
		}
	}
}

func TestCiliumSettings(t *testing.T) {
	t.Parallel()
	for k, v := range map[string]string{"enable-policy": "never", "policy-audit-mode": "true", "enable-k8s-networkpolicy": "false"} {
		x := &cilium{}
		if x.settings(map[string]string{k: v}); !strings.Contains(x.off, "Cilium") {
			t.Errorf("%s: %+v", k, x)
		}
	}
	x := &cilium{}
	x.settings(map[string]string{"enable-policy": "default", "policy-audit-mode": "false", "enable-k8s-networkpolicy": "true", "enable-l7-proxy": "true"})
	if *x != (cilium{}) {
		t.Errorf("%+v", x)
	}
	x.settings(map[string]string{"enable-l7-proxy": "false", "enable-non-default-deny-policies": "false"})
	if x.off != "" || x.old == "" || x.noNames == "" {
		t.Errorf("%+v", x)
	}
	version := func(name string, props map[string]any) map[string]any {
		return map[string]any{"spec": map[string]any{"versions": []any{map[string]any{"name": name, "schema": map[string]any{"openAPIV3Schema": map[string]any{
			"properties": map[string]any{"spec": map[string]any{"properties": props}}}}}}}}
	}
	has := map[string]any{"enableDefaultDeny": map[string]any{}}
	if !canRefuseOne(version("v2", has)) || canRefuseOne(version("v2", map[string]any{})) || canRefuseOne(version("v3", has)) {
		t.Error("it misreads what Cilium's rules can say")
	}
	bad := &unstructured.Unstructured{Object: map[string]any{"status": map[string]any{"conditions": []any{map[string]any{"type": "Valid", "status": "False", "message": "no"}}}}}
	if refusedByCilium(bad) != "no" || refusedByCilium(&unstructured.Unstructured{Object: map[string]any{}}) != "" {
		t.Error("it misreads what Cilium says about a rule")
	}
}

func TestNamedPorts(t *testing.T) {
	t.Parallel()
	pod := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Labels: map[string]string{"app": "x"}},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Ports: []corev1.ContainerPort{{Name: "in", ContainerPort: 7}}}}}}
	other := pod
	other.Namespace = "b"
	if m := namedPorts(service("a", "x"), []corev1.Pod{pod}); m["in"] != 7 {
		t.Error(m)
	}
	if m := namedPorts(service("a", "x"), []corev1.Pod{other}); len(m) != 0 {
		t.Error(m)
	}
	n := ciliumNetwork()
	n.sites("a=http://plain.example.org b=https://api.example.org:8443/x c=https://api.example.org:443 d=http://collector.on-the-node:80 e=http://10.0.0.1:80 f=https://api.example.org. g=http://web", "web")
	if !slices.Equal(n.outside["web"], []string{"plain.example.org:80", "api.example.org:8443", "api.example.org"}) {
		t.Error(n.outside["web"])
	}
}
