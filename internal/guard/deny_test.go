package guard

import (
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func service(ns, name string, ports ...corev1.ServicePort) corev1.Service {
	return corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Spec: corev1.ServiceSpec{ClusterIP: "10.0.0.10", Selector: map[string]string{"app": name}, Ports: ports}}
}

func denyNetwork() *Network {
	n := newNetwork()
	n.services["kube-system/kube-dns"] = service("kube-system", "kube-dns", corev1.ServicePort{Port: 53, Protocol: "UDP", TargetPort: intstr.FromInt32(53)})
	n.services["payments/api"] = service("payments", "api", corev1.ServicePort{Port: 80, Protocol: "TCP", TargetPort: intstr.FromInt32(8080)})
	n.dns = []string{"kube-system/kube-dns"}
	n.api = []address{{"10.0.0.1", 443}, {"192.0.2.2", 6443}}
	n.spaces = []string{"default", "ingress-nginx", "kube-system", "kyverno", "payments", "web"}
	n.future = true
	return n
}

func TestDenyByDefault(t *testing.T) {
	t.Parallel()
	n := denyNetwork()
	n.use("payments", "api", "web", "web mentions it.")
	n.wide["tools"] = "it does everything"
	n.sites("STRIPE=https://api.stripe.com/v1 http://api.payments.svc.cluster.local http://api.payments", "web")
	ws := []Workload{{Namespace: "web", Name: "web"}, {Namespace: "tools", Name: "tools"}}
	ch := Choices{Network: NetworkDeny, Outside: []string{"payments"}}
	rs, ps := networkFor(ws, ch, n)

	var names []string
	by := map[string]NamespaceNetwork{}
	for _, r := range rs {
		names = append(names, r.Namespace)
		by[r.Namespace] = r
	}
	if !slices.Equal(names, []string{"default", "ingress-nginx", "payments", "tools", "web"}) {
		t.Errorf("the cluster's own namespaces must stay out of it: %v", names)
	}
	if !by["web"].Deny || !by["web"].Separate || by["web"].Outside || !by["payments"].Outside || !slices.Equal(by["web"].Sites, []string{"api.stripe.com"}) {
		t.Errorf("%+v", by)
	}
	if by["tools"].Deny || !by["tools"].Separate {
		t.Errorf("a tool for the whole cluster must keep its way out: %+v", by["tools"])
	}
	specs := map[string][]networkingv1.NetworkPolicy{}
	for _, o := range ps {
		if clusterSpace(o.GetNamespace()) {
			t.Errorf("%s got a rule", o.GetNamespace())
		}
		var p networkingv1.NetworkPolicy
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, &p); err != nil {
			t.Fatal(err)
		}
		specs[p.Namespace] = append(specs[p.Namespace], p)
	}
	if in, out := denied(specs["web"]); !in || !out {
		t.Errorf("web isn't closed: %v %v", in, out)
	}
	for _, o := range ps {
		spec := o.Object["spec"].(map[string]any)
		if o.GetName() == denyPolicy && (spec["egress"] != nil || spec["ingress"] != nil) {
			t.Error("deny-all must allow nothing at all")
		}
	}
	for ns, want := range map[string]bool{"web": false, "payments": true} {
		for _, p := range specs[ns] {
			if p.Name == outPolicy && letsEverythingOut(p) != want {
				t.Errorf("%s: open to the outside should be %v", ns, want)
			}
			for _, e := range p.Spec.Egress {
				for _, to := range e.To {
					if to.IPBlock != nil && reaches(*to.IPBlock, cloudAddress) {
						t.Errorf("%s can reach the cloud's credentials", ns)
					}
				}
			}
		}
	}

	// Without name lookups, or with a mesh, closing would cut everything off.
	n.dns = nil
	if rs, _ := networkFor(ws, ch, n); rs[0].Deny || !strings.Contains(rs[0].DenyWhy, "names") {
		t.Errorf("%+v", rs[0])
	}
	n = denyNetwork()
	n.mesh = "a mesh"
	n.shared[""] = n.mesh
	if rs, _ := networkFor(ws, ch, n); rs[0].Deny || rs[0].Separate {
		t.Errorf("%+v", rs[0])
	}
}

func TestLetsOut(t *testing.T) {
	t.Parallel()
	out := []networkingv1.PolicyType{networkingv1.PolicyTypeEgress}
	same := networkingv1.NetworkPolicyPeer{PodSelector: &metav1.LabelSelector{}}
	other := networkingv1.NetworkPolicyPeer{NamespaceSelector: &metav1.LabelSelector{}}
	for want, spec := range map[bool]networkingv1.NetworkPolicySpec{
		false: {PolicyTypes: out, Egress: []networkingv1.NetworkPolicyEgressRule{{To: []networkingv1.NetworkPolicyPeer{same}}}},
		true:  {PolicyTypes: out, Egress: []networkingv1.NetworkPolicyEgressRule{{To: []networkingv1.NetworkPolicyPeer{same, other}}}},
	} {
		if letsOut(networkingv1.NetworkPolicy{Spec: spec}) != want {
			t.Errorf("want %v for %+v", want, spec)
		}
	}
}

// The attack from Traefik's namespace connects to our test pod, and it should. That's not a hole.
func TestKnowsWhoServesEveryApp(t *testing.T) {
	t.Parallel()
	every, one := metav1.LabelSelector{}, metav1.LabelSelector{MatchLabels: map[string]string{"a": "b"}}
	for i, x := range []struct {
		to   networkingv1.NetworkPolicyPeer
		want bool
	}{
		{networkingv1.NetworkPolicyPeer{NamespaceSelector: &every}, true},
		{networkingv1.NetworkPolicyPeer{NamespaceSelector: &one}, false},
		{networkingv1.NetworkPolicyPeer{NamespaceSelector: &every, PodSelector: &one}, false},
		{networkingv1.NetworkPolicyPeer{PodSelector: &every}, false},
	} {
		p := networkingv1.NetworkPolicy{Spec: networkingv1.NetworkPolicySpec{Egress: []networkingv1.NetworkPolicyEgressRule{{To: []networkingv1.NetworkPolicyPeer{x.to}}}}}
		if got := reachesEveryApp(p); got != x.want {
			t.Errorf("%d: %v", i, got)
		}
		p.Spec.Egress[0].Ports = []networkingv1.NetworkPolicyPort{{}}
		if reachesEveryApp(p) {
			t.Errorf("%d: only on one port, so the attack still says something", i)
		}
	}
}
