package guard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

// asksOf is an app with this in the spec of its pods.
func asksOf(ns, name string, spec map[string]any) Workload {
	return Workload{Namespace: ns, Kind: "Deployment", Name: name, Selector: map[string]string{"app": name}, Labels: map[string]string{"app": name},
		Pod: map[string]any{"spec": spec}}
}

// namesOf reads the name servers of a cluster that answers with these objects. kubelet is what its node says,
// or "" if it refuses.
func namesOf(t *testing.T, n *Network, ws []Workload, pods []corev1.Pod, kubelet string, noted []string, slices ...discoveryv1.EndpointSlice) {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/configz"):
			if kubelet == "" {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			_, _ = w.Write([]byte(`{"kubeletconfig":{"clusterDNS":["` + kubelet + `"]}}`))
		case strings.HasSuffix(r.URL.Path, "/nodes"):
			_ = json.NewEncoder(w).Encode(corev1.NodeList{Items: []corev1.Node{{ObjectMeta: metav1.ObjectMeta{Name: "one"},
				Status: corev1.NodeStatus{Addresses: []corev1.NodeAddress{{Type: corev1.NodeInternalIP, Address: "192.0.2.1"}}}}}})
		default:
			_ = json.NewEncoder(w).Encode(discoveryv1.EndpointSliceList{Items: slices})
		}
	}))
	defer s.Close()
	kube, err := kubernetes.NewForConfig(&rest.Config{Host: s.URL})
	if err != nil {
		t.Fatal(err)
	}
	if err := (&Cluster{kube: kube}).nameFacts(t.Context(), n, ws, pods, noted); err != nil {
		t.Fatal(err)
	}
}

// opensNames tells whether a rule allows this address for name lookups, over both protocols.
func opensNames(o *unstructured.Unstructured, cidr string, at int64) bool {
	eg, _, _ := unstructured.NestedSlice(o.Object, "spec", "egress")
	return slices.ContainsFunc(eg, func(r any) bool {
		return same(r, map[string]any{"to": []any{block(cidr)}, "ports": []any{port(at, "UDP"), port(at, "TCP")}})
	})
}

func TestNameServers(t *testing.T) {
	t.Parallel()
	port53, port5353 := int32(53), int32(5353)
	cache := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"k8s-app": "node-local-dns"}},
		Spec: corev1.PodSpec{Containers: []corev1.Container{{Args: []string{"-localip", "169.254.25.10,10.0.0.10", "-conf", "/etc/Corefile"}}}}}
	for name, x := range map[string]struct {
		kubelet string
		noted   []string
		pods    []corev1.Pod
		change  func(*Network)
		slices  []discoveryv1.EndpointSlice
		want    []address
	}{
		"the usual service":              {kubelet: "10.0.0.10"},
		"the node may not be asked":      {},
		"Google's Cloud DNS":             {kubelet: cloudAddress, want: []address{{cloudAddress, 53}}},
		"as noted by who could ask":      {noted: []string{cloudAddress}, want: []address{{cloudAddress, 53}}},
		"what the node says counts more": {kubelet: "10.0.0.10", noted: []string{cloudAddress}},
		"a cache at another address":     {pods: []corev1.Pod{cache}, want: []address{{"169.254.25.10", 53}}},
		"no service at all": {kubelet: "10.0.0.53", change: func(n *Network) { delete(n.services, "kube-system/kube-dns") },
			want: []address{{"10.0.0.53", 53}}},
		"a service that leads outside": {change: func(n *Network) {
			s := n.services["kube-system/kube-dns"]
			s.Spec.Selector = nil
			n.services["kube-system/kube-dns"] = s
		}, slices: []discoveryv1.EndpointSlice{{Endpoints: []discoveryv1.Endpoint{{Addresses: []string{"198.51.100.7"}}}, Ports: []discoveryv1.EndpointPort{{Port: &port5353}, {Port: &port53}}}},
			want: []address{{"10.0.0.10", 53}, {"198.51.100.7", 53}, {"198.51.100.7", 5353}}},
	} {
		n := denyNetwork()
		if x.change != nil {
			x.change(n)
		}
		namesOf(t, n, nil, x.pods, x.kubelet, x.noted, x.slices...)
		if !slices.Equal(n.servers, x.want) {
			t.Errorf("%s: %v, want %v", name, n.servers, x.want)
		}
		_, o := n.exits("web", false, false)
		for _, a := range x.want {
			if !opensNames(o, a.cidr(), int64(a.port)) {
				t.Errorf("%s: %v isn't open in %v", name, a, o.Object["spec"])
			}
		}
		if got := o.GetAnnotations()[serversNote]; got != x.kubelet {
			t.Errorf("%s: it notes %q", name, got)
		}
	}
}

// An app may bring its own name servers. Only its namespace gets a way there.
func TestOwnNameServers(t *testing.T) {
	t.Parallel()
	ws := []Workload{
		asksOf("web", "shop", map[string]any{"dnsPolicy": "None", "dnsConfig": map[string]any{"nameservers": []any{"10.20.0.2", "10.0.0.10", "192.0.2.1"}}}),
		asksOf("web", "cart", map[string]any{"dnsConfig": map[string]any{"nameservers": []any{"10.20.0.2"}}}),
		asksOf("web", "legacy", map[string]any{"dnsPolicy": "Default"}),
		asksOf("payments", "api", map[string]any{"dnsPolicy": "ClusterFirst"}),
		asksOf("payments", "agent", map[string]any{"dnsPolicy": "Default", "hostNetwork": true}),
	}
	n := denyNetwork()
	namesOf(t, n, ws, nil, "", nil)
	rs, ps := networkFor(ws, Choices{Network: NetworkDeny}, n)
	by := map[string]*unstructured.Unstructured{}
	for _, o := range ps {
		by[o.GetNamespace()+"/"+o.GetName()] = o
	}
	if !opensNames(by["web/"+outPolicy], "10.20.0.2/32", 53) || opensNames(by["payments/"+outPolicy], "10.20.0.2/32", 53) {
		t.Error("only web asks that server")
	}
	for _, r := range rs {
		said := slices.ContainsFunc(r.Exits, func(e Exit) bool {
			return e.To == "The name server 10.20.0.2" && strings.Contains(e.Why, "shop") && strings.Contains(e.Why, "cart")
		})
		if said != (r.Namespace == "web") || slices.Contains(r.Blind, "legacy") != (r.Namespace == "web") || slices.Contains(r.Blind, "agent") {
			t.Errorf("%s: exits %v, blind %v", r.Namespace, r.Exits, r.Blind)
		}
	}

	// Once a person names the node's server, nothing is left to ask, and UDP is open too.
	rs, ps = networkFor(ws, Choices{Network: NetworkDeny, Sites: map[string][]string{"web/Deployment/legacy": {"10.30.0.2:53"}}}, n)
	if i := slices.IndexFunc(rs, func(r NamespaceNetwork) bool { return r.Namespace == "web" }); len(rs[i].Blind) > 0 {
		t.Error(rs[i].Blind)
	}
	if !slices.ContainsFunc(ps, func(o *unstructured.Unstructured) bool { return opensNames(o, "10.30.0.2/32", 53) }) {
		t.Error("the server that a person allowed isn't open over UDP and TCP")
	}

	// Cilium doesn't take a node's address for an address, and learns websites from the servers that apps ask.
	if l := n.serversOnCilium(n.serversFor("web")); len(l) != 1 || !same(l[0], toNodes([]any{ciliumPort(53, "UDP"), ciliumPort(53, "TCP")})) {
		t.Error("192.0.2.1 is a node", l)
	}
	n.cilium = &cilium{}
	if n.noNames("web") == "" || n.noNames("payments") != "" {
		t.Error("only web asks a node, where Cilium can't read the answers")
	}
	if b, _ := json.Marshal(n.toSites("web", []string{"example.com"})); !strings.Contains(string(b), `"toCIDR":["10.20.0.2/32"]`) {
		t.Error(string(b))
	}
}

// On Google, names are looked up at the address that also hands out credentials. Only the credentials close.
func TestNamesAtTheCloudsAddress(t *testing.T) {
	t.Parallel()
	ws := []Workload{asksOf("web", "shop", map[string]any{})}
	n := denyNetwork()
	namesOf(t, n, ws, nil, cloudAddress, nil)
	_, ps := networkFor(ws, Choices{Network: NetworkCloud}, n)
	if len(ps) == 0 || !opensNames(ps[0], cloudAddress+"/32", 53) {
		t.Error(ps)
	}
	if b, _ := json.Marshal(refuseCloud("web", n.asksCloud("web"))); !strings.Contains(string(b), `"port":"80"`) {
		t.Error(string(b))
	}
	if b, _ := json.Marshal(refuseCloud("web", false)); strings.Contains(string(b), "toPorts") {
		t.Error("everything there should close", string(b))
	}
	if validSite(cloudAddress+":53") != nil || validSite(cloudAddress+":80") == nil || validSite("169.254.0.0/16:53") == nil {
		t.Error("only name lookups may go there")
	}
}
