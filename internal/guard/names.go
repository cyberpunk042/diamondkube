package guard

import (
	"cmp"
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

// Where do pods look up names? Usually at a service with pods of its own, such as CoreDNS, and n.dns has
// those. This file finds the rest:
//
//   - The kubelet on each node tells pods where to ask. That can be an address that no service has: a cache on
//     the node, or on Google the address where the cloud also hands out credentials.
//   - The cluster's own service can lead to servers outside it.
//   - An app can name servers of its own, in dnsConfig.
//   - An app can ask whatever its node asks, with dnsPolicy: Default. Kubernetes doesn't show what that is.

// serversNote keeps what the kubelets said on our own rules. An account that may only read, such as the
// watcher's, can't ask them: that takes a permission which also lets it run commands in pods.
const serversNote = "diamondkube.io/name-servers"

const maxKubelets = 50 // that we ask. They rarely differ, and only between groups of nodes

// nameFacts finds the name servers that aren't pods behind a service.
func (c *Cluster) nameFacts(ctx context.Context, n *Network, ws []Workload, pods []corev1.Pod, noted []string) error {
	l, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	for _, x := range l.Items {
		for _, a := range x.Status.Addresses {
			n.nodeIPs[a.Address] = true
		}
	}
	told := c.kubelets(ctx, l.Items)
	if told == nil {
		told = noted
	} else {
		n.toldByNodes = told
	}
	for _, p := range pods {
		if p.Labels["k8s-app"] == "node-local-dns" {
			told = append(told, cacheAddresses(p)...)
		}
	}

	known := map[string]bool{} // answered by pods that our rules can name
	for _, s := range n.services {
		if !looksUpNames(s) {
			continue
		}
		if len(s.Spec.Selector) > 0 {
			known[s.Spec.ClusterIP] = true
			continue
		}
		if s.Namespace != "kube-system" && !slices.Contains(told, s.Spec.ClusterIP) {
			continue
		}
		// Network rules see where a connection really goes, so the address of the service isn't enough.
		es, err := c.kube.DiscoveryV1().EndpointSlices(s.Namespace).List(ctx, metav1.ListOptions{LabelSelector: discoveryv1.LabelServiceName + "=" + s.Name})
		if err != nil {
			return err
		}
		for _, e := range es.Items {
			for _, x := range e.Endpoints {
				for _, ip := range x.Addresses {
					for _, p := range e.Ports {
						if p.Port != nil {
							n.addServer(address{ip, *p.Port})
						}
					}
				}
			}
		}
		told = append(told, s.Spec.ClusterIP)
	}
	for _, ip := range told {
		if a, err := netip.ParseAddr(ip); err == nil && !a.IsLoopback() && !known[ip] {
			n.addServer(address{a.Unmap().String(), 53})
		}
	}
	slices.SortFunc(n.servers, func(a, b address) int { return cmp.Or(cmp.Compare(a.ip, b.ip), cmp.Compare(a.port, b.port)) })

	for _, w := range ws {
		var spec corev1.PodSpec
		pod, _, _ := unstructured.NestedMap(w.Pod, "spec")
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(pod, &spec); err != nil || spec.HostNetwork {
			continue
		}
		var own []string
		if spec.DNSConfig != nil {
			own = spec.DNSConfig.Nameservers
		}
		for _, ip := range own {
			if a, err := netip.ParseAddr(ip); err == nil && !a.IsLoopback() && !known[ip] {
				x := address{a.Unmap().String(), 53}
				at := slices.IndexFunc(n.ownServers[w.Namespace], func(s ownServer) bool { return s.at == x })
				if at < 0 {
					at, n.ownServers[w.Namespace] = len(n.ownServers[w.Namespace]), append(n.ownServers[w.Namespace], ownServer{at: x})
				}
				s := &n.ownServers[w.Namespace][at]
				if !slices.Contains(s.apps, w.Name) {
					s.apps = append(s.apps, w.Name)
				}
			}
		}
		if spec.DNSPolicy == corev1.DNSDefault {
			n.asksNode[w.Namespace] = append(n.asksNode[w.Namespace], w)
		}
	}
	for _, l := range n.ownServers {
		slices.SortFunc(l, func(a, b ownServer) int { return cmp.Compare(a.at.ip, b.at.ip) })
	}
	return nil
}

// ownServer is a name server that some apps of a namespace name themselves.
type ownServer struct {
	at   address
	apps []string
}

func (n *Network) addServer(a address) {
	if !slices.Contains(n.servers, a) {
		n.servers = append(n.servers, a)
	}
}

func looksUpNames(s corev1.Service) bool {
	return s.Spec.ClusterIP != "" && slices.ContainsFunc(s.Spec.Ports, func(p corev1.ServicePort) bool { return p.Port == 53 && p.Protocol == corev1.ProtocolUDP })
}

// kubelets asks the nodes which name servers they give to pods. It's nil if none of them told us: often
// we may not ask.
func (c *Cluster) kubelets(ctx context.Context, nodes []corev1.Node) []string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	var out []string
	slots := make(chan struct{}, 10)
	for _, x := range nodes[:min(len(nodes), maxKubelets)] {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			b, err := c.kube.CoreV1().RESTClient().Get().AbsPath("/api/v1/nodes", x.Name, "proxy", "configz").DoRaw(ctx)
			var said struct {
				Config struct {
					ClusterDNS []string `json:"clusterDNS"`
				} `json:"kubeletconfig"`
			}
			if err != nil || json.Unmarshal(b, &said) != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			out = append(out, said.Config.ClusterDNS...)
		})
	}
	wg.Wait()
	slices.Sort(out)
	return slices.Compact(out)
}

// cacheAddresses reads where the DNS cache on each node listens, from how it was started.
func cacheAddresses(p corev1.Pod) (out []string) {
	for _, ct := range p.Spec.Containers {
		args := slices.Concat(ct.Command, ct.Args)
		for i, a := range args {
			name, value, ok := strings.Cut(strings.TrimLeft(a, "-"), "=")
			if !strings.HasPrefix(a, "-") || name != "localip" {
				continue
			}
			if !ok && i+1 < len(args) {
				value = args[i+1]
			}
			out = append(out, strings.Split(value, ",")...)
		}
	}
	return out
}

// noteServers writes on a rule what the kubelets said, for those who can't ask them.
func (n *Network) noteServers(o *unstructured.Unstructured) *unstructured.Unstructured {
	if len(n.toldByNodes) > 0 {
		o.SetAnnotations(map[string]string{serversNote: strings.Join(n.toldByNodes, ",")})
	}
	return o
}

// findsNames tells whether we know where this cluster looks up names.
func (n *Network) findsNames() bool { return len(n.dns)+len(n.servers) > 0 }

// serversFor are the name servers that a namespace may ask, besides the cluster's own pods.
func (n *Network) serversFor(ns string) []address {
	out := slices.Clone(n.servers)
	for _, s := range n.ownServers[ns] {
		if !slices.Contains(out, s.at) {
			out = append(out, s.at)
		}
	}
	return out
}

// toServers opens name servers by their address.
func toServers(l []address) (rules []any) {
	for _, a := range l {
		rules = append(rules, map[string]any{"to": []any{block(a.cidr())}, "ports": askPorts(a.port)})
	}
	return rules
}

// askPorts are both ways to ask a name server. Long answers come over TCP.
func askPorts(p int32) []any { return []any{port(int64(p), "UDP"), port(int64(p), "TCP")} }

// byNode tells whether an address belongs to a node. Cilium doesn't take those for addresses.
func (n *Network) byNode(a address) bool {
	ip, err := netip.ParseAddr(a.ip)
	return n.nodeIPs[a.ip] || err == nil && ip.IsLinkLocalUnicast() && a.ip != cloudAddress
}

// serversOnCilium opens the name servers that run on nodes.
func (n *Network) serversOnCilium(l []address) (rules []any) {
	for _, a := range l {
		if n.byNode(a) {
			rules = append(rules, toNodes([]any{ciliumPort(a.port, "UDP"), ciliumPort(a.port, "TCP")}))
		}
	}
	return rules
}

// asksCloud tells whether names are looked up at the address where the cloud hands out credentials, as on Google.
// Credentials come from another port.
func (n *Network) asksCloud(ns string) bool {
	return slices.Contains(n.serversFor(ns), address{cloudAddress, 53})
}

// nameExits says in words which name servers a namespace may ask.
func (n *Network) nameExits(ns string) []Exit {
	why := "Every connection starts with one. Only the cluster's own service is allowed."
	if len(n.servers) > 0 {
		var l []string
		for _, a := range n.servers {
			if !slices.Contains(l, a.ip) {
				l = append(l, a.ip)
			}
		}
		why = "Every connection starts with one. Only the servers that your cluster uses are allowed: " + strings.Join(l, ", ") + "."
		if len(n.dns) > 0 {
			why = "Every connection starts with one. Only the cluster's own service is allowed, and the servers that your nodes name: " + strings.Join(l, ", ") + "."
		}
	}
	out := []Exit{{"Name lookups", why}}
	for _, s := range n.ownServers[ns] {
		if !slices.Contains(n.servers, s.at) {
			out = append(out, Exit{"The name server " + s.at.ip, "The settings of " + few3(s.apps) + " name it."})
		}
	}
	return out
}

// blind names the apps that ask their node's name servers. We can't see which those are, so they're cut off
// until a person allows one, such as 10.0.0.2:53.
func (n *Network) blind(ns string, sites map[string][]string) (out []string) {
	named := func(l []string) bool {
		return slices.ContainsFunc(l, func(s string) bool { _, p, ok := siteAddress(s); return ok && p == 53 })
	}
	for _, w := range n.asksNode[ns] {
		if !named(sites[ns]) && !named(sites[w.id()]) {
			out = append(out, w.Name)
		}
	}
	return out
}
