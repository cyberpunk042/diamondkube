package play

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
)

// cloudAddress is where a cloud hands out the credentials of its machines. The pretend cluster runs in a
// pretend cloud, so something answers there.
const cloudAddress = "169.254.169.254"

// end is one side of a connection: a pod, or only an address.
type end struct {
	pod object
	ip  string
}

// connects tells whether a program in a pod gets an answer from an address.
func (c *Cluster) connects(from object, ip string, port int64) bool {
	return c.reaches(from, ip, port, "TCP")
}

// reaches tells whether a connection gets through: someone listens there, the sender's rules let it out, and the
// receiver's rules let it in.
func (c *Cluster) reaches(from object, ip string, port int64, proto string) bool {
	to, port, there := c.whoAnswers(ip, port)
	if !there {
		return false
	}
	me := end{from, text(from, "status", "podIP")}
	return c.lets("Egress", me, to, port, proto) && c.lets("Ingress", to, me, port, proto)
}

// whoAnswers finds what listens at an address. A service passes on to one of its pods.
func (c *Cluster) whoAnswers(ip string, port int64) (end, int64, bool) {
	for _, s := range c.all("/services") {
		if text(s, "spec", "clusterIP") != ip {
			continue
		}
		if place(s) == "default/kubernetes" {
			for _, n := range c.all("/nodes") {
				if _, main := words(at(n, "metadata", "labels"))["node-role.kubernetes.io/control-plane"]; main {
					return end{ip: text(list(at(n, "status", "addresses"))[0], "address")}, 6443, port == 443
				}
			}
		}
		for _, p := range list(at(s, "spec", "ports")) {
			if number(at(p, "port")) != port {
				continue
			}
			for _, pod := range c.all("/pods") {
				if inService(s, pod) && isReady(pod) {
					return end{pod, text(pod, "status", "podIP")}, portOf(at(p, "targetPort"), pod), true
				}
			}
		}
		return end{}, 0, false
	}
	for _, pod := range c.all("/pods") {
		if text(pod, "status", "podIP") == ip && at(pod, "spec", "hostNetwork") != true {
			return end{pod, ip}, port, isReady(pod) && c.listens(pod, port)
		}
	}
	a, err := netip.ParseAddr(ip)
	return end{ip: ip}, port, err == nil && (ip == cloudAddress && port == 80 || !a.IsPrivate() && !a.IsLinkLocalUnicast() && !a.IsLoopback())
}

func inService(s, pod object) bool {
	sel := at(s, "spec", "selector")
	return len(words(sel)) > 0 && text(s, "metadata", "namespace") == text(pod, "metadata", "namespace") && picks(object{"matchLabels": sel}, words(at(pod, "metadata", "labels")))
}

// portOf turns a port's name into its number.
func portOf(v any, pod object) int64 {
	name, isName := v.(string)
	if !isName {
		return number(v)
	}
	for _, ct := range list(at(pod, "spec", "containers")) {
		for _, p := range list(at(ct, "ports")) {
			if text(p, "name") == name {
				return number(at(p, "containerPort"))
			}
		}
	}
	return 0
}

// listens tells whether a program in the pod waits for connections there: its definition, a service or its own
// command says so.
func (c *Cluster) listens(pod object, port int64) bool {
	for _, ct := range list(at(pod, "spec", "containers")) {
		for _, p := range list(at(ct, "ports")) {
			if number(at(p, "containerPort")) == port {
				return true
			}
		}
		cmd := list(at(ct, "command"))
		if i := slices.Index(cmd, any("-p")); i >= 0 && i+1 < len(cmd) && cmd[i+1] == any(itoa(port)) {
			return true
		}
	}
	return slices.ContainsFunc(c.all("/services"), func(s object) bool {
		return inService(s, pod) && slices.ContainsFunc(list(at(s, "spec", "ports")), func(p any) bool { return portOf(at(p, "targetPort"), pod) == port })
	})
}

// lets applies the network policies of one side, in the way that Kubernetes defines them: a pod that no policy
// picks is open. Once one picks it, only what some policy allows gets through.
func (c *Cluster) lets(way string, mine, other end, port int64, proto string) bool {
	if mine.pod == nil || at(mine.pod, "spec", "hostNetwork") == true {
		return true // policies only cover pods with an address of their own
	}
	limited := false
	for _, p := range c.all("networking.k8s.io/networkpolicies") {
		if text(p, "metadata", "namespace") != text(mine.pod, "metadata", "namespace") || !slices.Contains(list(at(p, "spec", "policyTypes")), any(way)) ||
			!picks(at(p, "spec", "podSelector"), words(at(mine.pod, "metadata", "labels"))) {
			continue
		}
		limited = true
		side := map[string]string{"Ingress": "from", "Egress": "to"}[way]
		target := other.pod // the one whose port it is
		if way == "Ingress" {
			target = mine.pod
		}
		for _, r := range list(at(p, "spec", strings.ToLower(way))) {
			if portAllowed(list(at(r, "ports")), port, proto, target) && c.peerAllowed(list(at(r, side)), text(p, "metadata", "namespace"), other) {
				return true
			}
		}
	}
	return !limited
}

// portAllowed tells whether a list of ports in a rule has this one. No list means every port.
func portAllowed(l []any, port int64, proto string, pod object) bool {
	return len(l) == 0 || slices.ContainsFunc(l, func(p any) bool {
		if cmp.Or(text(p, "protocol"), "TCP") != proto {
			return false
		}
		if at(p, "port") == nil {
			return true
		}
		first := portOf(at(p, "port"), pod)
		return port == first || number(at(p, "endPort")) >= port && port > first
	})
}

// peerAllowed tells whether a rule's list of who or where fits the other side. No list means everyone.
func (c *Cluster) peerAllowed(l []any, ns string, who end) bool {
	return len(l) == 0 || slices.ContainsFunc(l, func(x any) bool {
		if b := at(x, "ipBlock"); b != nil {
			in := func(s string) bool {
				n, err := netip.ParsePrefix(s)
				a, bad := netip.ParseAddr(who.ip)
				return err == nil && bad == nil && n.Contains(a)
			}
			return in(text(b, "cidr")) && !slices.ContainsFunc(list(at(b, "except")), func(e any) bool { return in(e.(string)) })
		}
		if who.pod == nil || at(who.pod, "spec", "hostNetwork") == true {
			return false
		}
		space := text(who.pod, "metadata", "namespace")
		if sel := at(x, "namespaceSelector"); sel != nil {
			if !picks(sel, words(at(c.objects["/namespaces"]["/"+space], "metadata", "labels"))) {
				return false
			}
		} else if space != ns {
			return false
		}
		return picks(at(x, "podSelector"), words(at(who.pod, "metadata", "labels")))
	})
}
