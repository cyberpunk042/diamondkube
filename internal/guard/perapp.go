package guard

import (
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
)

// "App by app" goes further than "deny by default". There, apps in one namespace may still connect to
// each other, and one app that calls another opens the door to its whole namespace. Here, each app gets
// a rule of its own: who may call it, what it may call, and on which port.

// NetworkApp includes NetworkDeny.
const NetworkApp = "App"

const appPrefix = policyPrefix + "app-"

// denies tells whether what isn't allowed is refused.
func (c Choices) denies() bool { return c.Network == NetworkDeny || c.Network == NetworkApp }

// Link is a connection that a person allowed or DiamondKube saw. Apps are written as namespace/kind/name.
// The caller can also be a whole namespace, by its name, or Anyone.
type Link struct {
	From string `json:"from"`
	To   string `json:"to"`
	Port int32  `json:"port"`
	Seen bool   `json:"seen,omitempty"`

	why string // if a database needs it, and nobody opened it
}

var spaceName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

var appName = regexp.MustCompile(`^[a-z0-9-]+/[A-Za-z]+/[a-z0-9.-]+$`)

func (l Link) validate() error {
	if (appName.MatchString(l.From) || l.From == Anyone || spaceName.MatchString(l.From)) && appName.MatchString(l.To) && l.Port >= 1 && l.Port <= 65535 && l.From != l.To {
		return nil
	}
	return fmt.Errorf("a connection goes from an app such as frontend/Deployment/shop, a namespace, or everyone (*) to an app, with a port. This one doesn't: %q to %q, port %d", l.From, l.To, l.Port)
}

// tidyLinks sorts the connections and drops double ones, so that the same choices always give the same plan.
func tidyLinks(in []Link) []Link {
	out := slices.Clone(in)
	slices.SortFunc(out, func(a, b Link) int {
		return cmp.Or(strings.Compare(a.From, b.From), strings.Compare(a.To, b.To), cmp.Compare(a.Port, b.Port), strings.Compare(fmt.Sprint(a.Seen), fmt.Sprint(b.Seen)))
	})
	return slices.CompactFunc(out, func(a, b Link) bool { return a.From == b.From && a.To == b.To && a.Port == b.Port })
}

// id is how choices and links name an app: shop/Deployment/web.
func (w Workload) id() string { return w.Namespace + "/" + w.Kind + "/" + w.Name }

// AppNetwork is the preview of one app's own rule.
type AppNetwork struct {
	App      string `json:"app"` // namespace/kind/name
	Name     string `json:"name"`
	Calls    []Exit `json:"calls"`
	CalledBy []Exit `json:"calledBy"`
	// Sites are the websites and addresses that you allowed, as far as they work here.
	Sites []string `json:"sites,omitempty"`
}

// settingsOf names the config maps that an app reads.
func settingsOf(v any) (out []string) {
	switch v := v.(type) {
	case map[string]any:
		for k, x := range v {
			if m, ok := x.(map[string]any); ok && (k == "configMap" || k == "configMapRef" || k == "configMapKeyRef") {
				out = append(out, str(m, "name"))
			}
			out = append(out, settingsOf(x)...)
		}
	case []any:
		for _, x := range v {
			out = append(out, settingsOf(x)...)
		}
	}
	return out
}

var word = regexp.MustCompile(`[A-Za-z0-9_-]+`)

// sentence is plain text for people. A word in it, such as "cache" in "found in the buffer cache of the system",
// isn't the address of a service with that name.
var sentence = regexp.MustCompile(`[a-z',()]+(?: [a-z',()]+){4,}(?:[.!?]?[\s"]|[.!?]?$)`)

// callees finds the services that a text names. In an app's own namespace, the short name is enough.
func (n *Network) callees(text, ns string) (out []string) {
	for _, h := range hostname.FindAllString(text, -1) {
		parts := strings.Split(h, ".")
		for i := range len(parts) - 1 {
			if k := parts[i+1] + "/" + parts[i]; len(n.services[k].Spec.Selector) > 0 {
				out = append(out, k)
			}
		}
	}
	own := map[string]string{}
	for k, s := range n.services {
		if s.Namespace == ns && len(s.Spec.Selector) > 0 {
			own[s.Name] = k
			own[strings.ToUpper(strings.ReplaceAll(s.Name, "-", "_"))+"_SERVICE_HOST"] = k // Kubernetes gives each app these variables
		}
	}
	for _, w := range word.FindAllString(text, -1) {
		if k := own[w]; k != "" {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// written is the part of an app's definition where a person writes addresses. Names of containers and
// labels often equal the name of the app's own service, and mean nothing.
func written(pod map[string]any) string {
	var out []string
	for _, list := range []string{"containers", "initContainers"} {
		l, _, _ := unstructured.NestedSlice(pod, "spec", list)
		for _, c := range l {
			c := c.(map[string]any)
			for _, k := range []string{"command", "args", "env"} {
				if c[k] != nil {
					b, _ := json.Marshal(c[k])
					out = append(out, string(b))
				}
			}
		}
	}
	return strings.Join(out, "\n")
}

// findCallers works out which app calls which service.
func (n *Network) findCallers(ws []Workload, cms []corev1.ConfigMap) {
	note := func(k string, w Workload, why string) {
		s := n.services[k]
		if s.Namespace == w.Namespace && labels.SelectorFromSet(s.Spec.Selector).Matches(labels.Set(w.Labels)) {
			return // itself
		}
		if n.callers[k] == nil {
			n.callers[k] = map[string]string{}
		}
		if n.callers[k][w.id()] == "" {
			n.callers[k][w.id()] = why
		}
	}
	readBy := map[string][]Workload{}
	for _, w := range ws {
		b, _ := json.Marshal(w.Pod)
		all := n.callees(written(w.Pod), w.Namespace)
		all = append(all, n.callees(string(b), "")...) // only full names, from everything else
		for _, k := range all {
			note(k, w, "Its own definition mentions it.")
		}
		for _, m := range settingsOf(w.Pod) {
			readBy[w.Namespace+"/"+m] = append(readBy[w.Namespace+"/"+m], w)
		}
	}
	for _, m := range cms {
		if m.Name == "kube-root-ca.crt" {
			continue
		}
		var text []string
		for _, k := range slices.Sorted(maps.Keys(m.Data)) {
			text = append(text, m.Data[k])
		}
		all := strings.Join(text, "\n")
		who, why := readBy[m.Namespace+"/"+m.Name], "Its settings "+m.Name+" mention it."
		if len(who) == 0 {
			all = sentence.ReplaceAllString(all, " ")
			why = "The settings " + m.Name + " mention it, and we can't see which app reads them."
			for _, w := range ws {
				if w.Namespace == m.Namespace {
					who = append(who, w)
				}
			}
		}
		for _, k := range n.callees(all, m.Namespace) {
			for _, w := range who {
				note(k, w, why)
			}
		}
	}
	// Whoever calls a service behind a waypoint connects to the waypoint first.
	if n.istio != nil {
		for _, k := range slices.Sorted(maps.Keys(n.istio.waypoints)) {
			for id := range n.callers[k] {
				w := n.istio.waypoints[k]
				if n.callers[w] == nil {
					n.callers[w] = map[string]string{}
				}
				n.callers[w][id] = "It's the waypoint in front of " + n.services[k].Name + "."
			}
		}
	}
	// Whatever else told us that a namespace connects, such as a tool's own settings.
	for k, us := range n.uses {
		for _, u := range us {
			if u.from == "" || u.proxy {
				continue
			}
			known := false
			for id := range n.callers[k] {
				known = known || strings.HasPrefix(id, u.from+"/")
			}
			for _, w := range ws {
				if !known && w.Namespace == u.from {
					note(k, w, u.why)
				}
			}
		}
	}
}

// hasGateway tells whether a gateway or waypoint, which someone made with the Gateway API, runs there.
func hasGateway(ns string, ws []Workload) bool {
	return slices.ContainsFunc(ws, func(w Workload) bool {
		return w.Namespace == ns && w.Labels["gateway.networking.k8s.io/gateway-name"] != ""
	})
}

// onlyGateway tells whether a namespace has a gateway and nothing else. Then a rule for the namespace is
// already a rule for one app.
func onlyGateway(ns string, ws []Workload) bool {
	return hasGateway(ns, ws) && !slices.ContainsFunc(ws, func(w Workload) bool {
		return w.Namespace == ns && w.Labels["gateway.networking.k8s.io/gateway-name"] == ""
	})
}

// notByApp says why a namespace can't get a rule for each app.
func (n *Network) notByApp(ns string, ws []Workload) string {
	if hasGateway(ns, ws) {
		return "A gateway or waypoint runs here. What it sends calls to isn't in its own settings. Give it a namespace of its own."
	}
	if len(n.tools[ns].names) > 0 || slices.Contains(toolSpaces, ns) {
		return "Its tools connect in ways that their settings don't show, so they keep one rule together."
	}
	for _, w := range ws {
		if w.Namespace == ns && len(w.Selector) == 0 {
			return "The pods of " + w.Name + " have no labels, so no rule can name them."
		}
	}
	return ""
}

// fromApp is the part of a network rule that names one app.
func fromApp(w Workload) map[string]any {
	return map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": w.Namespace}},
		"podSelector": map[string]any{"matchLabels": anyMap(w.Selector)}}
}

// anyMap is a map in the form that Kubernetes' library wants.
func anyMap(l map[string]string) map[string]any {
	out := map[string]any{}
	for k, v := range l {
		out[k] = v
	}
	return out
}

func appPolicyName(w Workload) string { return guardName(Guard{ID: "app"}, w) }

// appRules returns a rule for each app of a namespace, and the same in words. byApp has the namespaces
// where that's possible.
func (n *Network) appRules(ns string, ws []Workload, byApp map[string]bool, links []Link, sites map[string][]string) ([]AppNetwork, []*unstructured.Unstructured) {
	byID := map[string]Workload{}
	for _, w := range ws {
		byID[w.id()] = w
	}
	out, ps := []AppNetwork{}, []*unstructured.Unstructured{}
	for _, w := range ws {
		if w.Namespace != ns {
			continue
		}
		if host, _, _ := unstructured.NestedBool(w.Pod, "spec", "hostNetwork"); host {
			continue // no rule applies there
		}
		a := AppNetwork{App: w.id(), Name: w.Name, Calls: []Exit{}, CalledBy: []Exit{}}
		self := map[string]any{"podSelector": map[string]any{"matchLabels": anyMap(w.Selector)}}
		in, eg := []any{map[string]any{"from": []any{self}}}, []any{map[string]any{"to": []any{self}}}

		if why := n.appTalks[w.id()]; why != "" {
			a.Calls = append(a.Calls, Exit{"Kubernetes", why})
			for _, x := range n.api {
				eg = append(eg, map[string]any{"to": []any{block(x.cidr())}, "ports": []any{port(int64(x.port), "TCP")}})
			}
		}
		for _, k := range slices.Sorted(maps.Keys(n.callers)) {
			s := n.services[k]
			if why := n.callers[k][w.id()]; why != "" {
				a.Calls = append(a.Calls, Exit{s.Name + " in " + s.Namespace, why})
				eg = append(eg, n.reach(k))
			}
			if s.Namespace != ns || !labels.SelectorFromSet(s.Spec.Selector).Matches(labels.Set(w.Labels)) {
				continue
			}
			var from []any
			for _, id := range slices.Sorted(maps.Keys(n.callers[k])) {
				if x := byID[id]; byApp[x.Namespace] {
					a.CalledBy = append(a.CalledBy, Exit{x.Name + " in " + x.Namespace, n.callers[k][id]})
					from = append(from, fromApp(x))
				}
			}
			if len(from) > 0 {
				r := map[string]any{"from": from}
				if ports := podPorts(s); ports != nil {
					r["ports"] = ports
				}
				in = append(in, r)
			}
		}
		for _, l := range links {
			why := l.because()
			ports := []any{port(int64(l.Port), "TCP")}
			if to, ok := byID[l.To]; ok && l.From == w.id() && len(to.Selector) > 0 {
				a.Calls = append(a.Calls, Exit{fmt.Sprintf("%s in %s, port %d", to.Name, to.Namespace, l.Port), why})
				eg = append(eg, map[string]any{"to": []any{fromApp(to)}, "ports": ports})
			}
			if from, ok := byID[l.From]; ok && l.To == w.id() && len(from.Selector) > 0 {
				a.CalledBy = append(a.CalledBy, Exit{fmt.Sprintf("%s in %s, port %d", from.Name, from.Namespace, l.Port), why})
				in = append(in, map[string]any{"from": []any{fromApp(from)}, "ports": ports})
			}
		}
		addresses, names := n.sitesOf(ns, sites[w.id()])
		a.Sites, eg = slices.Concat(addresses, names), append(eg, toAddresses(addresses)...)
		for _, s := range a.Sites {
			a.Calls = append(a.Calls, Exit{s, siteWhy})
		}
		if len(names) > 0 && n.byGateway() {
			n.ask(fromAccounts(identity(w)), names)
			eg = append(eg, toGateway())
		}
		if n.cilium != nil {
			if o := n.onCilium(w, names); o != nil {
				ps = append(ps, o)
			}
		}
		out = append(out, a)
		spec := map[string]any{"podSelector": map[string]any{"matchLabels": anyMap(w.Selector)}, "policyTypes": []any{"Ingress", "Egress"}, "ingress": in, "egress": eg}
		if slices.Contains(n.guarded[ns][strimziName], w.Labels[strimziName]) { // its own rule about who may connect is stricter
			spec["policyTypes"] = []any{"Egress"}
			delete(spec, "ingress")
		}
		ps = append(ps, networkPolicy(ns, appPolicyName(w), spec))
	}
	family, names := n.familyRules(ns, ws)
	for i, spec := range family {
		ps = append(ps, networkPolicy(ns, names[i], spec))
	}
	return out, ps
}

// hasAppRules tells whether the apps of a namespace have rules of their own.
func hasAppRules(ps map[string]*unstructured.Unstructured, ns string) bool {
	for _, o := range ps {
		if o.GetKind() == "NetworkPolicy" && o.GetNamespace() == ns && strings.HasPrefix(o.GetName(), appPrefix) {
			return true
		}
	}
	return false
}

// closed tells whether a namespace refuses what comes in, in either way.
func closed(ps map[string]*unstructured.Unstructured, ns string) bool {
	return ps["NetworkPolicy/"+ns+"/"+separatePolicy] != nil || hasAppRules(ps, ns)
}

// Live is what DiamondKube saw when it looked at the apps' open connections.
type Live struct {
	// Links are the connections that no setting explains. Known counts the others.
	Links []Link `json:"links"`
	Known int    `json:"known"`
	// Outside are the addresses outside the cluster, for each app.
	Outside map[string][]string `json:"outside"`
	Looked  int                 `json:"looked"` // pods
	Blind   []string            `json:"blind"`  // apps that we couldn't look inside
}

// socket is one line of /proc/net/tcp.
type socket struct {
	local, remote netip.AddrPort
	listens       bool
}

// sockets reads /proc/net/tcp and tcp6. Addresses there are written in the order of the computer's
// memory, four bytes at a time.
func sockets(text string) (out []socket) {
	addr := func(s string) (netip.AddrPort, bool) {
		ip, p, ok := strings.Cut(s, ":")
		b, err := hex.DecodeString(ip)
		at, err2 := strconv.ParseUint(p, 16, 16)
		if !ok || err != nil || err2 != nil || (len(b) != 4 && len(b) != 16) {
			return netip.AddrPort{}, false
		}
		for i := 0; i < len(b); i += 4 {
			slices.Reverse(b[i : i+4])
		}
		a, _ := netip.AddrFromSlice(b)
		return netip.AddrPortFrom(a.Unmap(), uint16(at)), true
	}
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		l, ok := addr(f[1])
		r, ok2 := addr(f[2])
		if ok && ok2 {
			out = append(out, socket{l, r, f[3] == "0A"})
		}
	}
	return out
}

// LiveConnections looks at the open connections of the running apps, by reading a list that Linux keeps
// in each container. It sees what's open at this moment, and what closed in the last minute.
func (c *Cluster) LiveConnections(ctx context.Context) (*Live, error) {
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	pods, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	svcs, err := c.kube.CoreV1().Services("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list services: %w", err)
	}
	owner := func(p *corev1.Pod) string {
		for _, w := range ws {
			if w.Namespace == p.Namespace && len(w.Selector) > 0 && labels.SelectorFromSet(w.Selector).Matches(labels.Set(p.Labels)) {
				return w.id()
			}
		}
		return ""
	}
	type place struct {
		app  string
		port map[uint16]int32 // for a service, what its pods listen on
	}
	at, inside := map[netip.Addr]place{}, map[netip.Addr]bool{}
	add := func(ip string, p place) {
		if a, err := netip.ParseAddr(ip); err == nil {
			inside[a] = true
			if p.app != "" {
				at[a.Unmap()] = p
			}
		}
	}
	var look []corev1.Pod
	for _, p := range pods.Items {
		add(p.Status.HostIP, place{})
		if p.Spec.HostNetwork {
			continue
		}
		id := owner(&p)
		for _, ip := range p.Status.PodIPs {
			add(ip.IP, place{app: id})
		}
		if id != "" && ready(&p) {
			look = append(look, p)
		}
	}
	for _, s := range svcs.Items {
		for _, ip := range s.Spec.ClusterIPs {
			x := place{port: map[uint16]int32{}}
			for _, p := range look {
				if p.Namespace == s.Namespace && len(s.Spec.Selector) > 0 && labels.SelectorFromSet(s.Spec.Selector).Matches(labels.Set(p.Labels)) {
					x.app = owner(&p)
					for _, y := range s.Spec.Ports {
						x.port[uint16(y.Port)] = targetPort(y, p)
					}
				}
			}
			add(ip, x)
		}
	}

	out := &Live{Links: []Link{}, Outside: map[string][]string{}, Blind: []string{}}
	var mu sync.Mutex
	var wg sync.WaitGroup
	slots := make(chan struct{}, 8)
	seen := map[string]bool{}
	for _, p := range look {
		seen[owner(&p)] = false
	}
	for _, p := range look {
		me := owner(&p)
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			r := c.exec(ctx, &p, "cat", "/proc/net/tcp", "/proc/net/tcp6")
			mu.Lock()
			defer mu.Unlock()
			l := sockets(r.out) // without IPv6, the second file is missing, which is fine
			if !strings.Contains(r.out, "local_address") {
				return
			}
			seen[me] = true
			out.Looked++
			open := map[uint16]bool{}
			for _, s := range l {
				if s.listens {
					open[s.local.Port()] = true
				}
			}
			for _, s := range l {
				other := s.remote.Addr()
				if s.listens || other.IsLoopback() || other.IsUnspecified() {
					continue
				}
				x, known := at[other]
				switch {
				case open[s.local.Port()]:
					if known && x.port == nil && x.app != me {
						out.Links = append(out.Links, Link{From: x.app, To: me, Port: int32(s.local.Port()), Seen: true})
					}
				case known && x.app != me:
					number := int32(s.remote.Port())
					if to := x.port[s.remote.Port()]; to != 0 {
						number = to
					}
					out.Links = append(out.Links, Link{From: me, To: x.app, Port: number, Seen: true})
				case !known && !inside[other]:
					if to := s.remote.String(); !slices.Contains(out.Outside[me], to) {
						out.Outside[me] = append(out.Outside[me], to)
					}
				}
			}
		})
	}
	wg.Wait()
	for _, k := range slices.Sorted(maps.Keys(seen)) {
		if !seen[k] {
			out.Blind = append(out.Blind, k)
		}
		slices.Sort(out.Outside[k])
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	n, err := c.network(ctx, ws, true, nil)
	if err != nil {
		return nil, err
	}
	all := tidyLinks(out.Links)
	out.Links = slices.DeleteFunc(slices.Clone(all), explainer(n, ws, look))
	out.Known = len(all) - len(out.Links)
	return out, nil
}

// explainer tells whether the apps' settings already show a connection. A port of 0 stands for any.
func explainer(n *Network, ws []Workload, pods []corev1.Pod) func(Link) bool {
	byID := map[string]Workload{}
	for _, w := range ws {
		byID[w.id()] = w
	}
	return func(l Link) bool {
		to := byID[l.To]
		if slices.ContainsFunc(n.given, func(x Link) bool { return x.From == l.From && x.To == l.To && (l.Port == 0 || x.Port == l.Port) }) {
			return true
		}
		for k, by := range n.callers {
			s := n.services[k]
			if by[l.From] == "" || s.Namespace != to.Namespace || len(s.Spec.Selector) == 0 || !labels.SelectorFromSet(s.Spec.Selector).Matches(labels.Set(to.Labels)) {
				continue
			}
			if l.Port == 0 {
				return true
			}
			for _, p := range pods {
				if p.Namespace == to.Namespace && len(to.Selector) > 0 && labels.SelectorFromSet(to.Selector).Matches(labels.Set(p.Labels)) &&
					slices.ContainsFunc(s.Spec.Ports, func(x corev1.ServicePort) bool { return targetPort(x, p) == l.Port }) {
					return true
				}
			}
		}
		return false
	}
}

// targetPort finds the number that a pod listens on for a service's port.
func targetPort(p corev1.ServicePort, pod corev1.Pod) int32 {
	if p.TargetPort.StrVal == "" {
		return cmp.Or(p.TargetPort.IntVal, p.Port)
	}
	for _, ct := range pod.Spec.Containers {
		for _, x := range ct.Ports {
			if x.Name == p.TargetPort.StrVal {
				return x.ContainerPort
			}
		}
	}
	return p.Port
}
