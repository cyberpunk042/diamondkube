package guard

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// A person can open a connection between any two sides: from an app, a whole namespace, or anyone
// outside the cluster, to an app. It works at every level of the network rules, and in Istio's rules,
// also where only one of the two is in the mesh.

// Anyone is the caller that nobody can name, such as a visitor from outside the cluster.
const Anyone = "*"

const (
	linkPrefix = policyPrefix + "link-"
	linkNote   = "diamondkube/connection" // says in words what a rule opens
)

// LinkState says how a connection that you opened works out in this cluster.
type LinkState struct {
	Link
	// Problem says why it doesn't work. Notes are what you should know about it.
	Problem string   `json:"problem,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

// fromAppAlone tells whether the caller is a single app, not a namespace or anyone.
func (l Link) fromAppAlone() bool { return strings.Contains(l.From, "/") }

// callerSpace is the namespace that the caller is in, or "" for anyone.
func (l Link) callerSpace() string {
	if l.From == Anyone {
		return ""
	}
	ns, _, _ := strings.Cut(l.From, "/")
	return ns
}

// caller names who connects.
func (l Link) caller() string {
	switch {
	case l.From == Anyone:
		return "everyone"
	case l.fromAppAlone():
		return appInWords(l.From)
	}
	return "every app in " + l.From
}

// appInWords writes shop/Deployment/web as "web in shop".
func appInWords(id string) string {
	p := strings.SplitN(id, "/", 3)
	return p[len(p)-1] + " in " + p[0]
}

func (l Link) words() string {
	return fmt.Sprintf("%s to %s, port %d", l.caller(), appInWords(l.To), l.Port)
}

// ruleName is the same for the same connection, whatever its length.
func (l Link) ruleName(prefix string) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s %s %d", l.From, l.To, l.Port))
	return prefix + hex.EncodeToString(sum[:6])
}

// because says why a connection is open.
func (l Link) because() string {
	if l.why != "" {
		return l.why
	}
	if l.Seen {
		return "We saw this connection."
	}
	return "You allowed it."
}

// onItsNode tells whether an app uses its node's network, where no rule can name it.
func onItsNode(w Workload) bool {
	host, _, _ := unstructured.NestedBool(w.Pod, "spec", "hostNetwork")
	return host
}

// linkRules opens a namespace's side of each connection. in and out tell whether that side is closed
// at all: a rule that allows would otherwise be the first one there, and close the rest. Where each app
// has a rule of its own, that one already has the connections between two apps.
func (n *Network) linkRules(ns string, byID map[string]Workload, links []Link, in, out, byApp bool) (open []Opening, exits []Exit, ps []*unstructured.Unstructured) {
	add := func(l Link, side string, spec map[string]any) {
		o := networkPolicy(ns, l.ruleName(linkPrefix+side+"-"), spec)
		o.SetAnnotations(map[string]string{linkNote: l.words()})
		ps = append(ps, o)
	}
	for _, l := range links {
		to, ok := byID[l.To]
		if !ok || len(to.Selector) == 0 || (byApp && l.fromAppAlone() && !onItsNode(byID[l.From])) {
			continue
		}
		from, app := byID[l.From]
		if l.fromAppAlone() && !app {
			continue
		}
		ports := []any{port(int64(l.Port), "TCP")}
		if in && to.Namespace == ns {
			rule := map[string]any{"ports": ports}
			switch {
			case l.From == Anyone || onItsNode(from): // a rule can't name either
			case app && len(from.Selector) > 0:
				rule["from"] = []any{fromApp(from)}
			default:
				rule["from"] = []any{fromSpaces([]string{l.callerSpace()})}
			}
			o := Opening{Service: fmt.Sprintf("%s, port %d", to.Name, l.Port), From: []string{}, Why: l.because()}
			if rule["from"] != nil {
				o.From = append(o.From, l.caller())
			}
			open = append(open, o)
			add(l, "in", map[string]any{"podSelector": map[string]any{"matchLabels": anyMap(to.Selector)}, "policyTypes": []any{"Ingress"}, "ingress": []any{rule}})
		}
		if out && l.callerSpace() == ns && !onItsNode(from) && !onItsNode(to) { // an address of a node can change
			who := map[string]any{}
			if app {
				who["matchLabels"] = anyMap(from.Selector)
			}
			exits = append(exits, Exit{fmt.Sprintf("%s, port %d", appInWords(l.To), l.Port), "Only " + l.caller() + ". " + l.because()})
			add(l, "out", map[string]any{"podSelector": who, "policyTypes": []any{"Egress"}, "egress": []any{map[string]any{"to": []any{fromApp(to)}, "ports": ports}}})
		}
	}
	return open, exits, ps
}

// siteRules opens places outside the cluster for single apps, in a namespace that shares one rule.
func (n *Network) siteRules(ns string, ws []Workload, sites map[string][]string) (exits []Exit, ps []*unstructured.Unstructured) {
	for _, w := range ws {
		addresses, names := n.sitesOf(ns, sites[w.id()])
		if w.Namespace != ns || len(w.Selector) == 0 || onItsNode(w) || len(addresses)+len(names) == 0 {
			continue
		}
		for _, s := range slices.Concat(addresses, names) {
			exits = append(exits, Exit{s, "Only " + w.Name + ". " + siteWhy})
		}
		name := linkPrefix + "sites-" + strings.TrimPrefix(appPolicyName(w), appPrefix)
		rules, what := toAddresses(addresses), addresses
		if len(names) > 0 && n.byGateway() {
			n.ask(fromAccounts(identity(w)), names)
			rules, what, names = append(rules, toGateway()), slices.Concat(addresses, names), nil
		}
		if len(rules) > 0 {
			o := networkPolicy(ns, name, map[string]any{"podSelector": map[string]any{"matchLabels": anyMap(w.Selector)}, "policyTypes": []any{"Egress"}, "egress": rules})
			o.SetAnnotations(map[string]string{linkNote: w.Name + " to " + strings.Join(what, ", ")})
			ps = append(ps, o)
		}
		if len(names) > 0 {
			o := ciliumPolicy(ns, name, map[string]any{"egress": n.toSites(ns, names)})
			o.Object["spec"].(map[string]any)["endpointSelector"] = map[string]any{"matchLabels": ciliumPods(w)}
			o.SetAnnotations(map[string]string{linkNote: w.Name + " to " + strings.Join(names, ", ")})
			ps = append(ps, o)
		}
	}
	return exits, ps
}

// proves tells whether a caller can show Istio who it is. Outside the mesh, nobody can.
func (m *istio) proves(l Link, byID map[string]Workload) bool {
	return l.From != Anyone && m.out[l.callerSpace()] == "" && !onItsNode(byID[l.From])
}

// admit is Istio's rule for one connection. A caller that can't prove who it is gets the port together
// with all others who can't. The network rule still says which pods may use it.
func (m *istio) admit(l Link, byID map[string]Workload) map[string]any {
	rule := map[string]any{"to": []any{map[string]any{"operation": map[string]any{"ports": []any{fmt.Sprint(l.Port)}}}}}
	if m.proves(l, byID) {
		if l.fromAppAlone() {
			rule["from"] = fromAccounts(identity(byID[l.From]))
		} else {
			rule["from"] = fromMesh(l.From)
		}
	} else if l.From != Anyone {
		rule["from"] = fromStrangers()
	}
	return rule
}

// linksInto returns the connections to the apps of one namespace.
func linksInto(ns string, links []Link, byID map[string]Workload) (out []Link) {
	for _, l := range links {
		_, app := byID[l.From]
		if to, ok := byID[l.To]; ok && to.Namespace == ns && len(to.Selector) > 0 && (app || !l.fromAppAlone()) {
			out = append(out, l)
		}
	}
	return out
}

// opening says in words what Istio accepts for a connection.
func (m *istio) opening(l Link, byID map[string]Workload) Opening {
	o := Opening{Service: fmt.Sprintf("%s, port %d", byID[l.To].Name, l.Port), From: []string{}, Why: l.because()}
	if m.proves(l, byID) {
		o.From = append(o.From, l.caller())
	} else if l.From != Anyone {
		o.Why += " " + l.atStart() + " isn't in the mesh, so it can't prove who it is."
	}
	return o
}

// atStart is the caller as the first word of a sentence. The name of an app stays as it is.
func (l Link) atStart() string {
	if s := l.caller(); !l.fromAppAlone() {
		return strings.ToUpper(s[:1]) + s[1:]
	}
	return l.caller()
}

// linkStates explains each connection, also those that can't work.
func (p *Plan) linkStates(ws []Workload, n *Network) []LinkState {
	byID, spaces := map[string]Workload{}, map[string]bool{}
	for _, w := range ws {
		byID[w.id()], spaces[w.Namespace] = w, true
	}
	if n != nil {
		for _, ns := range n.spaces {
			spaces[ns] = true
		}
	}
	network, identity := map[string]NamespaceNetwork{}, map[string]NamespaceMesh{}
	for _, x := range p.Network {
		network[x.Namespace] = x
	}
	for _, x := range p.Mesh {
		identity[x.Namespace] = x
	}
	out := []LinkState{}
	for _, l := range p.Choices.Links {
		s := LinkState{Link: l}
		from, app := byID[l.From]
		to, ok := byID[l.To]
		closed := func(ns string) bool { return clusterSpace(ns) && slices.Contains(p.Choices.System, ns) }
		switch {
		case !ok:
			s.Problem = appInWords(l.To) + " isn't there now."
		case l.fromAppAlone() && !app:
			s.Problem = appInWords(l.From) + " isn't there now."
		case !l.fromAppAlone() && l.From != Anyone && !spaces[l.From]:
			s.Problem = "There's no namespace " + l.From + " now."
		case len(to.Selector) == 0:
			s.Problem = "The pods of " + to.Name + " have no labels, so no rule can name them."
		case app && len(from.Selector) == 0:
			s.Problem = "The pods of " + from.Name + " have no labels, so no rule can name them."
		case closed(to.Namespace) || closed(l.callerSpace()):
			s.Problem = "One side is in a namespace of the cluster itself that you closed. Those only open what their own parts need."
		case network[l.callerSpace()].Deny && onItsNode(to):
			s.Problem = to.Name + " uses its node's network, so no rule can name it. Allow its node's address for the caller instead."
		}
		if s.Problem != "" {
			out = append(out, s)
			continue
		}
		note := func(format string, a ...any) { s.Notes = append(s.Notes, fmt.Sprintf(format, a...)) }
		if onItsNode(from) && network[to.Namespace].Separate {
			note("%s uses its node's network. A network rule can't name that, so this port is open to everyone.", from.Name)
		}
		if l.From == Anyone {
			note("This only opens the app's port. How visitors reach it, such as through a load balancer or a gateway, is up to its service.")
		}
		if n != nil && n.istio != nil {
			m := n.istio
			in, needs := m.proves(l, byID), identity[to.Namespace].Encrypt
			switch {
			case !in && needs:
				note("%s can't prove who it is to Istio. So it accepts calls to this port without encryption, from anyone outside the mesh.", l.atStart())
				if l.From != Anyone && !onItsNode(from) {
					if network[to.Namespace].Separate {
						note("Your network rules still only let %s in.", l.caller())
					} else {
						note("Nothing limits this port to %s. Choose \"Deny by default\" for the network to do that.", l.caller())
					}
				}
			case in && !m.ambient && m.out[to.Namespace] == "":
				if service, _ := n.behind(to, l.Port); service == "" {
					note("No service sends calls to port %d of %s. With sidecars, Istio only encrypts calls that go through a service, so it refuses direct ones here.", l.Port, to.Name)
				}
			case in && m.out[to.Namespace] != "":
				note("%s isn't in the mesh, so these calls aren't encrypted.", to.Name)
			}
		}
		if n != nil && n.linkerd != nil {
			for _, x := range n.linkerd.about(l, from, to, identity[to.Namespace], network[to.Namespace].Separate) {
				note("%s", x)
			}
		}
		out = append(out, s)
	}
	return out
}

// listens reads the ports from an app's settings. An app may listen on others too.
func listens(w Workload) (out []int32) {
	cs, _, _ := unstructured.NestedSlice(w.Pod, "spec", "containers")
	for _, x := range cs {
		c, _ := x.(map[string]any)
		ports, _ := c["ports"].([]any)
		for _, y := range ports {
			p, _ := y.(map[string]any)
			if proto := str(p, "protocol"); proto != "" && proto != "TCP" {
				continue
			}
			switch v := p["containerPort"].(type) {
			case int64:
				out = append(out, int32(v))
			case float64:
				out = append(out, int32(v))
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
