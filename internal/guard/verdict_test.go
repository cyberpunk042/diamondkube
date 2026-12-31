package guard

import (
	"math"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"sigs.k8s.io/yaml"
)

// rulesIn reads a list of rules, each with its kind, home and spec.
func rulesIn(t *testing.T, text string) (out []unstructured.Unstructured) {
	t.Helper()
	var l []struct {
		Kind, NS, Name string
		Spec           map[string]any
	}
	if err := yaml.Unmarshal([]byte(text), &l); err != nil {
		t.Fatal(err)
	}
	for _, x := range l {
		o := unstructured.Unstructured{Object: map[string]any{"kind": x.Kind, "spec": x.Spec}}
		o.SetNamespace(x.NS)
		o.SetName(x.Name)
		out = append(out, o)
	}
	return out
}

func TestCalicoSelectors(t *testing.T) {
	t.Parallel()
	l := labels.Set{"role": "db", "team": "a-shop", "app.kubernetes.io/name": "x", "projectcalico.org/namespace": "back"}
	for text, want := range map[string]verdict{
		"": yes, "all()": yes, "global()": no, "!global()": yes, `role == "db"`: yes, `role == 'web'`: no, `role != 'web'`: yes, `nope != 'web'`: yes,
		`has(role) && has(nope)`: no, `has(role) && !has(nope)`: yes, `role in {"web", "db"}`: yes, `role not in {'web','db'}`: no, `nope not in {'web'}`: yes, `role in {}`: no,
		`team starts with "a-"`: yes, `team ends with "shop"`: yes, `team contains "-s"`: yes, `nope contains ""`: no,
		`role == "web" || role == "db" && team == "b"`: no, `(role == "web" || role == "db") && has(team)`: yes, `!(role == "db")`: no, `!!has(role)`: yes,
		`app.kubernetes.io/name == "x"`: yes, `role = "db"`: maybe, `role ==`: maybe, `(has(role)`: maybe, `has(role) has(team)`: maybe, `role in {"a"`: maybe, "§": maybe,
	} {
		if got := parseSelector(text, "")(l); got != want {
			t.Errorf("%s: %v, want %v", text, got, want)
		}
	}
	if parseSelector(`role == "db"`, "pcns.")(labels.Set{"pcns.role": "db"}) != yes {
		t.Error("the prefix is lost")
	}
}

func TestReachFollowsCalico(t *testing.T) {
	t.Parallel()
	web, api, db, x := netApp("front", "web", "10.0.0.1", 80), netApp("back", "api", "10.0.0.2", 8080), netApp("back", "db", "10.0.0.3", 5432), netApp("other", "x", "10.0.0.9", 1)
	const closed = `{name: closed, spec: {types: [Ingress], namespaceSelector: 'kubernetes.io/metadata.name == "back"'}}`
	kube := []*unstructured.Unstructured{denyAll("back", true)}
	for _, c := range []struct {
		name, rules string
		kube        []*unstructured.Unstructured
		from, to    *podNet
		want        string
	}{
		{"nothing is about it", `[{name: a, spec: {types: [Ingress], selector: 'app == "db"'}}]`, nil, web, api, "any port"},
		{"a closed namespace", `[` + closed + `]`, nil, web, api, ""},
		{"a door by port", `[` + closed + `, {ns: back, name: door, spec: {order: 1, selector: app == 'api', ingress: [{action: Allow, protocol: TCP, source: {namespaceSelector: 'kubernetes.io/metadata.name == "front"'}, destination: {ports: [8080, '9000:9002', web]}}]}}]`, nil, web, api, "8080, 9000, 9002"},
		{"in a namespace, a selector means that namespace", `[{ns: back, name: a, spec: {ingress: [{action: Allow, source: {selector: all()}}]}}]`, nil, web, api, ""},
		{"and lets it in there", `[{ns: back, name: a, spec: {ingress: [{action: Allow, source: {selector: all()}}]}}]`, nil, db, api, "any port"},
		{"the first rule decides", `[{name: a, spec: {selector: app == 'api', ingress: [{action: Deny, source: {selector: app == 'web'}}, {action: Allow}]}}]`, nil, web, api, ""},
		{"for the others the second", `[{name: a, spec: {selector: app == 'api', ingress: [{action: Deny, source: {selector: app == 'web'}}, {action: Allow}]}}]`, nil, x, api, "any port"},
		{"log goes on", `[{name: a, spec: {ingress: [{action: Log}, {action: Allow}]}}]`, nil, web, api, "any port"},
		{"the lower order first", `[{name: a, spec: {order: 9, ingress: [{action: Deny}]}}, {name: b, spec: {order: 2, ingress: [{action: Allow}]}}]`, nil, web, api, "any port"},
		{"an early tier refuses", `[{name: a, spec: {tier: first, ingress: [{action: Deny}]}}, {name: b, spec: {ingress: [{action: Allow}]}}]`, nil, web, api, ""},
		{"or passes it on", `[{name: a, spec: {tier: first, ingress: [{action: Pass}]}}, {name: b, spec: {ingress: [{action: Allow}]}}]`, nil, web, api, "any port"},
		{"and a tier's end refuses", `[{name: a, spec: {tier: first, ingress: [{action: Allow, source: {selector: app == 'db'}}]}}, {name: b, spec: {ingress: [{action: Allow}]}}]`, nil, web, api, ""},
		{"unless it goes on by itself", `[{name: a, spec: {tier: soft, ingress: [{action: Deny, source: {selector: app == 'db'}}]}}]`, nil, web, api, "any port"},
		{"ordinary rules still close", `[{name: a, spec: {selector: app == 'nobody'}}]`, kube, web, api, ""},
		{"an early allow beats them", `[{name: a, spec: {order: 5, ingress: [{action: Allow}]}}]`, kube, web, api, "any port"},
		{"a late one opens what they don't", `[{name: a, spec: {ingress: [{action: Allow}]}}]`, kube, web, api, "any port"},
		{"ours comes last", `[{name: a, spec: {types: [Ingress]}}]`, []*unstructured.Unstructured{sameNamespace("back")}, db, api, "any port"},
		{"by account", `[{name: a, spec: {ingress: [{action: Allow, source: {serviceAccounts: {names: [web]}}}]}}]`, nil, web, api, "any port"},
		{"by another account", `[{name: a, spec: {ingress: [{action: Allow, source: {serviceAccounts: {names: [web]}}}]}}]`, nil, x, api, ""},
		{"by a named list", `[{name: a, spec: {ingress: [{action: Allow, source: {selector: 'set == "ours"'}}]}}]`, nil, x, api, "any port"},
		{"not from these addresses", `[{name: a, spec: {ingress: [{action: Allow, source: {nets: [10.0.0.0/8], notNets: [10.0.0.1/32]}}]}}]`, nil, web, api, ""},
		{"what comes out", `[{name: a, spec: {selector: app == 'web', egress: [{action: Allow, protocol: 17}]}}]`, nil, web, api, ""},
		{"not that protocol", `[{name: a, spec: {selector: app == 'web', egress: [{action: Deny, notProtocol: TCP}, {action: Allow}]}}]`, nil, web, api, "any port"},
		{"one port refused", `[{name: a, spec: {ingress: [{action: Deny, protocol: TCP, destination: {ports: [8080]}}, {action: Allow}]}}]`, nil, web, api, "any port except 8080"},
		{"requests of one kind", `[{name: a, spec: {ingress: [{action: Allow, http: {methods: [GET]}}]}}]`, nil, web, api, "any port"},
	} {
		k := rulesFrom(t, c.kube...)
		r := &calicoRules{kube: k, known: applied[*calicoPolicy]{}, seen: map[*podNet]labels.Set{}, sets: []calicoSet{{labels.Set{"set": "ours"}, []string{"10.0.0.9/32"}}}}
		tiers := map[string]*calicoTier{"first": {name: "first", order: 1}, "soft": {name: "soft", order: 2, last: maybe}, "default": {name: "default", order: 1e6}}
		for _, o := range rulesIn(t, c.rules) {
			spec := part(o.Object, "spec")
			tier := str(spec, "tier")
			if tier == "" {
				tier = "default"
			}
			tiers[tier].policies = append(tiers[tier].policies, newCalicoPolicy(o.GetNamespace(), o.GetName(), spec))
		}
		for _, t := range tiers {
			r.add(t)
		}
		r.sort()
		k.own = r
		if got := k.between(c.from, c.to); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
		if guessed := k.guessed[c.from.id]; guessed != (c.name == "requests of one kind") {
			t.Errorf("%s: guessed %v", c.name, guessed)
		}
	}
	if orderOf(map[string]any{}) != math.Inf(1) || orderOf(map[string]any{"order": int64(7)}) != 7 {
		t.Error("the order is read wrong")
	}
}

func TestReachFollowsCilium(t *testing.T) {
	t.Parallel()
	web, api, db, x := netApp("front", "web", "10.0.0.1", 80), netApp("back", "api", "10.0.0.2", 8080), netApp("back", "db", "10.0.0.3", 5432), netApp("other", "x", "10.0.0.9", 1)
	node := netApp("back", "agent", "192.168.0.2", 9100)
	node.host = true
	closed := []*unstructured.Unstructured{denyAll("back", true)}
	for _, c := range []struct {
		name, rules string
		kube        []*unstructured.Unstructured
		from, to    *podNet
		want        string
	}{
		{"nothing is about it", `[{ns: back, spec: {endpointSelector: {matchLabels: {app: db}}, ingress: [{}]}}]`, nil, web, api, "any port"},
		{"an empty rule closes", `[{ns: back, spec: {endpointSelector: {}, ingress: [{}]}}]`, nil, web, api, ""},
		{"a door", `[{ns: back, spec: {endpointSelector: {matchLabels: {'k8s:app': api}}, ingress: [{fromEndpoints: [{matchLabels: {'k8s:io.kubernetes.pod.namespace': front, app: web}}], toPorts: [{ports: [{port: "8080", protocol: TCP}]}]}]}}]`, nil, web, api, "8080"},
		{"without a namespace it means its own", `[{ns: back, spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{}]}]}}]`, nil, web, api, ""},
		{"and lets it in there", `[{ns: back, spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{}]}]}}]`, nil, db, api, "any port"},
		{"by the namespace's label", `[{ns: back, spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{matchLabels: {'k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name': front}}]}]}}]`, nil, web, api, "any port"},
		{"it adds to ordinary rules", `[{ns: back, spec: {endpointSelector: {}, ingress: [{fromEntities: [cluster]}]}}]`, closed, web, api, "any port"},
		{"what they refuse stays refused", `[{ns: back, spec: {endpointSelector: {}, egress: [{toEntities: [all]}]}}]`, closed, web, api, ""},
		{"a refusal wins", `[{spec: {endpointSelector: {}, ingressDeny: [{fromEndpoints: [{matchLabels: {app: web}}]}], ingress: [{fromEntities: [all]}]}}]`, nil, web, api, ""},
		{"and only means that one", `[{spec: {endpointSelector: {}, ingressDeny: [{fromEndpoints: [{matchLabels: {app: web}}]}], ingress: [{fromEntities: [all]}]}}]`, nil, x, api, "any port"},
		{"it can leave the rest open", `[{ns: back, spec: {endpointSelector: {}, enableDefaultDeny: {ingress: false}, ingressDeny: [{fromEndpoints: [{matchLabels: {app: web, 'k8s:io.kubernetes.pod.namespace': front}}]}]}}]`, nil, x, api, "any port"},
		{"one port refused", `[{ns: back, spec: {endpointSelector: {}, enableDefaultDeny: {ingress: false}, ingressDeny: [{fromEntities: [all], toPorts: [{ports: [{port: "8080", protocol: TCP}]}]}]}}]`, nil, web, api, "any port except 8080"},
		{"a range isn't about pods", `[{ns: back, spec: {endpointSelector: {}, ingress: [{fromCIDR: [10.0.0.0/8]}]}}]`, nil, web, api, ""},
		{"nor in ordinary rules", `[]`, []*unstructured.Unstructured{networkPolicy("front", "out", map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Egress"}, "egress": []any{map[string]any{"to": []any{block("10.0.0.0/8")}}}})}, web, api, ""},
		{"only a port", `[{ns: front, spec: {endpointSelector: {}, egress: [{toPorts: [{ports: [{port: "9000", endPort: 9100, protocol: TCP}]}]}]}}]`, nil, web, api, "9000"},
		{"a node by a word", `[{ns: front, spec: {endpointSelector: {}, egress: [{toEntities: [host, remote-node]}]}}]`, nil, web, node, "any port"},
		{"several in one", `[{ns: back, specs: []}, {ns: back, spec: {endpointSelector: {matchExpressions: [{key: app, operator: In, values: [api]}]}, ingress: [{fromEndpoints: []}]}}]`, nil, db, api, ""},
	} {
		k := rulesFrom(t, c.kube...)
		k.noPods, k.noNodes = true, true
		r := &ciliumRules{kube: k, known: applied[ciliumRule]{}, seen: map[*podNet]labels.Set{}}
		for _, o := range rulesIn(t, c.rules) {
			r.add(o)
		}
		k.own = r
		if got := k.between(c.from, c.to); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	// The outside, and the credentials of a node.
	for _, c := range []struct {
		rules, want string
		cloud       bool
	}{
		{`[]`, "all", true},
		{`[{ns: front, spec: {endpointSelector: {}, egress: [{toFQDNs: [{matchName: example.com}]}]}}]`, "some", true}, // the address could belong to that name
		{`[{ns: front, spec: {endpointSelector: {}, egress: [{toEntities: [cluster]}]}}]`, "none", false},
		{`[{ns: front, spec: {endpointSelector: {}, enableDefaultDeny: {egress: false}, egressDeny: [{toCIDR: [169.254.169.254/32]}]}}]`, "all", false},
		{`[{ns: front, spec: {endpointSelector: {}, egress: [{toCIDRSet: [{cidr: 0.0.0.0/0, except: [169.254.0.0/16]}]}]}}]`, "all", false},
	} {
		k := rulesFrom(t)
		r := &ciliumRules{kube: k, known: applied[ciliumRule]{}, seen: map[*podNet]labels.Set{}}
		for _, o := range rulesIn(t, c.rules) {
			r.add(o)
		}
		k.own = r
		if got, cloud := k.internet(web), k.cloud(web); got != c.want || cloud != c.cloud {
			t.Errorf("%s: %s, %v", c.rules, got, cloud)
		}
	}
}

func TestReachFollowsTheMesh(t *testing.T) {
	t.Parallel()
	const strict = `{kind: PeerAuthentication, ns: back, spec: {mtls: {mode: STRICT}}}`
	const fromWeb = `[{source: {principals: [cluster.local/ns/front/sa/web]}}]`
	for _, c := range []struct {
		name, from, to, caller, rules string
		kube                          []*unstructured.Unstructured
		want                          string
	}{
		{"no rules", sidecar, sidecar, "web", `[]`, nil, "any port"},
		{"an outsider where it's strict", "", sidecar, "web", `[` + strict + `]`, nil, ""},
		{"strict, but not on one port", "", ambient, "web", `[` + strict + `, {kind: PeerAuthentication, ns: back, spec: {selector: {matchLabels: {app: api}}, portLevelMtls: {"8080": {mode: PERMISSIVE}}}}]`, nil, "8080"},
		{"by account", ambient, ambient, "web", `[{kind: A, ns: back, spec: {rules: [{from: ` + fromWeb + `, to: [{operation: {ports: ["8080"]}}]}]}}]`, nil, "8080"},
		{"another account", ambient, ambient, "x", `[{kind: A, ns: back, spec: {rules: [{from: ` + fromWeb + `}]}}]`, nil, ""},
		{"nobody may call", ambient, ambient, "web", `[{kind: A, ns: back, spec: {}}]`, nil, ""},
		{"for the whole mesh", ambient, ambient, "web", `[{kind: A, ns: "", spec: {}}]`, nil, ""},
		{"refused by name", ambient, ambient, "web", `[{kind: A, ns: back, spec: {action: DENY, rules: [{from: ` + fromWeb + `}]}}]`, nil, ""},
		{"a sidecar can be avoided, and the name with it", sidecar, sidecar, "web", `[{kind: A, ns: back, spec: {action: DENY, rules: [{from: ` + fromWeb + `}]}}]`, nil, "any port"},
		{"but not where it's strict", sidecar, sidecar, "web", `[` + strict + `, {kind: A, ns: back, spec: {action: DENY, rules: [{from: ` + fromWeb + `}]}}]`, nil, ""},
		{"by namespace", sidecar, sidecar, "web", `[{kind: A, ns: back, spec: {rules: [{from: [{source: {namespaces: ["fro*"]}}]}]}}]`, nil, "any port"},
		{"about another app", sidecar, sidecar, "web", `[{kind: A, ns: back, spec: {selector: {matchLabels: {app: db}}}}]`, nil, "any port"},
		{"only a waypoint asks", ambient, ambient, "web", `[{kind: A, ns: back, spec: {targetRefs: [{kind: Gateway, name: w}]}}]`, nil, "any port"},
		{"the network sees the tunnel", ambient, ambient, "web", `[{kind: A, ns: back, spec: {rules: [{from: ` + fromWeb + `, to: [{operation: {ports: ["8080"]}}]}]}}]`, []*unstructured.Unstructured{denyAll("back", true), openPort("back", 15008)}, "8080"},
		{"and the app's own port says nothing there", ambient, ambient, "web", `[]`, []*unstructured.Unstructured{denyAll("back", true), openPort("back", 8080)}, ""},

		{"Linkerd without rules", linked, linked, "web", `[]`, nil, "any port"},
		{"a Server closes its port", linked, linked, "web", `[{kind: Server, ns: back, name: s, spec: {podSelector: {}, port: 8080}}]`, []*unstructured.Unstructured{denyAll("back", true), openPort("back", 8080)}, ""},
		{"and lets in who's on its list", linked, linked, "web", `[{kind: Server, ns: back, name: s, spec: {podSelector: {}, port: web}}, {kind: L, ns: back, spec: {targetRef: {kind: Server, name: s}, requiredAuthenticationRefs: [{kind: MeshTLSAuthentication, name: who}]}}, {kind: MeshTLSAuthentication, ns: back, name: who, spec: {identities: ["*.front.serviceaccount.identity.linkerd.cluster.local"]}}]`, []*unstructured.Unstructured{denyAll("back", true), openPort("back", 4143)}, "8080"},
		{"nobody else", linked, linked, "x", `[{kind: Server, ns: back, name: s, spec: {podSelector: {}, port: 8080}}, {kind: L, ns: back, spec: {targetRef: {kind: Server, name: s}, requiredAuthenticationRefs: [{kind: ServiceAccount, name: web, namespace: front}]}}]`, []*unstructured.Unstructured{denyAll("back", true), openPort("back", 4143), openPort("back", 8080)}, ""},
		{"the older Server decides", linked, linked, "web", `[{kind: Server, ns: back, name: a, spec: {podSelector: {}, port: 8080, accessPolicy: all-authenticated}}, {kind: Server, ns: back, name: b, spec: {podSelector: {}, port: 8080}}]`, []*unstructured.Unstructured{denyAll("back", true), openPort("back", 4143)}, "8080"},
		{"by address", "", linked, "web", `[{kind: Server, ns: back, name: s, spec: {podSelector: {}, port: 8080}}, {kind: L, ns: back, spec: {targetRef: {kind: Namespace, name: back}, requiredAuthenticationRefs: [{kind: NetworkAuthentication, name: net}]}}, {kind: NetworkAuthentication, ns: back, name: net, spec: {networks: [{cidr: 10.0.0.0/24}]}}]`, []*unstructured.Unstructured{denyAll("back", true), openPort("back", 8080)}, "8080"},
	} {
		m := newMesh()
		for _, o := range rulesIn(t, c.rules) {
			spec, ns := part(o.Object, "spec"), o.GetNamespace()
			switch o.GetKind() {
			case "A":
				m.istio[ns] = append(m.istio[ns], spec)
			case "L":
				m.admits[ns] = append(m.admits[ns], spec)
			case "PeerAuthentication":
				m.strict[ns] = append(m.strict[ns], spec)
			case "Server":
				spec["name"] = o.GetName()
				m.servers[ns] = append(m.servers[ns], spec)
			default:
				m.who[o.GetKind()+"/"+ns+"/"+o.GetName()] = spec
			}
		}
		k := rulesFrom(t, c.kube...)
		k.mesh = m
		from, to := netApp("front", "web", "10.0.0.1", 80), netApp("back", "api", "10.0.0.2", 8080)
		from.mesh, to.mesh, from.account = c.from, c.to, c.caller
		if len(m.servers["back"]) > 0 {
			to.fallback = "deny" // or every port without a Server is open
		}
		if got := k.between(from, to); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// openPort is a rule that lets everyone connect to one port of every app in a namespace.
func openPort(ns string, port int64) *unstructured.Unstructured {
	return networkPolicy(ns, "open", map[string]any{"podSelector": map[string]any{}, "policyTypes": []any{"Ingress"}, "ingress": []any{map[string]any{"ports": []any{map[string]any{"port": port, "protocol": "TCP"}}}}})
}
