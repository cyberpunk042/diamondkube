//go:build !race

package guard

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/labels"
)

// The race detector makes everything many times slower, so this runs without it, in a step of its own.

// Every app is asked about every other one. So for a large company, that must take little time for each pair.
func TestReachIsFast(t *testing.T) {
	const n = 400
	var nets []*podNet
	var b strings.Builder
	k := rulesFrom(t)
	for i := range n {
		ns, a := fmt.Sprintf("n%d", i/20), fmt.Sprintf("a%d", i)
		k.ns[ns] = labels.Set{"kubernetes.io/metadata.name": ns}
		nets = append(nets, netApp(ns, a, fmt.Sprintf("10.0.%d.%d", i/250, i%250), 8080))
		fmt.Fprintf(&b, "- {name: %s, ns: %s, spec: {endpointSelector: {matchLabels: {app: %s}}, ingress: [{fromEndpoints: [{matchLabels: {'k8s:io.kubernetes.pod.namespace': n1, app: a%d}}], toPorts: [{ports: [{port: '8080', protocol: TCP}]}]}], egress: [{toEndpoints: [{matchLabels: {app: b}}]}]}}\n", a, ns, a, i+1)
	}
	run := func(name string) {
		at := time.Now()
		for _, a := range nets {
			for _, b := range nets {
				if a != b {
					k.between(a, b)
				}
			}
		}
		took := time.Since(at)
		t.Logf("%s: %v, so %v for 2000 apps", name, took, took*25)
		if took > 3*time.Second { // it takes a tenth of that
			t.Errorf("%s took %v", name, took)
		}
	}
	r := &ciliumRules{kube: k, known: applied[ciliumRule]{}, seen: map[*podNet]labels.Set{}}
	for _, o := range rulesIn(t, b.String()) {
		r.add(o)
	}
	k.own = r
	run("cilium")
	k = rulesFrom(t)
	c := &calicoRules{kube: k, known: applied[*calicoPolicy]{}, seen: map[*podNet]labels.Set{}}
	tier := &calicoTier{name: "default", order: 1e6}
	for i := range n {
		tier.policies = append(tier.policies, newCalicoPolicy(nets[i].ns, "p", map[string]any{"order": int64(1), "selector": fmt.Sprintf("app == 'a%d'", i), "types": []any{"Ingress", "Egress"},
			"ingress": []any{map[string]any{"action": "Allow", "protocol": "TCP", "source": map[string]any{"selector": fmt.Sprintf("app == 'a%d'", i+1), "namespaceSelector": "all()"}, "destination": map[string]any{"ports": []any{int64(8080)}}}}}))
	}
	c.add(tier)
	c.sort()
	k.own = c
	run("calico")
	k = rulesFrom(t)
	k.mesh = newMesh()
	for _, x := range nets {
		x.mesh = sidecar
		k.mesh.istio[x.ns] = append(k.mesh.istio[x.ns], map[string]any{"selector": map[string]any{"matchLabels": map[string]any{"app": x.labels["app"]}}, "rules": []any{map[string]any{"from": []any{map[string]any{"source": map[string]any{"principals": []any{"cluster.local/ns/a/sa/b", "cluster.local/ns/a/sa/c"}}}}, "to": []any{map[string]any{"operation": map[string]any{"ports": []any{"8080"}}}}}}})
	}
	run("istio")
}
