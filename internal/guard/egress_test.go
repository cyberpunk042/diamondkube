package guard

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func egressNetwork() *Network {
	n := meshNetwork()
	n.waypoint, n.istio.sites, n.spaces = true, map[string]string{"taken.example.com": "theirs in web"}, nil
	return n
}

// Only who may connect to a website reaches the gateway, and only for that website. Nothing opens an address.
func TestEgressGateway(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{NetworkDeny, NetworkApp} {
		c := Choices{Network: mode, Outside: []string{"web"}, Sites: map[string][]string{
			"payments/Deployment/api": {"api.example.com", "db.example.com:5432", "203.0.113.7:5432"}}}
		rs, ps := networkFor(meshApps(), c, egressNetwork())
		if ps[0].GetKind() != "Namespace" {
			t.Errorf("%s: the namespace has to be there first, not %s", mode, ps[0].GetKind())
		}
		for _, r := range rs {
			if len(r.Lost) > 0 {
				t.Errorf("%s: %+v", mode, r)
			}
		}
		// The website's calls go through the gateway, from anyone whom we don't limit too.
		want := "[map[from:[map[source:map[principals:[*/ns/payments/sa/default]]]] to:[map[operation:map[ports:[443]]]]] map[from:[map[source:map[notNamespaces:[old payments]]]]]]"
		who := specOf(ps, "AuthorizationPolicy", egressSpace, "diamondkube-to-api.example.com")
		if got := fmt.Sprint(who["rules"]); got != want {
			t.Errorf("%s: got  %s\nwant %s", mode, got, want)
		}
		if got := fmt.Sprint(who["targetRefs"]); got != "[map[group:networking.istio.io kind:ServiceEntry name:diamondkube-to-api.example.com]]" {
			t.Errorf("%s: it must only be about this website: %s", mode, got)
		}
		if got := fmt.Sprint(specOf(ps, "ServiceEntry", egressSpace, "diamondkube-to-db.example.com")["ports"]); got != "[map[name:tcp-5432 number:5432 protocol:TCP]]" {
			t.Errorf("%s: %s", mode, got)
		}
		reach := map[string]int{}
		for _, o := range ps {
			if o.GetKind() == "NetworkPolicy" && o.GetNamespace() != egressSpace {
				reach[o.GetNamespace()] += strings.Count(fmt.Sprint(o.Object["spec"]), egressSpace)
			}
			if o.GetKind() == "CiliumNetworkPolicy" {
				t.Errorf("%s: there's no Cilium", mode)
			}
		}
		if reach["payments"] != 1 || reach["web"] != 1 || reach["old"] != 0 {
			t.Errorf("%s: who may reach the gateway: %v", mode, reach)
		}
		own := fmt.Sprint(specOf(ps, "NetworkPolicy", egressSpace, "diamondkube-egress"))
		if !strings.Contains(own, "15008") || !strings.Contains(own, cloudAddress) {
			t.Errorf("%s: the gateway itself: %s", mode, own)
		}
	}
}

func TestEgressForANamespace(t *testing.T) {
	t.Parallel()
	c := Choices{Network: NetworkDeny, Sites: map[string][]string{"payments": {"api.example.com"}, "web/Deployment/web": {"api.example.com", "api.example.com:8443"}}}
	_, ps := networkFor(meshApps(), c, egressNetwork())
	got := fmt.Sprint(specOf(ps, "AuthorizationPolicy", egressSpace, "diamondkube-to-api.example.com")["rules"])
	want := "[map[from:[map[source:map[namespaces:[payments]]] map[source:map[principals:[*/ns/web/sa/default]]]] to:[map[operation:map[ports:[443]]]]] " +
		"map[from:[map[source:map[principals:[*/ns/web/sa/default]]]] to:[map[operation:map[ports:[8443]]]]] map[from:[map[source:map[notNamespaces:[old payments web]]]]]]"
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	n := 0
	for _, o := range ps {
		if o.GetKind() == "ServiceEntry" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("one website is one entry, not %d", n)
	}
}

// What can't work isn't opened, and the reason is there to read.
func TestEgressSaysWhyNot(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		change func(*Network, *Choices)
		ns     string
		site   string
		why    string
	}{
		{func(*Network, *Choices) {}, "old", "api.example.com", "isn't in the mesh"},
		{func(*Network, *Choices) {}, "web", "*.example.com", "whole name"},
		{func(*Network, *Choices) {}, "web", "taken.example.com", "ServiceEntry theirs in web"},
		{func(n *Network, _ *Choices) { n.istio.ambient = false }, "web", "api.example.com", "Istio in ambient mode"},
		{func(n *Network, _ *Choices) { n.waypoint = false }, "web", "api.example.com", "Gateway API"},
		{func(_ *Network, c *Choices) { c.Trial = true }, "web", "api.example.com", "can't be tried out"},
	} {
		n, c := egressNetwork(), Choices{Network: NetworkApp, Sites: map[string][]string{x.ns + "/Deployment/" + x.ns: {x.site}}}
		x.change(n, &c)
		rs, ps := networkFor(meshApps(), c, n)
		i := slices.IndexFunc(rs, func(r NamespaceNetwork) bool { return r.Namespace == x.ns })
		if l := rs[i].Lost; len(l) != 1 || !strings.Contains(l[0].Why, x.why) {
			t.Errorf("%s from %s: %+v", x.site, x.ns, l)
		}
		if slices.ContainsFunc(ps, func(o *unstructured.Unstructured) bool { return o.GetNamespace() == egressSpace }) || strings.Contains(fmt.Sprint(ps), egressSpace) {
			t.Errorf("%s from %s: nobody needs the gateway", x.site, x.ns)
		}
	}
}

func TestWaitsForTheEgressGateway(t *testing.T) {
	t.Parallel()
	o := &unstructured.Unstructured{Object: map[string]any{"kind": "ServiceEntry", "metadata": map[string]any{"name": "x"}, "status": map[string]any{
		"conditions": []any{map[string]any{"type": "istio.io/WaypointBound", "status": "True"}}}}}
	if notTaken(o) == "" {
		t.Error("without an address, lookups give the real one, and the network rules refuse that")
	}
	o.Object["status"].(map[string]any)["addresses"] = []any{map[string]any{"value": "240.240.0.1"}}
	if why := notTaken(o); why != "" {
		t.Error(why)
	}
}
