package guard

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
)

// The egress gateway. Without Cilium, network rules only know addresses, and a website's addresses
// change. With Istio in ambient mode, one proxy can make those connections for your apps:
//
//   - A ServiceEntry tells Istio about the website, and sends its calls to the proxy.
//   - An AuthorizationPolicy says which apps may use that website. They prove who they are.
//   - The network rules only let those apps reach the proxy, not the website's address.
//
// What's inside the connection stays encrypted from the app to the website.
const (
	egressSpace = "diamondkube-egress"
	egressDoor  = "egress"
	egressPort  = 15008
	waypoints   = "istio-waypoint" // Istio's kind of gateway for this
)

var (
	siteGVR  = schema.GroupVersionResource{Group: "networking.istio.io", Version: "v1", Resource: "serviceentries"}
	spaceGVR = schema.GroupVersionResource{Version: "v1", Resource: "namespaces"}
)

// asker is who may connect to a website: one app, or a whole namespace.
type asker struct {
	host string
	port int
	from any // the source, in Istio's words
}

// Lost is a website that someone allowed, and that doesn't work here now.
type Lost struct {
	For  string `json:"for"` // a namespace, or an app
	Site string `json:"site"`
	Why  string `json:"why"`
}

// readEgress finds the websites that Istio already knows, and whether it can make the gateway.
func (c *Cluster) readEgress(ctx context.Context, n *Network) error {
	if n.istio == nil {
		return nil
	}
	n.istio.sites = map[string]string{}
	_, err := c.each(ctx, siteGVR, func(o unstructured.Unstructured) {
		if ours(&o) {
			return
		}
		hosts, _, _ := unstructured.NestedStringSlice(o.Object, "spec", "hosts")
		for _, h := range hosts {
			n.istio.sites[h] = o.GetName() + " in " + o.GetNamespace()
		}
	})
	if apierrors.IsForbidden(err) { // an account made for an older version may not ask
		return nil
	}
	return err
}

// byGateway tells whether the egress gateway is the way to allow websites by name here.
func (n *Network) byGateway() bool { return n.cilium == nil && n.istio != nil && n.istio.ambient }

// noGateway says why a namespace can't use the egress gateway. Without a namespace, why nobody can.
func (n *Network) noGateway(ns string) string {
	switch {
	case !n.byGateway():
		return "Allowing single websites by name needs Cilium, or Istio in ambient mode."
	case !n.waypoint:
		return "Istio could allow single websites by name, but it needs the Gateway API for that, which is missing here."
	case n.trial:
		return "Websites by name go through a gateway in Istio. That isn't only a rule, so it can't be tried out."
	case ns != "" && n.istio.out[ns] != "":
		return n.istio.out[ns] + " Istio can only allow websites by name for apps in the mesh."
	}
	return ""
}

// refusesSite says why a website can't be allowed by name for a namespace, or returns "".
func (n *Network) refusesSite(ns, s string) string {
	if why := n.noNames(ns); why != "" || !n.byGateway() {
		return why
	}
	host, _, _ := strings.Cut(s, ":")
	if strings.HasPrefix(host, "*") {
		return "With Istio, a website needs its whole name. Only Cilium takes names with a star."
	}
	if by := n.istio.sites[host]; by != "" {
		return "Istio already sends this website's calls somewhere, because of the ServiceEntry " + by + ". Two would get in each other's way."
	}
	return ""
}

// lost lists what someone allowed in a namespace that doesn't work here now.
func (n *Network) lost(ns string, sites map[string][]string) (out []Lost) {
	for _, k := range slices.Sorted(maps.Keys(sites)) {
		if space, _, _ := strings.Cut(k, "/"); space != ns {
			continue
		}
		for _, s := range sites[k] {
			if _, _, ok := siteAddress(s); ok {
				continue
			}
			if why := n.refusesSite(ns, s); why != "" {
				out = append(out, Lost{k, s, why})
			}
		}
	}
	return out
}

// ask notes who may connect to websites through the gateway.
func (n *Network) ask(from []any, names []string) {
	for _, s := range names {
		host, at, ok := strings.Cut(s, ":")
		number := 443
		if ok {
			number, _ = strconv.Atoi(at)
		}
		n.asked = append(n.asked, asker{host, number, from[0]})
	}
}

// toGateway is the network rule for apps that use the gateway.
func toGateway() map[string]any {
	return map[string]any{"to": []any{map[string]any{
		"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": egressSpace}},
		"podSelector":       map[string]any{"matchLabels": map[string]any{gatewayName: egressDoor}},
	}}, "ports": []any{port(int64(egressPort), "TCP")}}
}

// egress makes the gateway, if anyone needs it. Istio sends every app in the mesh through it for these
// websites. So namespaces that we don't limit may use it freely, as they did without it.
func (n *Network) egress(closed []string) []*unstructured.Unstructured {
	if len(n.asked) == 0 {
		return nil
	}
	part := func(kind string, gvr schema.GroupVersionResource, name string, spec map[string]any) *unstructured.Unstructured {
		o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": gvr.GroupVersion().String(), "kind": kind,
			"metadata": map[string]any{"name": name, "labels": map[string]any{managedByLabel: managedBy}}, "spec": spec}}
		if kind != "Namespace" {
			o.SetNamespace(egressSpace)
		}
		return o
	}
	label := func(o *unstructured.Unstructured, k, v string) *unstructured.Unstructured {
		l := o.GetLabels()
		l[k] = v
		o.SetLabels(l)
		return o
	}
	pods := map[string]any{"matchLabels": map[string]any{gatewayName: egressDoor}}
	ps := []*unstructured.Unstructured{
		part("Namespace", spaceGVR, egressSpace, map[string]any{"finalizers": []any{"kubernetes"}}),
		// The gateway itself is closed too: only the mesh gets in, and the cloud's credentials stay out of reach.
		networkPolicy(egressSpace, policyPrefix+egressDoor, map[string]any{"podSelector": pods, "policyTypes": []any{"Ingress", "Egress"},
			"ingress": []any{map[string]any{"from": []any{map[string]any{"namespaceSelector": map[string]any{}}}, "ports": []any{port(int64(egressPort), "TCP")}}},
			"egress":  append(n.basics(false, false), outside(nil))}),
		label(part("Gateway", doorGVR, egressDoor, map[string]any{"gatewayClassName": waypoints, "listeners": []any{map[string]any{
			"name": "mesh", "port": int64(egressPort), "protocol": "HBONE", "allowedRoutes": map[string]any{"namespaces": map[string]any{"from": "Same"}}}}}),
			"istio.io/waypoint-for", "service"),
	}
	var free []any
	for _, ns := range slices.Compact(slices.Sorted(slices.Values(closed))) {
		free = append(free, ns)
	}
	byHost := map[string]map[int][]any{}
	for _, a := range n.asked {
		if byHost[a.host] == nil {
			byHost[a.host] = map[int][]any{}
		}
		if l := byHost[a.host][a.port]; !slices.ContainsFunc(l, func(x any) bool { return same(x, a.from) }) {
			byHost[a.host][a.port] = append(l, a.from)
		}
	}
	for _, host := range slices.Sorted(maps.Keys(byHost)) {
		// Istio only has to carry the connection. As TCP, it works for websites and databases alike.
		var ports, rules []any
		for _, p := range slices.Sorted(maps.Keys(byHost[host])) {
			ports = append(ports, map[string]any{"name": fmt.Sprintf("tcp-%d", p), "number": int64(p), "protocol": "TCP"})
			rules = append(rules, map[string]any{"from": byHost[host][p], "to": []any{map[string]any{"operation": map[string]any{"ports": []any{fmt.Sprint(p)}}}}})
		}
		rules = append(rules, map[string]any{"from": []any{map[string]any{"source": map[string]any{"notNamespaces": free}}}})
		name := policyPrefix + "to-" + strings.ReplaceAll(host, "_", "-")
		ps = append(ps,
			// Who may use it goes first, so that it's never open to all.
			access(egressSpace, name, map[string]any{"action": "ALLOW", "rules": rules,
				"targetRefs": []any{map[string]any{"group": siteGVR.Group, "kind": "ServiceEntry", "name": name}}}),
			label(part("ServiceEntry", siteGVR, name, map[string]any{"hosts": []any{host}, "location": "MESH_EXTERNAL", "resolution": "DNS", "ports": ports}),
				"istio.io/use-waypoint", egressDoor))
	}
	return ps
}

// gatewayTook waits until the egress gateway runs and knows every website. Before that, apps would be
// cut off from them.
func (c *Cluster) gatewayTook(ctx context.Context, ps []*unstructured.Unstructured) error {
	var waiting []*unstructured.Unstructured
	for _, o := range ps {
		if o.GetNamespace() == egressSpace && (o.GetKind() == "Gateway" || o.GetKind() == "ServiceEntry") {
			waiting = append(waiting, o)
		}
	}
	slow := ""
	for range 90 { // its image may still have to come
		if slow = ""; len(waiting) == 0 {
			return nil
		}
		for _, o := range waiting {
			cur, err := c.client(o).Get(ctx, o.GetName(), metav1.GetOptions{})
			if err != nil {
				return err
			}
			if why := notTaken(cur); why != "" {
				slow = why
				break
			}
		}
		if slow == "" {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return fmt.Errorf("the egress gateway isn't ready after 90 seconds, so websites by name wouldn't work: %s", slow)
}

// notTaken says what Istio still has to do for a part of the egress gateway.
func notTaken(o *unstructured.Unstructured) string {
	want := "Programmed"
	if o.GetKind() == "ServiceEntry" {
		want = "istio.io/WaypointBound"
		if l, _, _ := unstructured.NestedSlice(o.Object, "status", "addresses"); len(l) == 0 {
			return "Istio gave " + o.GetName() + " no address"
		}
	}
	l, _, _ := unstructured.NestedSlice(o.Object, "status", "conditions")
	for _, x := range l {
		if m, _ := x.(map[string]any); str(m, "type") == want {
			if str(m, "status") == "True" {
				return ""
			}
			return o.GetName() + ": " + str(m, "message")
		}
	}
	return "Istio hasn't answered for " + o.GetName()
}

// remove deletes one of our objects. The namespace of the egress gateway only goes if nothing else is
// in it. Then it just stops being ours.
func (c *Cluster) remove(ctx context.Context, o *unstructured.Unstructured) error {
	if o.GetKind() != "Namespace" {
		return c.client(o).Delete(ctx, o.GetName(), metav1.DeleteOptions{})
	}
	if o.GetName() != egressSpace {
		return errors.New("that namespace isn't ours to delete")
	}
	inside, err := c.kube.CoreV1().Pods(egressSpace).List(ctx, metav1.ListOptions{LabelSelector: gatewayName + "!=" + egressDoor})
	if err != nil {
		return err
	}
	apps, err := c.kube.AppsV1().Deployments(egressSpace).List(ctx, metav1.ListOptions{LabelSelector: gatewayName + "!=" + egressDoor})
	if err != nil {
		return err
	}
	if len(inside.Items)+len(apps.Items) > 0 {
		_, err = c.client(o).Patch(ctx, egressSpace, types.MergePatchType, []byte(`{"metadata":{"labels":{"`+managedByLabel+`":null}}}`), metav1.PatchOptions{FieldManager: managedBy})
		return err
	}
	return c.client(o).Delete(ctx, egressSpace, metav1.DeleteOptions{})
}

// afterLeaving waits until an earlier version of our namespace is gone. Nothing can be made in it before.
func (c *Cluster) afterLeaving(ctx context.Context) error {
	for range 90 {
		ns, err := c.kube.CoreV1().Namespaces().Get(ctx, egressSpace, metav1.GetOptions{})
		if apierrors.IsNotFound(err) || (err == nil && ns.DeletionTimestamp == nil) {
			return nil
		} else if err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
	return errors.New("the namespace " + egressSpace + " is still being deleted. Try again in a minute")
}
