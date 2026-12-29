package guard

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// A way in lets visitors reach an app under a name, through a door that the cluster already has: a
// gateway, or an Ingress controller. We write the route. The rules that let only the door reach the app
// then follow from that route, like they do for the routes that you wrote yourself.

var (
	doorGVR      = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}
	doorClassGVR = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gatewayclasses"}
	routeGVR     = schema.GroupVersionResource{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "httproutes"}
	ingressGVR   = schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "ingresses"}
)

const (
	wayPrefix   = policyPrefix + "way-"
	gatewayDoor = "gateway/" // then namespace/name
	ingressDoor = "ingress/" // then the class
)

// Way is a way in for visitors.
type Way struct {
	Door string `json:"door"`
	Host string `json:"host"` // the name that visitors use
	To   string `json:"to"`   // the app, as namespace/kind/name
	Port int32  `json:"port"` // where the app listens
	// Cert names the secret with the certificate, for an Ingress. A gateway has its own.
	Cert string `json:"cert,omitempty"`
}

// WayState says how a way in works out in this cluster.
type WayState struct {
	Way
	Problem string   `json:"problem,omitempty"`
	Notes   []string `json:"notes,omitempty"`
}

// Door is something that can let visitors in.
type Door struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	// At is where it answers, if it says so.
	At []string `json:"at,omitempty"`

	listeners []listener
}

// listener is one entrance of a gateway: a port, a name, and who may use it.
type listener struct {
	name, protocol, host string
	from                 string // Same, All or Selector
	selector             labels.Selector
}

var (
	hostName   = regexp.MustCompile(`^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	objectName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
	doorName   = regexp.MustCompile(`^(gateway/[a-z0-9-]+|ingress)/[a-z0-9.-]+$`)
)

// validate tells why a way in can't be right, before the cluster is asked.
func (w Way) validate() error {
	switch {
	case !doorName.MatchString(w.Door):
		return fmt.Errorf("%q isn't a gateway or a kind of Ingress", w.Door)
	case !hostName.MatchString(w.Host) || len(w.Host) > 253:
		return fmt.Errorf("%q isn't a name for a website, such as shop.example.com", w.Host)
	case len(strings.Split(w.To, "/")) != 3:
		return fmt.Errorf("%q isn't an app", w.To)
	case w.Port < 1 || w.Port > 65535:
		return errors.New("a way in needs a port, from 1 to 65535")
	case w.Cert != "" && (!objectName.MatchString(w.Cert) || !strings.HasPrefix(w.Door, ingressDoor)):
		return errors.New("only an Ingress takes the name of a secret with a certificate")
	}
	return nil
}

// tidyWays sorts the ways and drops double ones, so that the same choices always give the same plan.
func tidyWays(in []Way) []Way {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.SortFunc(out, func(a, b Way) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
	return slices.Compact(out)
}

// name stays the same for the same way, so that applying again changes nothing.
func (w Way) name() string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s %s %s %d", w.Door, w.Host, w.To, w.Port))
	return wayPrefix + hex.EncodeToString(sum[:6])
}

func (w Way) words() string {
	return fmt.Sprintf("visitors of %s to %s, port %d", w.Host, appInWords(w.To), w.Port)
}

// doors reads what can let visitors in.
func (c *Cluster) doors(ctx context.Context, n *Network) error {
	classes := map[string]string{}
	if _, err := c.each(ctx, doorClassGVR, func(o unstructured.Unstructured) {
		classes[o.GetName()] = str(o.Object, "spec", "controllerName")
	}); err != nil && !apierrors.IsForbidden(err) {
		return err
	}
	n.waypoint = classes[waypoints] != ""
	if _, err := c.each(ctx, doorGVR, func(o unstructured.Unstructured) {
		if strings.HasSuffix(str(o.Object, "spec", "gatewayClassName"), "waypoint") { // that one is between apps
			return
		}
		d := Door{ID: gatewayDoor + o.GetNamespace() + "/" + o.GetName(), Title: "The gateway " + o.GetName() + " in " + o.GetNamespace()}
		// Many gateways get pods of their own. Others share those of their controller.
		if n.gates[o.GetNamespace()+"/"+o.GetName()] = frontOf(classes[str(o.Object, "spec", "gatewayClassName")]); n.fronts[d.ID] != nil {
			n.gates[o.GetNamespace()+"/"+o.GetName()] = d.ID
		}
		l, _, _ := unstructured.NestedSlice(o.Object, "spec", "listeners")
		for _, x := range l {
			m, _ := x.(map[string]any)
			y := listener{name: str(m, "name"), protocol: str(m, "protocol"), host: str(m, "hostname"), from: str(m, "allowedRoutes", "namespaces", "from")}
			if y.from == "" {
				y.from = "Same"
			}
			if s, ok, _ := unstructured.NestedMap(m, "allowedRoutes", "namespaces", "selector"); ok {
				y.selector = selectorOf(s)
			}
			d.listeners = append(d.listeners, y)
		}
		at, _, _ := unstructured.NestedSlice(o.Object, "status", "addresses")
		for _, x := range at {
			m, _ := x.(map[string]any)
			d.At = append(d.At, str(m, "value"))
		}
		n.doors = append(n.doors, d)
	}); err != nil && !apierrors.IsForbidden(err) { // an account made for an older version may not ask
		return err
	}
	spaces, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list namespaces: %w", err)
	}
	for _, x := range spaces.Items {
		n.labels[x.Name] = x.Labels
	}
	l, err := c.kube.NetworkingV1().IngressClasses().List(ctx, metav1.ListOptions{})
	if apierrors.IsForbidden(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list kinds of Ingress: %w", err)
	}
	for _, x := range l.Items {
		n.doors = append(n.doors, Door{ID: ingressDoor + x.Name, Title: "The Ingress controller " + x.Name})
		n.classes[x.Name] = frontOf(x.Spec.Controller)
		if x.Annotations[networkingv1.AnnotationIsDefaultIngressClass] == "true" {
			n.classes[""] = frontOf(x.Spec.Controller)
		}
	}
	return nil
}

// selectorOf reads which namespaces a gateway accepts. If that can't be read, it's none.
func selectorOf(m map[string]any) labels.Selector {
	s := &metav1.LabelSelector{}
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(m, s); err != nil {
		return labels.Nothing()
	}
	out, err := metav1.LabelSelectorAsSelector(s)
	if err != nil {
		return labels.Nothing()
	}
	return out
}

// front is a tool that lets visitors in with pods that all of its web routes share.
type front struct {
	name string
	// classes is how a kind of Ingress or of gateway names it. One that ends in "/" is the start of more.
	classes []string
	images  []string // its pods run all of these
}

// Read in each project's own code and manifests, December 2026.
var fronts = []front{
	{"ingress-nginx", []string{"k8s.io/ingress-nginx"}, []string{"ingress-nginx/controller"}},
	{"Traefik", []string{"traefik.io/"}, []string{"traefik"}},
	{"Traefik", nil, []string{"mirrored-library-traefik"}},
	{"Contour", []string{"projectcontour.io/"}, []string{"projectcontour/contour", "envoyproxy/envoy"}}, // not Contour's other pods, which only direct these
	{"Kong", []string{"ingress-controllers.konghq.com/kong", "konghq.com/kic-gateway-controller"}, []string{"kong"}},
	{"Kong", nil, []string{"kong/kong-gateway"}},
	{"HAProxy", []string{"haproxy.org/ingress-controller", "haproxy.org/ingress-controller/"}, []string{"haproxytech/kubernetes-ingress"}},
	{"NGINX", []string{"nginx.org/ingress-controller"}, []string{"nginx/nginx-ingress"}},
	{"NGINX", nil, []string{"nginx/nginx-ingress-controller"}}, // for NGINX Plus
}

// frontOf finds the tool behind a kind of Ingress or gateway. It's empty for one that we don't know.
func frontOf(class string) string {
	for _, f := range fronts {
		for _, c := range f.classes {
			if class == c || (strings.HasSuffix(c, "/") && strings.HasPrefix(class, c)) {
				return f.name
			}
		}
	}
	return ""
}

const (
	// gatewayName is the label that gateways put on their pods, whoever makes them.
	gatewayName = "gateway.networking.k8s.io/gateway-name"
	// Envoy Gateway keeps the pods of every gateway in its own namespace, and labels them like this.
	envoyGateName  = "gateway.envoyproxy.io/owning-gateway-name"
	envoyGateSpace = "gateway.envoyproxy.io/owning-gateway-namespace"
)

// gatewayOf returns the namespace/name of the gateway that a pod belongs to, or nothing.
func gatewayOf(p corev1.Pod) string {
	if n := p.Labels[envoyGateName]; n != "" { // first, because these pods have the other label too
		return p.Labels[envoyGateSpace] + "/" + n
	}
	if n := p.Labels[gatewayName]; n != "" {
		return p.Namespace + "/" + n
	}
	return ""
}

// findFronts looks where the pods run that let visitors in. They can be in the cluster's own namespaces,
// like the Traefik that K3s brings. On its node's network, a pod has no address of its own to name.
func (n *Network) findFronts(pods []corev1.Pod) {
	host := map[string]bool{}
	add := func(who string, p corev1.Pod) {
		if host[who] = host[who] || p.Spec.HostNetwork; host[who] {
			delete(n.fronts, who)
		} else if !slices.Contains(n.fronts[who], p.Namespace) {
			n.fronts[who] = append(n.fronts[who], p.Namespace)
			n.frontPods[who] = append(n.frontPods[who], p)
		}
	}
	for _, p := range pods {
		if p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed {
			continue
		}
		runs := func(image string) bool {
			return slices.ContainsFunc(p.Spec.Containers, func(c corev1.Container) bool { return fromImage(c.Image, []string{image}) })
		}
		for _, f := range fronts {
			if !slices.ContainsFunc(f.images, func(i string) bool { return !runs(i) }) {
				add(f.name, p)
			}
		}
		if g := gatewayOf(p); g != "" {
			add(gatewayDoor+g, p)
		}
	}
	for _, l := range n.fronts {
		slices.Sort(l)
	}
}

// letIn opens what lets visitors in, because that's what it's for. Its service doesn't always show it:
// a tunnel, or a load balancer of your own, can send visitors to one that's only for inside.
func (n *Network) letIn(pods ...corev1.Pod) {
	for _, p := range pods {
		for _, k := range slices.Sorted(maps.Keys(n.services)) {
			s := n.services[k]
			if s.Namespace != p.Namespace || len(s.Spec.Selector) == 0 || !labels.SelectorFromSet(s.Spec.Selector).Matches(labels.Set(p.Labels)) ||
				!slices.ContainsFunc(s.Spec.Ports, func(x corev1.ServicePort) bool {
					return !slices.ContainsFunc([]string{"webhook", "metrics", "admin", "status"}, func(own string) bool { return strings.Contains(x.Name, own) })
				}) {
				continue
			}
			n.use(s.Namespace, s.Name, "", "It lets visitors in.")
		}
	}
}

// throughIngress notes who connects to a service because of an Ingress. If we know the controller, it's
// only that one. Otherwise we can't tell where visitors come from.
func (n *Network) throughIngress(ns, service, class string) {
	who := cmp.Or(n.classes[class], "none")
	homes := n.fronts[who]
	if len(homes) > 0 {
		n.letIn(n.frontPods[who]...)
	}
	if len(homes) == 0 {
		n.use(ns, service, "", "A web route sends visitors to it.")
	}
	for _, from := range homes {
		n.use(ns, service, from, n.classes[class]+" sends visitors to it.")
	}
}

// behind finds the service that sends calls to a port of an app, and the service's own port for it.
func (n *Network) behind(w Workload, target int32) (string, int32) {
	named := map[string]bool{} // what the app calls this port
	cs, _, _ := unstructured.NestedSlice(w.Pod, "spec", "containers")
	for _, x := range cs {
		ports, _, _ := unstructured.NestedSlice(x.(map[string]any), "ports")
		for _, y := range ports {
			if p, _ := y.(map[string]any); fmt.Sprint(p["containerPort"]) == fmt.Sprint(target) && str(p, "name") != "" {
				named[str(p, "name")] = true
			}
		}
	}
	best, at := "", int32(0)
	for _, s := range n.services {
		if s.Namespace != w.Namespace || len(s.Spec.Selector) == 0 || !labels.SelectorFromSet(s.Spec.Selector).Matches(labels.Set(w.Labels)) || (best != "" && s.Name > best) {
			continue
		}
		for _, p := range s.Spec.Ports {
			if p.Protocol != "" && p.Protocol != corev1.ProtocolTCP {
				continue
			}
			if t := p.TargetPort; t.IntVal == target || (t.StrVal != "" && named[t.StrVal]) || (t.IntVal == 0 && t.StrVal == "" && p.Port == target) {
				best, at = s.Name, p.Port
				break
			}
		}
	}
	return best, at
}

// takes tells whether a listener accepts a route for this name from this namespace.
func (l listener) takes(home, ns, host string, labelsOf map[string]map[string]string) (space, name bool) {
	switch l.from {
	case "All":
		space = true
	case "Same":
		space = home == ns
	case "Selector":
		space = l.selector != nil && l.selector.Matches(labels.Set(labelsOf[ns]))
	}
	rest, wide := strings.CutPrefix(l.host, "*.")
	bare := strings.TrimPrefix(host, "*.")
	return space, l.host == "" || l.host == host || (wide && strings.HasSuffix(bare, "."+rest)) || (wide && host == l.host)
}

// way works one out: what to write, or why it can't be.
func (n *Network) way(w Way, byID map[string]Workload) (*unstructured.Unstructured, WayState, string) {
	s := WayState{Way: w}
	fail := func(format string, a ...any) (*unstructured.Unstructured, WayState, string) {
		s.Problem = fmt.Sprintf(format, a...)
		return nil, s, ""
	}
	i := slices.IndexFunc(n.doors, func(d Door) bool { return d.ID == w.Door })
	if i < 0 {
		return fail("%s isn't there now.", strings.Replace(w.Door, "/", " ", 1))
	}
	to, ok := byID[w.To]
	if !ok {
		return fail("%s isn't there now.", appInWords(w.To))
	}
	if clusterSpace(to.Namespace) {
		return fail("%s belongs to the cluster itself.", appInWords(w.To))
	}
	service, at := n.behind(to, w.Port)
	if service == "" {
		how := fmt.Sprintf("Add one in %s for the pods with %s.", to.Namespace, labels.Set(to.Selector))
		if to.Kind == "Deployment" { // kubectl can't do this for most other kinds
			how = fmt.Sprintf("Make it with: kubectl expose deployment/%s -n %s --port=%d", to.Name, to.Namespace, w.Port)
		}
		return fail("No service sends calls to port %d of %s, and every way in needs one. %s", w.Port, to.Name, how)
	}
	d := n.doors[i]
	note := func(format string, a ...any) { s.Notes = append(s.Notes, fmt.Sprintf(format, a...)) }
	meta := map[string]any{"name": w.name(), "namespace": to.Namespace, "labels": map[string]any{managedByLabel: managedBy}, "annotations": map[string]any{linkNote: w.words()}}
	if class, ok := strings.CutPrefix(w.Door, ingressDoor); ok {
		spec := map[string]any{"ingressClassName": class, "rules": []any{map[string]any{"host": w.Host, "http": map[string]any{"paths": []any{map[string]any{
			"path": "/", "pathType": "Prefix", "backend": map[string]any{"service": map[string]any{"name": service, "port": map[string]any{"number": int64(at)}}}}}}}}}
		if w.Cert != "" {
			spec["tls"] = []any{map[string]any{"hosts": []any{w.Host}, "secretName": w.Cert}}
		} else {
			note("Visitors connect without encryption of your own. Fill in a secret with a certificate for %s to change that.", w.Host)
		}
		if len(n.fronts[cmp.Or(n.classes[class], "none")]) == 0 {
			note(anyoneToo, to.Name)
		}
		return &unstructured.Unstructured{Object: map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "Ingress", "metadata": meta, "spec": spec}}, s, service
	}
	home, name, _ := strings.Cut(strings.TrimPrefix(w.Door, gatewayDoor), "/")
	var secret, plain, names []string
	space := false
	for _, l := range d.listeners {
		okSpace, okName := l.takes(home, to.Namespace, w.Host, n.labels)
		space = space || okSpace
		if okSpace && l.host != "" {
			names = append(names, l.host)
		}
		switch {
		case !okSpace || !okName:
		case l.protocol == "HTTPS":
			secret = append(secret, l.name)
		case l.protocol == "HTTP":
			plain = append(plain, l.name)
		}
	}
	if len(n.fronts[cmp.Or(n.gates[home+"/"+name], "none")]) == 0 {
		note(anyoneToo, to.Name)
	}
	use := secret
	switch {
	case !space:
		return fail("This gateway doesn't accept routes from %s. Its settings decide that, under allowedRoutes.", to.Namespace)
	case len(secret)+len(plain) == 0 && len(names) > 0:
		return fail("This gateway only takes these names: %s.", strings.Join(names, ", "))
	case len(secret)+len(plain) == 0:
		return fail("This gateway has no part that takes websites.")
	case len(secret) == 0:
		use = plain
		note("This gateway has no certificate for %s, so visitors connect without encryption.", w.Host)
	case len(plain) > 0:
		note("Only with encryption (https). The gateway's part without it doesn't get this route.")
	}
	var parents []any
	for _, l := range use {
		parents = append(parents, map[string]any{"group": doorGVR.Group, "kind": "Gateway", "namespace": home, "name": name, "sectionName": l})
	}
	spec := map[string]any{"parentRefs": parents, "hostnames": []any{w.Host}, "rules": []any{map[string]any{
		"matches":     []any{map[string]any{"path": map[string]any{"type": "PathPrefix", "value": "/"}}},
		"backendRefs": []any{map[string]any{"group": "", "kind": "Service", "name": service, "port": int64(at), "weight": int64(1)}}}}}
	return &unstructured.Unstructured{Object: map[string]any{"apiVersion": routeGVR.GroupVersion().String(), "kind": "HTTPRoute", "metadata": meta, "spec": spec}}, s, service
}

const anyoneToo = "We can't tell which pods make the connection for visitors, so this port of %s opens to everyone in the network rules."

// addWays reads the ways in that you chose as if their routes were already there. So all rules fit them.
func (n *Network) addWays(ways []Way, ws []Workload) (routes []route) {
	byID := map[string]Workload{}
	for _, w := range ws {
		byID[w.id()] = w
	}
	for _, w := range ways {
		o, _, service := n.way(w, byID)
		if o == nil {
			continue
		}
		if class, ok := strings.CutPrefix(w.Door, ingressDoor); ok {
			n.throughIngress(o.GetNamespace(), service, class)
			continue
		}
		routes = append(routes, route{namespace: o.GetNamespace(), name: o.GetName(), targets: []string{service + "." + o.GetNamespace()}, gateways: []string{strings.TrimPrefix(w.Door, gatewayDoor)}})
	}
	return routes
}

// waysFor returns the routes to write, and how each way works out.
func (n *Network) waysFor(ways []Way, ws []Workload) (ps []*unstructured.Unstructured, states []WayState) {
	states = []WayState{}
	byID := map[string]Workload{}
	for _, w := range ws {
		byID[w.id()] = w
	}
	for _, w := range ways {
		o, s, _ := n.way(w, byID)
		if o != nil {
			ps = append(ps, o)
		}
		states = append(states, s)
	}
	return ps, states
}

// routesTaken waits until the gateways took our routes. A controller that says nothing isn't an error:
// some are slow. One that says no is.
func (c *Cluster) routesTaken(ctx context.Context, ps []*unstructured.Unstructured) (silent []string, err error) {
	waiting := map[string]*unstructured.Unstructured{}
	for _, o := range ps {
		if o.GetKind() == "HTTPRoute" {
			waiting[key(o)] = o
		}
	}
	refused := ""
	for range 20 {
		refused = ""
		for k, o := range waiting {
			cur, err := c.client(o).Get(ctx, o.GetName(), metav1.GetOptions{})
			if err != nil {
				return nil, err
			}
			want, _, _ := unstructured.NestedSlice(o.Object, "spec", "parentRefs")
			taken, why := answered(cur, len(want))
			if why != "" {
				refused = o.GetAnnotations()[linkNote] + ": " + why
			} else if taken {
				delete(waiting, k)
			}
		}
		if len(waiting) == 0 {
			return nil, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	if refused != "" { // it had the time to change its mind
		return nil, fmt.Errorf("the gateway refused the route for %s", refused)
	}
	for _, o := range waiting {
		silent = append(silent, o.GetAnnotations()[linkNote])
	}
	slices.Sort(silent)
	return silent, nil
}

// answered reads what the gateway says about a route.
func answered(o *unstructured.Unstructured, want int) (taken bool, refused string) {
	parents, _, _ := unstructured.NestedSlice(o.Object, "status", "parents")
	yes := 0
	for _, x := range parents {
		m, _ := x.(map[string]any)
		l, _ := m["conditions"].([]any)
		good := 0
		for _, y := range l {
			cond, _ := y.(map[string]any)
			if gen, ok := cond["observedGeneration"].(int64); ok && gen < o.GetGeneration() {
				continue
			}
			if t := str(cond, "type"); t == "Accepted" || t == "ResolvedRefs" {
				if str(cond, "status") == "True" {
					good++
				} else {
					refused = str(cond, "message")
					if refused == "" {
						refused = str(cond, "reason")
					}
				}
			}
		}
		if good == 2 {
			yes++
		}
	}
	return yes >= want, refused
}
