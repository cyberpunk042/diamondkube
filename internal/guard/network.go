package guard

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var networkGVR = schema.GroupVersionResource{Group: "networking.k8s.io", Version: "v1", Resource: "networkpolicies"}

var meshes = []struct {
	name string
	gvr  schema.GroupVersionResource
}{
	{"Istio", accessGVR},
	{"Linkerd", admitGVR},
}

// Network protection levels. Separate includes Cloud, and Deny includes both.
const (
	NetworkOff      = "Off"
	NetworkCloud    = "Cloud"
	NetworkSeparate = "Separate"
	NetworkDeny     = "Deny"
)

const (
	cloudPolicy    = policyPrefix + "no-cloud-credentials"
	separatePolicy = policyPrefix + "same-namespace-only"
	openPrefix     = policyPrefix + "open-"

	// Cloud providers hand out a node's credentials here, to anything that asks.
	cloudAddress  = "169.254.169.254"
	cloudAddress6 = "fd00:ec2::254"
)

// Opening is a service that must stay reachable from other namespaces.
type Opening struct {
	Service string `json:"service"`
	// From lists the namespaces that may connect. Empty means everyone.
	From []string `json:"from"`
	Why  string   `json:"why"`
}

// NamespaceNetwork is the preview of the network limits in one namespace.
type NamespaceNetwork struct {
	Namespace   string    `json:"namespace"`
	Separate    bool      `json:"separate"`
	SeparateWhy string    `json:"separateWhy,omitempty"` // why it isn't separated
	Cloud       bool      `json:"cloud"`
	CloudWhy    string    `json:"cloudWhy,omitempty"` // why cloud credentials aren't blocked
	Open        []Opening `json:"open"`
	OnNode      []string  `json:"onNode,omitempty"` // apps that use their node's network, where no rule applies

	Tools   []string `json:"tools,omitempty"` // such as cert-manager
	Ask     string   `json:"ask,omitempty"`   // what only a person can know
	Deny    bool     `json:"deny"`            // refuses every outgoing connection that isn't listed
	DenyWhy string   `json:"denyWhy,omitempty"`
	Exits   []Exit   `json:"exits,omitempty"`
	// Apps has a rule for each app. AppsWhy says why it doesn't, if you asked for that.
	Apps    []AppNetwork `json:"apps,omitempty"`
	AppsWhy string       `json:"appsWhy,omitempty"`
	Outside bool         `json:"outside,omitempty"` // may connect to anything outside the cluster
	Sites   []string     `json:"sites,omitempty"`   // web addresses that its settings mention
	ByName  []string     `json:"byName,omitempty"`  // websites that it may connect to
	Lost    []Lost       `json:"lost,omitempty"`    // websites that you allowed, but that don't work here now
	Blind   []string     `json:"blind,omitempty"`   // apps that look up names where we can't see it
}

// use is one side that needs a service, and how we know.
type use struct {
	from, why string // from "" means everyone
	proxy     bool   // it's one of Istio's own proxies
}

// Network is what the cluster shows about who connects to whom.
type Network struct {
	services  map[string]corev1.Service      // by namespace/name
	uses      map[string][]use               // by namespace/name of the service
	foreign   map[string]string              // namespaces with network rules of their own. "" is the whole cluster
	standard  map[string]bool                // the ones in foreign that are ordinary Kubernetes rules
	guarded   map[string]map[string][]string // parts of Argo CD and Kafka that brought rules of their own about who may connect: by namespace, the label that names them and its values
	doors     []Door                         // what can let visitors in
	classes   map[string]string              // the tool behind each kind of Ingress, if we know it. "" is the usual one
	gates     map[string]string              // the tool behind each gateway, by namespace/name, or the gateway itself if it has pods of its own
	asked     []asker                        // who connects through the egress gateway
	waypoint  bool                           // Istio can make an egress gateway
	trial     bool                           // the rules are only tried out
	fronts    map[string][]string            // where a known controller's pods run. None if a rule can't name them
	frontPods map[string][]corev1.Pod        // and one pod of each kind there
	labels    map[string]map[string]string   // of each namespace, if a gateway may ask for them
	shared    map[string]string              // namespaces that something we can't pin down connects to
	cloud     map[string]string              // namespaces that need the cloud's credentials. "" is the whole cluster

	tools       map[string]toolFacts
	collectors  []string           // namespaces that collect metrics. "" is a node
	metrics     map[string]metrics // namespaces they collect from. "" is the whole cluster
	solver      bool               // cert-manager proves to a certificate service that a site is yours
	cilium      *cilium
	calico      bool // it takes rules for the whole cluster
	calicoTrial bool // and rules that are only tried out
	calicoOld   bool // Calico is there, but without the API for that
	active      bool // our own network rules are on

	// Name servers that aren't pods behind a service, see names.go.
	servers     []address              // that every app may use
	ownServers  map[string][]ownServer // that apps of a namespace name themselves
	asksNode    map[string][]Workload  // apps that ask their node's name servers
	toldByNodes []string               // what the kubelets said
	nodeIPs     map[string]bool

	ownIdentity map[string]bool // namespaces with an identity of their own at the cloud
	podIdentity map[string]bool // namespaces that get it from Amazon's agent on the node

	// The rest is only read for "deny by default".
	spaces    []string                     // every namespace
	dns       []string                     // the services that answer name lookups
	dnsCache  bool                         // each node has its own DNS cache
	api       []address                    // where Kubernetes answers
	onNode    map[string]bool              // services whose pods use their node's network
	portNames map[string]map[string]int32  // what the pods behind a service call their ports
	talks     map[string]string            // namespaces that use Kubernetes
	appTalks  map[string]string            // the same for single apps, as namespace/kind/name
	pieces    []Piece                      // of infrastructure, and who uses them
	given     []Link                       // connections that a database needs, and that no address shows
	run       map[string]string            // namespaces where an operator that we know runs a database
	copies    map[string]string            // databases that exchange data with a place outside, and why we think so
	unknown   map[string]string            // and those where we couldn't find that operator
	callers   map[string]map[string]string // by service, the apps that call it, and why we think so
	wide      map[string]string            // namespaces that work with the whole cluster
	mesh      string                       // why a mesh stops us
	istio     *istio
	linkerd   *linkerd
	future    bool                   // Kyverno can add rules to new namespaces
	outside   map[string][]string    // web addresses that a namespace's settings mention
	system    map[string][]systemPod // what runs in the cluster's own namespaces
	dnsPorts  []int32                // where the cluster's own name server asks further
	fetches   map[string][]int32     // ports of registries outside the cluster, by who reads from them
}

func newNetwork() *Network {
	return &Network{services: map[string]corev1.Service{}, uses: map[string][]use{}, foreign: map[string]string{}, guarded: map[string]map[string][]string{}, run: map[string]string{}, unknown: map[string]string{}, copies: map[string]string{}, classes: map[string]string{}, gates: map[string]string{}, fronts: map[string][]string{}, frontPods: map[string][]corev1.Pod{}, labels: map[string]map[string]string{}, standard: map[string]bool{},
		shared: map[string]string{}, cloud: map[string]string{}, onNode: map[string]bool{}, portNames: map[string]map[string]int32{}, talks: map[string]string{}, appTalks: map[string]string{}, callers: map[string]map[string]string{}, wide: map[string]string{},
		outside: map[string][]string{}, tools: map[string]toolFacts{}, metrics: map[string]metrics{}, ownIdentity: map[string]bool{}, podIdentity: map[string]bool{}, system: map[string][]systemPod{}, fetches: map[string][]int32{}, ownServers: map[string][]ownServer{}, asksNode: map[string][]Workload{}, nodeIPs: map[string]bool{}}
}

// Facts is everything a plan needs besides the apps' own definitions.
type Facts struct {
	Keeper  *keeper // what limits running apps. Nil means KubeArmor
	Seen    Seen
	Network *Network
	Images  ImageFacts
	// Held are the exceptions that saved policies hold. The check uses those, not new ones.
	Held *[]Exception
	// Refused are the images that attackers know how to break into, if the choices refuse those.
	Refused []refusedImage
	// Scanned are the images that were scanned, if new ones have to wait for that.
	Scanned []scannedImage
	// The image-list baselines belong to this read, not to the public plan or its digest.
	refusedBaseline, scannedBaseline imageListBaseline
	// Exempt are the policies of ours that an exception of Kyverno's is about. Kubernetes knows no such exceptions, so it
	// would refuse what they let in.
	Exempt []string
}

// Facts reads the evidence the choices need. It changes nothing.
func (c *Cluster) Facts(ctx context.Context, ws []Workload, ch Choices) (Facts, error) {
	seen, err := c.Seen(ctx)
	if err != nil {
		return Facts{}, err
	}
	f := Facts{Seen: seen}
	if ch.Runtime != RuntimeOff && ch.Runtime != "" {
		if f.Keeper, _, err = c.keeper(ctx); err != nil {
			return f, err
		}
	}
	if (ch.Network != NetworkOff && ch.Network != "") || (ch.Mesh != MeshOff && ch.Mesh != "") {
		if f.Network, err = c.network(ctx, ws, ch.denies(), &ch); err != nil {
			return f, err
		}
	}
	if f.Network != nil && ch.Images != ImagesOff && len(ch.SignedPlaces) > 0 {
		ns, err := c.kyvernoNamespace(ctx)
		if err != nil {
			return f, err
		}
		f.Network.registries(ch.SignedPlaces, ns, "Kyverno reads image signatures from it.")
		for _, p := range ch.SignedPlaces {
			f.Network.fetch(ns, p)
		}
	}
	if f.Network != nil {
		var images []string
		for _, w := range ws {
			images = append(images, podImages(w.Pod)...)
		}
		// The nodes download from it before an app starts. A node isn't in any namespace.
		f.Network.registries(images, "", "Your nodes download images from it.")
		for _, w := range ws {
			if isScan(w) {
				f.Network.registries(images, w.Namespace, w.Operator+" scans the images in it.")
			}
		}
	}
	if ch.refusesExploited() {
		if f.Refused, f.refusedBaseline, err = c.refused(ctx); err != nil {
			return f, err
		}
	}
	if ch.scansFirst() {
		if f.Scanned, f.scannedBaseline, err = c.scanned(ctx); err != nil {
			return f, err
		}
	}
	if ch.Lock == LockOn {
		l, err := c.exceptions(ctx)
		if err != nil {
			return f, err
		}
		for _, o := range l {
			f.Exempt = append(f.Exempt, exempts(o)...)
		}
	}
	f.Images, err = c.imageFacts(ctx, ws, ch)
	return f, err
}

func mentionedIn(ns string) string {
	if ns == "" {
		return " mentions it, and connects as its node."
	}
	return " in " + ns + " mentions it."
}

// use notes that a namespace connects to a service. An empty from means everyone.
func (n *Network) use(ns, name, from, why string) {
	k := ns + "/" + name
	if from != ns && !slices.ContainsFunc(n.uses[k], func(u use) bool { return u.from == from }) {
		n.uses[k] = append(n.uses[k], use{from: from, why: why})
	}
}

var hostname = regexp.MustCompile(`[a-z0-9-]+(\.[a-z0-9-]+)+`)

// mentions records every "service.namespace" address in some text.
func (n *Network) mentions(text, from, source string) bool {
	return n.connects(text, from, source+mentionedIn(from))
}

// connects notes that a namespace connects to each service that a text names.
func (n *Network) connects(text, from, why string) (found bool) {
	for _, h := range hostname.FindAllString(text, -1) {
		parts := strings.Split(h, ".")
		for i := range len(parts) - 1 {
			if _, ok := n.services[parts[i+1]+"/"+parts[i]]; ok {
				n.use(parts[i+1], parts[i], from, why)
				found = true
			}
		}
	}
	return found
}

// fetch notes the port of a registry that isn't in this cluster.
func (n *Network) fetch(from, place string) {
	host, _, _ := strings.Cut(place, "/")
	host, number, _ := strings.Cut(host, ":")
	for _, s := range n.services {
		if s.Spec.ClusterIP == host || host == s.Name+"."+s.Namespace || strings.HasPrefix(host, s.Name+"."+s.Namespace+".svc") {
			return
		}
	}
	n.fetches[from] = append(n.fetches[from], 443) // also for logs of signatures, and where a registry keeps its files
	if v, err := strconv.ParseInt(number, 10, 32); err == nil {
		n.fetches[from] = append(n.fetches[from], int32(v))
	}
}

// registries keeps a registry that runs in this cluster open to Kyverno. Without it, Kyverno
// couldn't read any signature, and would refuse every signed app.
//
// It also keeps them open to a scanner. Otherwise scanning would stop without a word.
func (n *Network) registries(places []string, from, why string) {
	for _, p := range places {
		host, _, _ := strings.Cut(p, "/")
		host, _, _ = strings.Cut(host, ":")
		for _, s := range n.services {
			if s.Spec.ClusterIP == host || host == s.Name+"."+s.Namespace || strings.HasPrefix(host, s.Name+"."+s.Namespace+".svc") {
				n.use(s.Namespace, s.Name, from, why)
			}
		}
	}
}

// str reads text from inside an object. It's empty if it isn't there.
func str(o map[string]any, path ...string) string {
	s, _, _ := unstructured.NestedString(o, path...)
	return s
}

const byKubernetes = "Kubernetes itself connects to it."

// network reads who connects to whom. For a plan, ch holds the ways in that you want. Those count
// instead of the ones that we wrote before.
func (c *Cluster) network(ctx context.Context, ws []Workload, deny bool, ch *Choices) (*Network, error) {
	n := newNetwork()
	all := metav1.ListOptions{}
	// each lists an optional kind of object. A cluster without that kind has none.
	each := func(group, version, resource string, f func(unstructured.Unstructured)) error {
		gvr := schema.GroupVersionResource{Group: group, Version: version, Resource: resource}
		if !c.serves(gvr) {
			return nil
		}
		l, err := c.dyn.Resource(gvr).List(ctx, all)
		if apierrors.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("list %s: %w", resource, err)
		}
		for _, o := range l.Items {
			f(o)
		}
		return nil
	}

	svcs, err := c.kube.CoreV1().Services("").List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list services: %w", err)
	}
	for _, s := range svcs.Items {
		n.services[s.Namespace+"/"+s.Name] = allCopies(s)
	}
	for _, s := range svcs.Items {
		if opensOutside(s) {
			n.use(s.Namespace, s.Name, "", "It's open outside the cluster.")
		}
		if s.Annotations["prometheus.io/scrape"] == "true" {
			n.metricsFrom(s.Namespace, s.Name+" is marked for Prometheus.", false)
		}
		n.mentions(s.Spec.ExternalName, s.Namespace, "The service "+s.Name)
	}

	var noted []string // name servers that the nodes told somebody who may ask them
	// Network policies add up, so ours could loosen stricter ones. Leave those namespaces alone.
	own := func(o unstructured.Unstructured) {
		_, forNodes, _ := unstructured.NestedMap(o.Object, "spec", "nodeSelector") // Cilium's rules for the nodes themselves
		if ours(&o) {
			n.active = true
			if x := o.GetAnnotations()[serversNote]; x != "" {
				noted = strings.Split(x, ",")
			}
		} else if part := argoPart(o); part != "" {
			n.guard(o.GetNamespace(), partName, part)
		} else if part := strimziPart(o); part != "" {
			n.guard(o.GetNamespace(), strimziName, part)
		} else if !calicoOwn(o) && !forNodes {
			n.foreign[o.GetNamespace()] = "It already has network rules, such as " + o.GetName() + ". Adding ours could loosen them."
			n.standard[o.GetNamespace()] = o.GetAPIVersion() == networkGVR.GroupVersion().String()
		}
	}
	service := func(ref map[string]any, ok bool, _ error) {
		if ok {
			n.use(str(ref, "namespace"), str(ref, "name"), "", byKubernetes)
		}
	}
	hooks := func(o unstructured.Unstructured) {
		l, _, _ := unstructured.NestedSlice(o.Object, "webhooks")
		for _, w := range l {
			service(unstructured.NestedMap(w.(map[string]any), "clientConfig", "service"))
		}
	}
	var webRoutes, istioRoutes []route
	gateway := func(o unstructured.Unstructured) {
		if ch != nil && ours(&o) {
			return
		}
		x := route{namespace: o.GetNamespace(), name: o.GetName()}
		parents, _, _ := unstructured.NestedSlice(o.Object, "spec", "parentRefs")
		for _, y := range parents {
			ref := y.(map[string]any)
			ns := str(ref, "namespace")
			if ns == "" {
				ns = x.namespace
			}
			if str(ref, "kind") == "Service" { // between apps
				x.gateways, x.hosts = append(x.gateways, "mesh"), append(x.hosts, str(ref, "name")+"."+ns)
			} else {
				x.gateways = append(x.gateways, ns+"/"+str(ref, "name"))
			}
		}
		rules, _, _ := unstructured.NestedSlice(o.Object, "spec", "rules")
		for _, r := range rules {
			refs, _, _ := unstructured.NestedSlice(r.(map[string]any), "backendRefs")
			for _, b := range refs {
				ref := b.(map[string]any)
				ns := str(ref, "namespace")
				if ns == "" {
					ns = o.GetNamespace()
				}
				x.targets = append(x.targets, str(ref, "name")+"."+ns)
			}
		}
		webRoutes = append(webRoutes, x)
	}
	monitor := func(o unstructured.Unstructured) {
		why := "Prometheus collects metrics from it (" + o.GetName() + ")."
		if everywhere, _, _ := unstructured.NestedBool(o.Object, "spec", "namespaceSelector", "any"); everywhere {
			n.metricsFrom("", why, true)
		}
		names, _, _ := unstructured.NestedStringSlice(o.Object, "spec", "namespaceSelector", "matchNames")
		for _, ns := range append(names, o.GetNamespace()) {
			n.metricsFrom(ns, why, true)
		}
	}
	for _, x := range []struct {
		group, version, resource string
		f                        func(unstructured.Unstructured)
	}{
		{networkGVR.Group, networkGVR.Version, networkGVR.Resource, own},
		{ciliumGVR.Group, ciliumGVR.Version, ciliumGVR.Resource, own},
		{ciliumWideGVR.Group, ciliumWideGVR.Version, ciliumWideGVR.Resource, own},
		{"admissionregistration.k8s.io", "v1", "validatingwebhookconfigurations", hooks},
		{"admissionregistration.k8s.io", "v1", "mutatingwebhookconfigurations", hooks},
		{"apiregistration.k8s.io", "v1", "apiservices", func(o unstructured.Unstructured) {
			service(unstructured.NestedMap(o.Object, "spec", "service"))
		}},
		{"apiextensions.k8s.io", "v1", "customresourcedefinitions", func(o unstructured.Unstructured) {
			service(unstructured.NestedMap(o.Object, "spec", "conversion", "webhook", "clientConfig", "service"))
		}},
		{"gateway.networking.k8s.io", "v1", "httproutes", gateway},
		{"gateway.networking.k8s.io", "v1", "grpcroutes", gateway},
		{"networking.istio.io", "v1", "virtualservices", func(o unstructured.Unstructured) { istioRoutes = append(istioRoutes, virtualService(o)) }},
		{"monitoring.coreos.com", "v1", "servicemonitors", monitor},
		{"monitoring.coreos.com", "v1", "podmonitors", monitor},
	} {
		if err := each(x.group, x.version, x.resource, x.f); err != nil {
			return nil, err
		}
	}
	for _, resource := range []string{"networkpolicies", "globalnetworkpolicies"} {
		if gvr, ok := c.calicoReads(resource); ok {
			if err := each(gvr.Group, gvr.Version, gvr.Resource, own); err != nil {
				return nil, err
			}
			n.calicoOld = true
		}
	}
	n.calico, n.calicoTrial = c.serves(calicoGVR), c.serves(calicoStagedGVR) && c.serves(stagedGVR)
	n.calicoOld = n.calicoOld && !n.calico
	x, err := c.readCilium(ctx)
	if err != nil {
		return nil, err
	}
	n.useCilium(x)

	pods, err := c.kube.CoreV1().Pods("").List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	if ch != nil {
		if err := c.nameFacts(ctx, n, ws, pods.Items, noted); err != nil {
			return nil, fmt.Errorf("find the name servers: %w", err)
		}
	}
	n.findFronts(pods.Items)
	if err := c.doors(ctx, n); err != nil {
		return nil, err
	}
	ings, err := c.kube.NetworkingV1().Ingresses("").List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list ingresses: %w", err)
	}
	for _, i := range ings.Items {
		if ch != nil && i.Labels[managedByLabel] == managedBy {
			continue
		}
		class := i.Annotations["kubernetes.io/ingress.class"]
		if i.Spec.IngressClassName != nil {
			class = *i.Spec.IngressClassName
		}
		if b := i.Spec.DefaultBackend; b != nil && b.Service != nil {
			n.throughIngress(i.Namespace, b.Service.Name, class)
		}
		for _, r := range i.Spec.Rules {
			if r.HTTP == nil {
				continue
			}
			for _, p := range r.HTTP.Paths {
				if p.Backend.Service != nil {
					n.throughIngress(i.Namespace, p.Backend.Service.Name, class)
				}
			}
		}
	}

	sas, err := c.kube.CoreV1().ServiceAccounts("").List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list service accounts: %w", err)
	}
	for _, s := range sas.Items {
		if s.Annotations["eks.amazonaws.com/role-arn"] != "" || s.Annotations["azure.workload.identity/client-id"] != "" {
			n.ownIdentity[s.Namespace] = true
		}
		if s.Annotations["iam.gke.io/gcp-service-account"] != "" {
			n.cloud[s.Namespace] = "The service account " + s.Name + " gets its Google Cloud access from there."
		}
	}
	for _, p := range pods.Items {
		if usesPodIdentity(p) {
			n.ownIdentity[p.Namespace], n.podIdentity[p.Namespace] = true, true
		}
	}
	n.findTools(ws)
	for _, x := range toolSettings {
		if err := each(x.gvr.Group, x.gvr.Version, x.gvr.Resource, func(o unstructured.Unstructured) { n.configured(x.tool, x.at, o) }); err != nil {
			return nil, err
		}
	}
	n.injected(ws)
	// A mesh can carry connections over a port of its own, which our openings wouldn't include.
	if n.istio, err = c.readIstio(ctx, n, pods.Items); err != nil {
		return nil, err
	}
	if err := c.readEgress(ctx, n); err != nil {
		return nil, err
	}
	if n.linkerd, err = c.readLinkerd(ctx, n, pods.Items); err != nil {
		return nil, err
	}
	for _, m := range meshes {
		if c.serves(m.gvr) && n.meshName() != m.name {
			n.mesh = "This cluster has parts of " + m.name + ", but we couldn't find what controls it. It can carry connections over its own port."
			if n.meshName() != "" {
				n.mesh = "This cluster has both Istio and Linkerd. DiamondKube can't tell which of them carries a connection."
			}
			n.shared[""] = n.mesh
		}
	}
	for _, p := range pods.Items {
		if p.Annotations["prometheus.io/scrape"] == "true" {
			n.metricsFrom(p.Namespace, "It has pods that are marked for Prometheus.", false)
		}
		for _, ct := range p.Spec.Containers {
			for _, port := range ct.Ports {
				if port.HostPort != 0 && !p.Spec.HostNetwork {
					n.shared[p.Namespace] = p.Name + " is reached through a port on its node."
				}
			}
		}
	}

	for _, w := range ws {
		if w.Operator != "" && w.runner == nil && !isScan(w) && !quietOperator(w) { // nobody connects to a scan
			n.shared[w.Namespace] = w.Name + " is run by an operator (" + w.Operator + "), which may connect from another namespace."
		}
		b, err := json.Marshal(w.Pod)
		if err != nil {
			return nil, err
		}
		from := w.Namespace
		if host, _, _ := unstructured.NestedBool(w.Pod, "spec", "hostNetwork"); host {
			from = "" // it connects as its node, which no rule can name
		}
		n.mentions(string(b), from, w.Name)
		n.sites(string(b), w.Namespace)
	}
	cms, err := c.kube.CoreV1().ConfigMaps("").List(ctx, all)
	if err != nil {
		return nil, fmt.Errorf("list config maps: %w", err)
	}
	for _, m := range cms.Items {
		for _, k := range slices.Sorted(maps.Keys(m.Data)) {
			n.mentions(m.Data[k], m.Namespace, "The settings "+m.Name)
			n.sites(m.Data[k], m.Namespace)
			if m.Namespace == "kube-system" && strings.HasPrefix(m.Name, "coredns") {
				n.dnsPorts = append(n.dnsPorts, nameServerPorts(m.Data[k])...)
			}
			if slices.Contains(n.tools[m.Namespace].names, vault) {
				n.unseals(m.Namespace, m.Data[k])
			}
		}
	}
	if ch != nil {
		webRoutes = append(webRoutes, n.addWays(ch.Ways, ws)...)
	}
	if err := c.followRoutes(ctx, n, webRoutes, istioRoutes, pods.Items); err != nil {
		return nil, err
	}
	n.collected()
	if deny {
		n.future = c.serves(generatingGVR)
		slices.Sort(n.dnsPorts)
		n.dnsPorts, n.system = slices.Compact(n.dnsPorts), systemPods(pods.Items)
		var choices Choices
		if ch != nil {
			choices = *ch
		}
		if err := c.denyFacts(ctx, n, ws, pods.Items, choices); err != nil {
			return nil, err
		}
	}
	n.findCallers(ws, cms.Items)
	if err := c.findCopies(ctx, n); err != nil {
		return nil, err
	}
	n.findPieces(ws, cms.Items)
	return n, nil
}

// onNode names the apps of a namespace that use their node's network. Network policies skip those.
func onNode(ws []Workload, ns string) (out []string) {
	for _, w := range ws {
		if host, _, _ := unstructured.NestedBool(w.Pod, "spec", "hostNetwork"); host && w.Namespace == ns {
			out = append(out, w.Name)
		}
	}
	return out
}

// networkFor works out the network limits for every namespace that has apps.
const siteWhy = "You allowed it. Others stay out of reach."

// networkFor writes the network rules, and says for each namespace what stays open and why.
func networkFor(ws []Workload, c Choices, n *Network) ([]NamespaceNetwork, []*unstructured.Unstructured) {
	out := []NamespaceNetwork{}
	if n == nil || c.Network == NetworkOff {
		return out, nil
	}
	var ps []*unstructured.Unstructured
	reason := func(ns string, ms ...map[string]string) string {
		if slices.Contains(c.AuditNamespaces, ns) {
			return "You chose to only report in " + ns + ". Network rules can't only report, so this one is off."
		}
		for _, m := range ms {
			for _, k := range []string{"", ns} {
				if m[k] != "" {
					return m[k]
				}
			}
		}
		return ""
	}
	n.asked, n.trial = nil, c.Trial
	var closed []string                              // may not connect outside the cluster freely
	loose := map[string]*unstructured.Unstructured{} // and those that may
	var spaces []string
	for _, w := range ws {
		spaces = append(spaces, w.Namespace)
	}
	if c.denies() {
		spaces = append(spaces, n.spaces...) // the empty ones too, so that nothing starts open there
	}
	slices.Sort(spaces)
	spaces = slices.Compact(spaces)
	byID, opened := map[string]Workload{}, n.opened(c.Links)
	for _, w := range ws {
		byID[w.id()] = w
	}
	wide := n.openForCopies(c)
	byApp := map[string]bool{} // the namespaces where each app gets a rule
	for _, ns := range spaces {
		byApp[ns] = c.Network == NetworkApp && !clusterSpace(ns) && n.notByApp(ns, ws) == "" && reason(ns, n.foreign, n.shared, map[string]string{"": n.cloud[""]}, wide) == "" && n.mesh == "" && n.findsNames()
	}
	for _, ns := range spaces {
		if clusterSpace(ns) {
			continue
		}
		r := NamespaceNetwork{Namespace: ns, Open: []Opening{}, OnNode: onNode(ws, ns), Tools: n.tools[ns].names, Ask: n.tools[ns].ask}
		if c.denies() {
			r.DenyWhy = reason(ns, n.foreign, map[string]string{"": n.mesh}, map[string]string{"": n.cloud[""]}, wide)
			if r.DenyWhy == "" && !n.findsNames() {
				r.DenyWhy = "We couldn't find the service that looks up names, so every app would be cut off."
			}
			r.Sites = n.outside[ns]
			if r.Deny = r.DenyWhy == ""; r.Deny {
				r.Outside = slices.Contains(c.Outside, ns)
				var addresses, names []string
				if !r.Outside {
					addresses, names = n.sitesOf(ns, c.Sites[ns])
					r.Lost = n.lost(ns, c.Sites)
					r.Blind = n.blind(ns, c.Sites)
					r.ByName = slices.Concat(addresses, names)
				}
				exits, o := n.exits(ns, r.Outside, byApp[ns])
				r.Exits = exits
				if n.cilium != nil {
					if x := n.reachOnCilium(ns, byApp[ns]); x != nil {
						ps = append(ps, x)
					}
				}
				if r.Outside || len(n.tools[ns].needs) > 0 {
					loose[ns] = o
				} else {
					closed = append(closed, ns)
				}
				if len(names) > 0 && n.byGateway() {
					n.ask(fromMesh(ns), names)
					spec := o.Object["spec"].(map[string]any)
					spec["egress"] = append(spec["egress"].([]any), toGateway())
				} else if len(names) > 0 {
					ps = append(ps, n.allowSites(ns, names))
				}
				if len(addresses) > 0 {
					spec := o.Object["spec"].(map[string]any)
					spec["egress"] = append(spec["egress"].([]any), toAddresses(addresses)...)
				}
				if len(r.ByName) > 0 {
					for _, s := range r.ByName {
						r.Exits = append(r.Exits, Exit{s, siteWhy})
					}
				}
				ps = append(ps, o)
			}
		}
		if r.CloudWhy = reason(ns, n.foreign, n.cloud); r.Deny {
			r.Cloud = r.CloudWhy == ""
		} else if r.CloudWhy == "" && n.cilium != nil {
			r.Cloud, ps = true, append(ps, refuseCloud(ns, n.asksCloud(ns)))
		} else if r.CloudWhy == "" {
			r.Cloud = true
			var names []any
			if n.asksCloud(ns) {
				names = toServers([]address{{cloudAddress, 53}})
			}
			ps = append(ps, n.noteServers(networkPolicy(ns, cloudPolicy, map[string]any{
				"podSelector": map[string]any{}, "policyTypes": []any{"Egress"},
				"egress": append([]any{map[string]any{"to": []any{
					map[string]any{"namespaceSelector": map[string]any{}},
					map[string]any{"ipBlock": map[string]any{"cidr": "0.0.0.0/0", "except": []any{cloudAddress + "/32"}}},
					map[string]any{"ipBlock": map[string]any{"cidr": "::/0", "except": []any{cloudAddress6 + "/128"}}},
				}}}, names...),
			})))
		}
		if c.Network == NetworkSeparate || c.denies() {
			if r.SeparateWhy = reason(ns, n.foreign, n.shared); r.SeparateWhy == "" {
				r.Separate = true
				open, exceptions := n.openings(ns, byApp)
				r.Open = open
				// Exceptions go first, so that nothing is cut off in between.
				ps = append(ps, exceptions...)
				if o, p := n.allowMetrics(ns); o != nil {
					r.Open, ps = append(r.Open, *o), append(ps, p)
				}
				if n.solver {
					ps = append(ps, allowSolver(ns))
				}
				if n.istio != nil && n.istio.ambient {
					ps = append(ps, allowHealthChecks(ns))
				}
				if n.linkerd != nil && n.linkerd.viz != "" && n.linkerd.viz != ns {
					ps = append(ps, n.allowDashboard(ns))
				}
				if byApp[ns] {
					var own []*unstructured.Unstructured
					r.Apps, own = n.appRules(ns, ws, byApp, opened, c.Sites)
					ps = append(ps, own...)
				} else {
					ps = append(ps, besides(ns, n.guarded[ns]))
					if len(n.guarded[ns][partName]) > 0 {
						r.Open = append(r.Open, Opening{Service: "Its parts", From: []string{"whoever Argo CD's own rules let in"}, Why: "It brings strict ones along, so those stay as they are."})
					}
				}
			}
			if c.Network == NetworkApp && !byApp[ns] {
				r.AppsWhy = cmp.Or(r.SeparateWhy, r.DenyWhy, n.notByApp(ns, ws))
			}
		}
		open, exits, own := n.linkRules(ns, byID, opened, r.Separate, r.Deny, byApp[ns] && r.Separate)
		r.Open, r.Exits, ps = append(r.Open, open...), append(r.Exits, exits...), append(ps, own...)
		if r.Deny && !r.Outside && (!byApp[ns] || !r.Separate) {
			exits, own := n.siteRules(ns, ws, c.Sites)
			r.Exits, ps = append(r.Exits, exits...), append(ps, own...)
		}
		if r.Deny {
			ps = append(ps, denyAll(ns, r.Separate))
		}
		out = append(out, r)
	}
	n.overMesh(ps)
	// Istio also sends the calls of namespaces that may connect anywhere through the gateway.
	if door := n.egress(closed); door != nil {
		for ns, o := range loose {
			if n.istio.out[ns] == "" {
				spec := o.Object["spec"].(map[string]any)
				spec["egress"] = append(spec["egress"].([]any), toGateway())
			}
		}
		ps = append(door, ps...) // its namespace has to be there first
	}
	return out, ps
}

// openings returns the services of a namespace that others use, and a policy for each. Where apps have
// rules of their own, those allow the callers that are apps too.
func (n *Network) openings(ns string, byApp map[string]bool) ([]Opening, []*unstructured.Unstructured) {
	out := []Opening{}
	var ps []*unstructured.Unstructured
	for _, k := range slices.Sorted(maps.Keys(n.uses)) {
		s, ok := n.services[k]
		if !ok || s.Namespace != ns || len(s.Spec.Selector) == 0 {
			continue
		}
		o := Opening{Service: s.Name, From: []string{}, Why: n.uses[k][0].why}
		for _, u := range n.uses[k] {
			if u.from == "" {
				o.From, o.Why = []string{}, u.why
				break
			}
			if !byApp[ns] || !byApp[u.from] {
				o.From = append(o.From, u.from)
			}
		}
		if len(o.From) == 0 && !slices.ContainsFunc(n.uses[k], func(u use) bool { return u.from == "" }) {
			continue
		}
		sort.Strings(o.From)

		rule := map[string]any{}
		if len(o.From) > 0 {
			rule["from"] = []any{fromSpaces(o.From)}
		}
		if ports := podPorts(s); ports != nil {
			rule["ports"] = ports
		}
		labels := map[string]any{}
		for k, v := range s.Spec.Selector {
			labels[k] = v
		}
		out = append(out, o)
		ps = append(ps, networkPolicy(ns, openPrefix+s.Name, map[string]any{
			"podSelector": map[string]any{"matchLabels": labels}, "policyTypes": []any{"Ingress"}, "ingress": []any{rule},
		}))
	}
	return out, ps
}

// networkPolicy makes an ordinary network rule, with our label.
func networkPolicy(ns, name string, spec map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": networkGVR.GroupVersion().String(), "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": name, "namespace": ns, "labels": map[string]any{managedByLabel: managedBy}},
		"spec":     spec,
	}}
}
