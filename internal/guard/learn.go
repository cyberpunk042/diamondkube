package guard

import (
	"bytes"
	"cmp"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"

	"github.com/cyberpunk042/diamondkube/internal/traffic"
)

// Settings can't show every connection. So DiamondKube can also listen to the cluster's network for
// some days, and compare what it hears with what the settings say.

const (
	// TrafficNotes is the config map with what was learned.
	TrafficNotes = "diamondkube-traffic"
	// RelayVariable tells the learner where Hubble Relay is.
	RelayVariable = "DIAMONDKUBE_RELAY"

	learnerName  = "diamondkube-learner"
	trafficKey   = "traffic.json"
	meshPort     = 15008 // where Istio's ambient mode carries every call
	enableHubble = "cilium hubble enable"
)

//go:embed learner.yaml
var learnerYAML []byte

// ear is what a cluster has to listen with.
type ear struct {
	network string // Cilium, Calico, or "" for neither
	service *corev1.Service
	why     string // why it can't be used
	command string // that changes that
}

// ear finds what reports this cluster's connections, or says what's missing.
func (c *Cluster) ear(ctx context.Context) (*ear, error) {
	find := func(label string) (*corev1.Service, error) {
		l, err := c.kube.CoreV1().Services("").List(ctx, metav1.ListOptions{LabelSelector: label})
		if err != nil {
			return nil, fmt.Errorf("list services: %w", err)
		}
		for i := range l.Items {
			if len(l.Items[i].Spec.Ports) > 0 && len(l.Items[i].Spec.Selector) > 0 {
				return &l.Items[i], nil
			}
		}
		return nil, nil
	}
	if c.serves(ciliumGVR) {
		s, err := find("k8s-app=hubble-relay")
		switch {
		case err != nil:
			return nil, err
		case s == nil:
			return &ear{network: "Cilium", why: "Cilium can report every connection, but Hubble Relay isn't on.", command: enableHubble}, nil
		case s.Spec.Ports[0].Port == 443:
			return &ear{network: "Cilium", why: "Your Hubble Relay asks its callers for a certificate, and DiamondKube has none yet."}, nil
		}
		return &ear{network: "Cilium", service: s}, nil
	}
	s, err := c.kube.CoreV1().Services("calico-system").Get(ctx, "whisker", metav1.GetOptions{})
	if err == nil && len(s.Spec.Ports) > 0 {
		return &ear{network: "Calico", service: s}, nil
	}
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, err
	}
	return &ear{why: "This needs a network that reports its connections: Cilium with Hubble Relay, or Calico 3.30 or later with Whisker."}, nil
}

// Listen finds what reports the cluster's connections, for this computer.
func (c *Cluster) Listen(ctx context.Context) (traffic.Source, error) {
	e, err := c.ear(ctx)
	if err != nil {
		return nil, err
	}
	if e.service == nil {
		if e.command != "" {
			e.why += " Turn it on with: " + e.command
		}
		return nil, errors.New(e.why)
	}
	return &forwarded{c, e.service, e.network}, nil
}

// forwarded reaches the network's reports through Kubernetes itself, with the person's own rights. A
// new way for each call, because a pod can go away.
type forwarded struct {
	c       *Cluster
	service *corev1.Service
	network string
}

// Name of the network.
func (f *forwarded) Name() string { return f.network }

// Listen opens a way into the cluster, like kubectl port-forward, and listens through it.
func (f *forwarded) Listen(ctx context.Context, since time.Time, tell func(traffic.Report)) error {
	at, end, err := f.c.forward(ctx, f.service)
	if err != nil {
		return err
	}
	defer end()
	if f.network == "Cilium" {
		return traffic.Hubble{Address: at}.Listen(ctx, since, tell)
	}
	scheme := "http://"
	if f.service.Spec.Ports[0].Port == 8443 {
		scheme = "https://"
	}
	return traffic.Whisker{URL: scheme + at, Every: time.Minute}.Listen(ctx, since, tell)
}

// forward opens a port on this computer that leads to a pod of a service.
func (c *Cluster) forward(ctx context.Context, s *corev1.Service) (address string, end func(), err error) {
	pods, err := c.kube.CoreV1().Pods(s.Namespace).List(ctx, metav1.ListOptions{LabelSelector: labels.SelectorFromSet(s.Spec.Selector).String()})
	if err != nil {
		return "", nil, fmt.Errorf("list pods: %w", err)
	}
	i := slices.IndexFunc(pods.Items, func(p corev1.Pod) bool { return ready(&p) })
	if i < 0 {
		return "", nil, fmt.Errorf("no pod of %s in %s is ready", s.Name, s.Namespace)
	}
	p := pods.Items[i]
	u := c.kube.CoreV1().RESTClient().Post().Resource("pods").Namespace(p.Namespace).Name(p.Name).SubResource("portforward").URL()
	rt, up, err := spdy.RoundTripperFor(c.cfg)
	if err != nil {
		return "", nil, err
	}
	ws, err := portforward.NewSPDYOverWebsocketDialer(u, c.cfg)
	if err != nil {
		return "", nil, err
	}
	// Newer clusters take WebSocket, and older ones only SPDY
	d := portforward.NewFallbackDialer(ws, spdy.NewDialer(up, &http.Client{Transport: rt}, http.MethodPost, u), func(error) bool { return true })
	stop, open, failed := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	f, err := portforward.NewOnAddresses(d, []string{"127.0.0.1"}, []string{fmt.Sprintf("0:%d", targetPort(s.Spec.Ports[0], p))}, stop, open, io.Discard, io.Discard)
	if err != nil {
		return "", nil, err
	}
	go func() { failed <- f.ForwardPorts() }()
	select {
	case <-ctx.Done():
		close(stop)
		return "", nil, ctx.Err()
	case err := <-failed:
		return "", nil, fmt.Errorf("reach %s in %s: %w", p.Name, p.Namespace, err)
	case <-open:
	}
	ports, err := f.GetPorts()
	if err != nil {
		close(stop)
		return "", nil, err
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(ports[0].Local))), func() { close(stop) }, nil
}

// trafficMap keeps the notes in the learner's config map.
type trafficMap struct{ c *Cluster }

// TrafficInCluster is where the learner in the cluster keeps its notes.
func (c *Cluster) TrafficInCluster() traffic.Keeper { return trafficMap{c} }

// Load reads what was learned so far.
func (k trafficMap) Load(ctx context.Context) ([]byte, error) {
	m, err := k.c.kube.CoreV1().ConfigMaps(WatcherSpace).Get(ctx, TrafficNotes, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	return []byte(m.Data[trafficKey]), nil
}

// Save replaces what was learned.
func (k trafficMap) Save(ctx context.Context, b []byte) error {
	api := k.c.kube.CoreV1().ConfigMaps(WatcherSpace)
	m, err := api.Get(ctx, TrafficNotes, metav1.GetOptions{})
	if err != nil {
		return err
	}
	m.Data = map[string]string{trafficKey: string(b)}
	_, err = api.Update(ctx, m, metav1.UpdateOptions{FieldManager: managedBy})
	return err
}

// TrafficFile keeps the notes in a file, and says which cluster they are about.
type TrafficFile struct {
	Path string
	ID   string
}

// Load reads the notes. There are none yet if the file isn't there.
func (f TrafficFile) Load(ctx context.Context) ([]byte, error) {
	b, err := NotesFile(f.Path).Load(ctx)
	if err != nil || len(b) == 0 {
		return b, err
	}
	x, err := traffic.Read(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.Path, err)
	}
	if x.Cluster != f.ID {
		return nil, fmt.Errorf("%s is about another cluster. Name another file with -notes", f.Path)
	}
	return b, nil
}

// Save writes them.
func (f TrafficFile) Save(ctx context.Context, b []byte) error {
	return NotesFile(f.Path).Save(ctx, traffic.Mark(b, f.ID))
}

// TrafficIn is a file with notes about this cluster.
func (c *Cluster) TrafficIn(ctx context.Context, path string) (TrafficFile, error) {
	id, err := c.clusterID(ctx)
	return TrafficFile{path, id}, err
}

// learnerParts are the objects of the learner, with its image and the address that it listens to.
func learnerParts(image, relay string) ([]*unstructured.Unstructured, error) {
	var out []*unstructured.Unstructured
	d := yamlutil.NewYAMLOrJSONDecoder(bytes.NewReader(learnerYAML), 4096)
	for {
		o := &unstructured.Unstructured{}
		if err := d.Decode(&o.Object); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		mark(o)
		if o.GetKind() == "Deployment" {
			l, _, _ := unstructured.NestedSlice(o.Object, "spec", "template", "spec", "containers")
			ct := l[0].(map[string]any)
			ct["image"] = image
			ct["env"] = append(list(ct["env"]), map[string]any{"name": RelayVariable, "value": relay})
			if err := unstructured.SetNestedSlice(o.Object, l, "spec", "template", "spec", "containers"); err != nil {
				return nil, err
			}
		}
		out = append(out, o)
	}
}

// StartLearning puts the learner in the cluster. It goes on with the notes that are there.
func (c *Cluster) StartLearning(ctx context.Context) error {
	e, err := c.ear(ctx)
	if err != nil {
		return err
	}
	if e.network != "Cilium" || e.service == nil {
		return errors.New(cmp.Or(e.why, "with Calico, learning runs on your computer. Start it with: diamondkube learn"))
	}
	image, err := watcherRef(ctx)
	if err != nil {
		return err
	}
	parts, err := learnerParts(image, fmt.Sprintf("%s.%s.svc:%d", e.service.Name, e.service.Namespace, e.service.Spec.Ports[0].Port))
	if err != nil {
		return err
	}
	ns, err := c.kube.CoreV1().Namespaces().Get(ctx, WatcherSpace, metav1.GetOptions{})
	if err == nil && ns.Labels[managedByLabel] != managedBy {
		return fmt.Errorf("there is already a namespace called %s, and DiamondKube didn't make it", WatcherSpace)
	} else if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	if err := c.write(ctx, parts[0]); err != nil {
		return err
	}
	if err := c.welcome(ctx, parts); err != nil {
		return err
	}
	for _, o := range parts[1:] {
		if err := c.write(ctx, o); err != nil {
			return err
		}
	}
	return nil
}

// StopLearning takes the learner out again. What it learned stays, unless you want to forget it.
func (c *Cluster) StopLearning(ctx context.Context, forget bool) error {
	parts, err := learnerParts("", "")
	if err != nil {
		return err
	}
	slices.Reverse(parts)
	var errs []error
	for _, o := range parts {
		if o.GetKind() == "Namespace" || o.GetKind() == "ConfigMap" && !forget {
			continue
		}
		if err := c.watcherClient(o.GetKind(), o.GetNamespace()).Delete(ctx, o.GetName(), metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Learned is what the screen shows about the traffic.
type Learned struct {
	Network string `json:"network"`           // Cilium, Calico, or "" for neither
	Why     string `json:"why,omitempty"`     // why it can't listen
	Command string `json:"command,omitempty"` // that changes that
	Here    bool   `json:"here"`              // it learns on this computer, not in the cluster

	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Problem   string `json:"problem,omitempty"`

	// The rest is only there once there are notes.
	Since  time.Time `json:"since,omitzero"`
	Until  time.Time `json:"until,omitzero"`
	Heard  float64   `json:"heard"`  // hours
	Missed float64   `json:"missed"` // hours in between that nobody listened
	Lost   uint64    `json:"lost,omitempty"`
	Deaf   float64   `json:"deaf,omitempty"` // hours that a node didn't answer
	Full   bool      `json:"full,omitempty"`

	Known  int        `json:"known"` // connections that the settings explain
	Links  []SeenLink `json:"links"`
	Places []SeenSite `json:"places"`
	// Vague are the apps that connect to more places outside than we can name.
	Vague []string `json:"vague"`
	// NotRun are the jobs of which we didn't see a whole run, and Silent the apps that we saw nothing of.
	NotRun []IdleJob `json:"notRun"`
	Silent []string  `json:"silent"`
	// Unused are connections that the settings mention, but that nobody made.
	Unused []SeenLink `json:"unused"`
	Other  []string   `json:"other"` // that no rule of ours can open yet
}

// SeenLink is a connection that the settings don't show.
type SeenLink struct {
	Link
	Days    int       `json:"days,omitempty"`
	Last    time.Time `json:"last,omitzero"`
	Refused bool      `json:"refused,omitempty"`
	Ports   []int32   `json:"ports,omitempty"` // in Istio's mesh, we only see that it connects. One of these is the port
	Why     string    `json:"why,omitempty"`
}

// SeenSite is a place outside the cluster that an app connects to.
type SeenSite struct {
	App     string    `json:"app"`
	Site    string    `json:"site"`
	Names   []string  `json:"names,omitempty"`
	Days    int       `json:"days"`
	Last    time.Time `json:"last"`
	Refused bool      `json:"refused,omitempty"`
}

// IdleJob is a job that didn't run while we listened.
type IdleJob struct {
	App      string `json:"app"`
	Schedule string `json:"schedule"`
}

// Learned reads what was learned, in the cluster or in a file, and compares it with the settings.
func (c *Cluster) Learned(ctx context.Context, file string) (*Learned, error) {
	out := &Learned{Links: []SeenLink{}, Places: []SeenSite{}, Vague: []string{}, NotRun: []IdleJob{}, Silent: []string{}, Unused: []SeenLink{}, Other: []string{}}
	e, err := c.ear(ctx)
	if err != nil {
		return nil, err
	}
	out.Network, out.Why, out.Command, out.Here = e.network, e.why, e.command, e.network == "Calico"
	d, err := c.kube.AppsV1().Deployments(WatcherSpace).Get(ctx, learnerName, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("read the learner: %w", err)
	}
	if err == nil {
		out.Installed, out.Running = true, d.Status.ReadyReplicas > 0
		if !out.Running {
			if out.Problem, err = c.whyNotReady(ctx, learnerName); err != nil {
				return nil, err
			}
		}
	}
	b, err := c.book(ctx, file)
	if err != nil {
		out.Problem = cmp.Or(out.Problem, err.Error())
		return out, nil
	}
	if b == nil || len(b.Watched) == 0 {
		return out, nil
	}
	if out.Installed && out.Running && time.Since(b.Last()) > 5*time.Minute {
		out.Problem = "It runs, but it can't hear anything now. Look at its log: kubectl logs -n " + WatcherSpace + " deployment/" + learnerName
	}
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	pods, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	jobs, err := c.kube.BatchV1().Jobs("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	crons, err := c.kube.BatchV1().CronJobs("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list cronjobs: %w", err)
	}
	n, err := c.network(ctx, ws, true, nil)
	if err != nil {
		return nil, err
	}
	nodes, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	out.compare(b, n, ws, pods.Items, crons.Items, jobs.Items, podRanges(nodes.Items))
	return out, nil
}

// book finds the notes: the newest, if there are some in the cluster and some in a file.
func (c *Cluster) book(ctx context.Context, file string) (*traffic.Book, error) {
	var best *traffic.Book
	t, err := c.TrafficInCluster().Load(ctx)
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("read the learner's notes: %w", err)
	}
	if len(t) > 0 {
		if best, err = traffic.Read(t); err != nil {
			return nil, err
		}
	}
	if file == "" {
		return best, nil
	}
	if _, err := os.Stat(file); err != nil {
		return best, nil
	}
	f, err := c.TrafficIn(ctx, file)
	if err != nil {
		return nil, err
	}
	if t, err = f.Load(ctx); err != nil {
		if best != nil {
			return best, nil
		}
		return nil, err
	}
	if len(t) == 0 {
		return best, nil
	}
	b, err := traffic.Read(t)
	if err == nil && (best == nil || b.Last().After(best.Last())) {
		best = b
	}
	return best, err
}

// podRanges are the addresses that the nodes give to pods. A pod that's gone still had one of these.
func podRanges(nodes []corev1.Node) (out []netip.Prefix) {
	for _, x := range nodes {
		for _, s := range x.Spec.PodCIDRs {
			if p, err := netip.ParsePrefix(s); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

// appAt finds the app that one side of a connection is. It's "" for one that isn't there any more.
func appAt(s traffic.Side, ws []Workload) string {
	best, size := "", 0
	for _, w := range ws {
		if w.Namespace != s.Namespace {
			continue
		}
		if s.Name == w.Name && s.Kind == w.Kind {
			return w.id()
		}
		if len(w.Selector) > size && len(s.Labels) > 0 && labels.SelectorFromSet(w.Selector).Matches(labels.Set(s.Labels)) {
			best, size = w.id(), len(w.Selector)
		}
	}
	if best == "" && s.Pod != "" {
		for _, w := range ws {
			if w.Namespace == s.Namespace && (s.Pod == w.Name || strings.HasPrefix(s.Pod, w.Name+"-")) && len(w.Name) > size {
				best, size = w.id(), len(w.Name)
			}
		}
	}
	return best
}

// compare puts what was heard next to what the settings say, and next to the rules: what's used, what nobody
// used, and what would be cut off.
func (out *Learned) compare(b *traffic.Book, n *Network, ws []Workload, pods []corev1.Pod, crons []batchv1.CronJob, jobs []batchv1.Job, ranges []netip.Prefix) {
	heard, missed := b.Heard()
	out.Since, out.Until, out.Heard, out.Missed, out.Lost, out.Full = b.Since(), b.Last(), heard.Hours(), missed.Hours(), b.Lost, b.Full
	for _, s := range b.Deaf {
		out.Deaf += s.To.Sub(s.From).Hours()
	}
	byID, at := map[string]Workload{}, make([]string, len(b.Sides))
	for _, w := range ws {
		byID[w.id()] = w
	}
	for i, s := range b.Sides {
		if s.Place == traffic.App {
			at[i] = appAt(s, ws)
		}
	}
	inside := map[string]*corev1.Service{} // an address that belongs to a service isn't outside
	for _, s := range n.services {
		for _, ip := range s.Spec.ClusterIPs {
			inside[ip] = &s
		}
	}
	explained := explainer(n, ws, pods)
	byTool := func(id string) bool { t := toolOf(byID[id]); return t != nil && t.everyApp != "" }

	links, places, heardOf := map[Link]SeenLink{}, map[[2]string]SeenSite{}, map[string]bool{}
	vague, other := map[string]bool{}, map[string]bool{}
	later := func(a, b time.Time) time.Time {
		if a.After(b) {
			return a
		}
		return b
	}
	addLink := func(l traffic.Line, from, to string, port int32) {
		k := Link{From: from, To: to, Port: port}
		if port == meshPort {
			k.Port = 0
		}
		x, ok := links[k]
		if !ok {
			x.Link, x.Refused = k, l.Refused
			x.Seen = true
		}
		if l.Last.After(x.Last) { // it can be refused before you open it, and work after
			x.Refused = l.Refused
		}
		x.Days, x.Last = max(x.Days, l.Days), later(x.Last, l.Last)
		links[k] = x
	}
	for _, l := range b.Lines {
		from, to := at[l.From], at[l.To]
		heardOf[from], heardOf[to] = true, true
		a, z := b.Sides[l.From], b.Sides[l.To]
		if from == "" || from == to {
			continue // nobody that a rule could name, such as a visitor, a node or an app that's gone
		}
		if l.UDP {
			if l.Port != 53 && z.Place != traffic.Node {
				where := cmp.Or(l.Address, "somewhere")
				if z.Place == traffic.App {
					where = cmp.Or(z.Name, z.Pod, "an app") + " in " + z.Namespace
				}
				if to != "" {
					where = appInWords(to)
				}
				other[fmt.Sprintf("%s to %s, port %d of UDP", appInWords(from), where, l.Port)] = true
			}
			continue
		}
		switch {
		case to != "":
			addLink(l, from, to, l.Port)
		case a.Place == traffic.App && z.Place == traffic.App: // the cluster's own, or gone
			if clusterSpace(z.Namespace) && l.Port != 53 && !byTool(from) && !n.callsSpace(from, z.Namespace) {
				other[fmt.Sprintf("%s to %s in %s, port %d", appInWords(from), cmp.Or(z.Name, z.Pod, "a pod"), z.Namespace, l.Port)] = true
			}
		case z.Place != traffic.Outside:
		case l.Address == "":
			vague[from] = true
		case inside[l.Address] != nil:
		default:
			ip, err := netip.ParseAddr(l.Address)
			if err != nil || slices.ContainsFunc(ranges, func(p netip.Prefix) bool { return p.Contains(ip) }) {
				continue
			}
			site := netip.AddrPortFrom(ip, uint16(l.Port)).String()
			k := [2]string{from, site}
			x, ok := places[k]
			if !ok {
				x = SeenSite{App: from, Site: site, Refused: l.Refused}
			}
			if l.Last.After(x.Last) {
				x.Refused = l.Refused
			}
			x.Days, x.Last = max(x.Days, l.Days), later(x.Last, l.Last)
			for _, h := range l.Names {
				if l.Port != 443 {
					h = fmt.Sprintf("%s:%d", h, l.Port)
				}
				if !slices.Contains(x.Names, h) {
					x.Names = append(x.Names, h)
				}
			}
			places[k] = x
		}
	}
	for k, x := range links {
		if explained(k) || byTool(k.From) {
			out.Known++
			if !x.Refused {
				continue
			}
			x.Why = "Your settings mention it."
		}
		if k.Port == 0 {
			if slices.ContainsFunc(slices.Collect(maps.Keys(links)), func(o Link) bool { return o.From == k.From && o.To == k.To && o.Port != 0 }) {
				continue // also seen without the mesh, with its port
			}
			x.Ports = listens(byID[k.To])
			if len(x.Ports) == 1 {
				x.Port = x.Ports[0]
			}
		}
		out.Links = append(out.Links, x)
	}
	newest := func(a, b SeenLink) int {
		return cmp.Or(strings.Compare(a.From, b.From), strings.Compare(a.To, b.To), cmp.Compare(a.Port, b.Port))
	}
	slices.SortFunc(out.Links, newest)
	out.Places = append(out.Places, slices.SortedFunc(maps.Values(places), func(a, b SeenSite) int {
		return cmp.Or(strings.Compare(a.App, b.App), strings.Compare(a.Site, b.Site))
	})...)
	out.Vague = append(out.Vague, slices.Sorted(maps.Keys(vague))...)
	out.Other = append(out.Other, slices.Sorted(maps.Keys(other))...)

	jobless := map[string]bool{}
	for _, x := range crons {
		id := x.Namespace + "/CronJob/" + x.Name
		if _, ok := byID[id]; !ok || x.Spec.Suspend != nil && *x.Spec.Suspend {
			continue
		}
		jobless[id] = true
		for _, j := range jobs {
			o := metav1.GetControllerOf(&j)
			if o != nil && o.UID == x.UID && j.Status.StartTime != nil && j.Status.CompletionTime != nil && b.Covers(j.Status.StartTime.Time, j.Status.CompletionTime.Time) {
				delete(jobless, id)
			}
		}
		if jobless[id] {
			out.NotRun = append(out.NotRun, IdleJob{id, x.Spec.Schedule})
		}
	}
	for _, w := range ws {
		if id := w.id(); !heardOf[id] && !jobless[id] && !onItsNode(w) && w.Kind != "Job" {
			out.Silent = append(out.Silent, id)
		}
	}
	for k, by := range n.callers {
		s := n.services[k]
		if len(s.Spec.Selector) == 0 {
			continue
		}
		for id, why := range by {
			if byID[id].Name == "" || byTool(id) || jobless[id] {
				continue
			}
			for _, w := range ws {
				if w.Namespace == s.Namespace && w.id() != id && labels.SelectorFromSet(s.Spec.Selector).Matches(labels.Set(w.Labels)) &&
					!slices.ContainsFunc(slices.Collect(maps.Keys(links)), func(l Link) bool { return l.From == id && l.To == w.id() }) {
					out.Unused = append(out.Unused, SeenLink{Link: Link{From: id, To: w.id()}, Why: why})
				}
			}
		}
	}
	slices.SortFunc(out.Unused, newest)
	out.Unused = slices.CompactFunc(out.Unused, func(a, b SeenLink) bool { return a.Link == b.Link })
}

// callsSpace tells whether an app's settings mention a service of a namespace.
func (n *Network) callsSpace(id, ns string) bool {
	for k, by := range n.callers {
		if by[id] != "" && n.services[k].Namespace == ns {
			return true
		}
	}
	return false
}
