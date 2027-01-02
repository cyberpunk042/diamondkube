package guard

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"

	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

var policyGVR = schema.GroupVersionResource{Group: "policies.kyverno.io", Version: "v1", Resource: "validatingpolicies"}

// Cluster is a connection to one Kubernetes cluster.
type Cluster struct {
	Context string
	kube    kubernetes.Interface
	dyn     dynamic.Interface
	cfg     *rest.Config

	mutation sync.Mutex // one policy-changing operation at a time on this instance

	mu    sync.Mutex
	brand string         // what to call what we make, from the saved setup. Empty means the default.
	seen  []refusedImage // since the program started. A scanner forgets an image once nobody uses it
}

// SetBrand tells the cluster what to call what it makes, from a saved setup. The mark never
// changes; only the names do. Empty, or the default, leaves everything as it always was.
func (c *Cluster) SetBrand(name string) {
	if name == brandDefault {
		name = ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.brand = name
}

// brandPrefix is the prefix the cluster's own names carry, or the default's.
func (c *Cluster) brandPrefix() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return prefixOf(cmp.Or(c.brand, brandDefault))
}

// brandName is the brand the cluster's namespace and objects carry, or the default's.
func (c *Cluster) brandName() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return cmp.Or(c.brand, brandDefault)
}

// brandOfRecord tells the cluster what a saved setup calls what it makes, so the read-only paths
// (the check, the export, the watcher, the gate, the fleet) look in the right namespace and under
// the right names instead of the default's. The generation paths that already carry the record set
// it too; calling it twice is harmless.
func (c *Cluster) brandOfRecord(r *Record) {
	if r != nil {
		c.SetBrand(r.Answers.Name)
	}
}

// warnings passes on what the cluster says about our requests, each thing once. That a kind of Kyverno's is old
// isn't worth saying: we read those on purpose, and step 2 explains it.
type warnings struct {
	mu   sync.Mutex
	told map[string]bool
}

// HandleWarningHeader is how client-go gives us one.
func (w *warnings) HandleWarningHeader(code int, _, text string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if code != 299 || text == "" || w.told[text] || strings.HasPrefix(text, "kyverno.io/") && strings.Contains(text, "deprecated") {
		return
	}
	w.told[text] = true
	fmt.Fprintln(os.Stderr, "Your cluster says:", text)
}

// Connect uses the normal kubeconfig rules. Empty arguments mean the defaults.
func Connect(kubeconfig, kubeContext string) (*Cluster, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = kubeconfig
	cc := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{CurrentContext: kubeContext})
	cfg, err := cc.ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("read kubeconfig: %w", err)
	}
	if kubeContext == "" {
		raw, err := cc.RawConfig()
		if err != nil {
			return nil, err
		}
		kubeContext = raw.CurrentContext
	}
	return connectConfig(cfg, kubeContext)
}

// ConnectInCluster requires the pod service account; never falls back to a local kubeconfig.
func ConnectInCluster() (*Cluster, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return nil, fmt.Errorf("read in-cluster configuration: %w", err)
	}
	return connectConfig(cfg, "in-cluster")
}

// connectConfig applies the common client transport and constructs both API clients.
func connectConfig(cfg *rest.Config, kubeContext string) (*Cluster, error) {
	cfg.Dial = dial
	cfg.WarningHandler = &warnings{told: map[string]bool{}}
	cfg.UserAgent, cfg.QPS, cfg.Burst = managedBy, 100, 200
	k, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	d, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Cluster{Context: kubeContext, kube: k, dyn: d, cfg: cfg}, nil
}

// Workload is anything that creates pods.
type Workload struct {
	Namespace string         `json:"namespace"`
	Kind      string         `json:"kind"`
	Name      string         `json:"name"`
	Pod       map[string]any `json:"-"` // the pod's definition, as {"spec": …}
	// Selector finds its pods. It is empty when nothing identifies them.
	Selector map[string]string `json:"-"`
	// Operator is the kind of custom object that manages it, such as a database, if any.
	Operator string `json:"-"`
	// Tool is what installed it, if that would undo or lose a direct change.
	Tool string `json:"-"`
	// Annotations are those of its pods.
	Annotations map[string]string `json:"-"`
	Labels      map[string]string `json:"-"`
	// Added is what Istio puts into its pods as they start, by the list it goes in.
	Added map[string][]any `json:"-"`

	group  string  // of the custom object that manages it
	runner *runner // the operator that runs this database, if we know how it works
}

// installer recognises tools that keep an app the way their own files say.
func installer(m metav1.ObjectMeta) string {
	has := func(k string) bool { return m.Labels[k] != "" || m.Annotations[k] != "" }
	switch {
	case has("argocd.argoproj.io/tracking-id"), has("argocd.argoproj.io/instance"):
		return argoCD
	case has("kustomize.toolkit.fluxcd.io/name"), has("helm.toolkit.fluxcd.io/name"):
		return "Flux"
	case has("meta.helm.sh/release-name"), m.Labels[managedByLabel] == "Helm":
		return "Helm"
	}
	return ""
}

// Workloads lists everything that creates pods, outside system namespaces.
func (c *Cluster) Workloads(ctx context.Context) ([]Workload, error) {
	var out []Workload
	nss, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list namespaces: %w", err)
	}
	// Nothing new can be created in a namespace that is being deleted, so leave its apps out.
	leaving := map[string]bool{}
	for _, n := range nss.Items {
		leaving[n.Name] = n.DeletionTimestamp != nil
	}
	add := func(m metav1.ObjectMeta, kind string, spec corev1.PodSpec, podLabels, notes map[string]string, sel *metav1.LabelSelector) error {
		// A workload owned by another one is already covered by its owner.
		owner, operator, group := metav1.GetControllerOf(&m), "", ""
		if owner != nil {
			switch group, _, _ = strings.Cut(owner.APIVersion, "/"); group {
			case "apps", "batch", "v1":
				return nil
			}
			operator = owner.Kind // we don't read custom objects, so nothing else covers it
		}
		if operator == "" && podLabels["application"] == "spilo" { // Zalando's operator usually doesn't say that it owns them
			operator = "postgresql"
		}
		if leaving[m.Namespace] || slices.Contains(systemNamespaces, m.Namespace) || strings.HasPrefix(m.Namespace, testPrefix) || strings.HasPrefix(m.GenerateName, testPrefix) {
			return nil
		}
		s, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&spec)
		if err != nil {
			return err
		}
		all := podLabels
		// The app's own selector stays the same between versions, so prefer it.
		if sel != nil && len(sel.MatchLabels) > 0 && len(sel.MatchExpressions) == 0 {
			podLabels = sel.MatchLabels
		}
		out = append(out, Workload{Namespace: m.Namespace, Kind: kind, Name: m.Name, Pod: map[string]any{"spec": s}, Selector: podLabels, Operator: operator, Tool: installer(m), Annotations: notes, Labels: all, group: group})
		return nil
	}
	o := metav1.ListOptions{}
	apps, batch, all := c.kube.AppsV1(), c.kube.BatchV1(), metav1.NamespaceAll
	deps, err := apps.Deployments(all).List(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("list deployments: %w", err)
	}
	sets, err := apps.StatefulSets(all).List(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("list statefulsets: %w", err)
	}
	dss, err := apps.DaemonSets(all).List(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("list daemonsets: %w", err)
	}
	rss, err := apps.ReplicaSets(all).List(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("list replicasets: %w", err)
	}
	crons, err := batch.CronJobs(all).List(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("list cronjobs: %w", err)
	}
	jobs, err := batch.Jobs(all).List(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	pods, err := c.kube.CoreV1().Pods(all).List(ctx, o)
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	var errs []error
	for _, x := range deps.Items {
		errs = append(errs, add(x.ObjectMeta, "Deployment", x.Spec.Template.Spec, x.Spec.Template.Labels, x.Spec.Template.Annotations, x.Spec.Selector))
	}
	for _, x := range sets.Items {
		errs = append(errs, add(x.ObjectMeta, "StatefulSet", x.Spec.Template.Spec, x.Spec.Template.Labels, x.Spec.Template.Annotations, x.Spec.Selector))
	}
	for _, x := range dss.Items {
		errs = append(errs, add(x.ObjectMeta, "DaemonSet", x.Spec.Template.Spec, x.Spec.Template.Labels, x.Spec.Template.Annotations, x.Spec.Selector))
	}
	for _, x := range rss.Items {
		errs = append(errs, add(x.ObjectMeta, "ReplicaSet", x.Spec.Template.Spec, x.Spec.Template.Labels, x.Spec.Template.Annotations, x.Spec.Selector))
	}
	for _, x := range crons.Items {
		t := x.Spec.JobTemplate.Spec.Template
		errs = append(errs, add(x.ObjectMeta, "CronJob", t.Spec, t.Labels, t.Annotations, nil))
	}
	for _, x := range jobs.Items {
		if x.Labels[managedByLabel] == scannerLabel { // scanJobs has them, also while none runs
			continue
		}
		if x.Status.CompletionTime == nil {
			errs = append(errs, add(x.ObjectMeta, "Job", x.Spec.Template.Spec, x.Spec.Template.Labels, x.Spec.Template.Annotations, nil))
		}
	}
	for _, x := range pods.Items {
		if x.Status.Phase != corev1.PodSucceeded && x.Status.Phase != corev1.PodFailed {
			errs = append(errs, add(x.ObjectMeta, "Pod", x.Spec, x.Labels, x.Annotations, nil))
		}
	}
	for _, e := range errs {
		if e != nil {
			return nil, e
		}
	}
	scans, err := c.scanJobs(ctx, deps.Items)
	if err != nil {
		return nil, err
	}
	out = gather(append(out, scans...))
	addSidecars(out, nss.Items, pods.Items)
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		return a.Namespace+"/"+a.Kind+"/"+a.Name < b.Namespace+"/"+b.Kind+"/"+b.Name
	})
	return out, nil
}

// Tool describes an installed security tool.
type Tool struct {
	Installed bool   `json:"installed"`
	Ready     bool   `json:"ready"`
	Version   string `json:"version"`
	Policies  int    `json:"policies"`

	quit []quitPod // see armorQuit
}

// NamespaceSummary counts problems against every rule, whatever the profile.
type NamespaceSummary struct {
	Name      string `json:"name"`
	Workloads int    `json:"workloads"`
	Affected  int    `json:"affected"` // workloads that break a rule
	TopRule   string `json:"topRule"`  // of the rules they break, the first in our list
}

// Overview is what the first step shows.
type Overview struct {
	Context    string             `json:"context"`
	Version    string             `json:"version"`
	Nodes      int                `json:"nodes"`
	Workloads  int                `json:"workloads"`
	Kyverno    Tool               `json:"kyverno"`
	Keeper     Tool               `json:"keeper"` // KubeArmor or Tetragon
	KeeperName string             `json:"keeperName"`
	Mesh       string             `json:"mesh"`       // Istio or Linkerd, if we can work with it
	Scanner    string             `json:"scanner"`    // finds known vulnerabilities. Empty if there's none
	ScanFirst  bool               `json:"scanFirst"`  // a new image can wait until it was scanned
	Lock       bool               `json:"lock"`       // Kubernetes can follow our rules by itself
	Agents     bool               `json:"agents"`     // Agent Sandbox is installed
	Sandboxes  []string           `json:"sandboxes"`  // the RuntimeClasses with a real sandbox
	Remediator bool               `json:"remediator"` // a Nirmata Service Agent opens pull requests with fixes
	Namespaces []NamespaceSummary `json:"namespaces"`
	Skipped    []string           `json:"skipped"`
	Pieces     []Piece            `json:"pieces"`  // of infrastructure
	Places     []Place            `json:"places"`  // where the apps' images come from
	Managed    int                `json:"managed"` // policies this wizard applied earlier
}

// tool finds a tool by the label of its Deployments and DaemonSets. It's ready when each Deployment has a pod
// that is, and each DaemonSet has one on every node that it wants.
func (c *Cluster) tool(ctx context.Context, selector string) (Tool, error) {
	var t Tool
	o := metav1.ListOptions{LabelSelector: selector}
	deps, err := c.kube.AppsV1().Deployments("").List(ctx, o)
	if err != nil {
		return t, err
	}
	dss, err := c.kube.AppsV1().DaemonSets("").List(ctx, o)
	if err != nil {
		return t, err
	}
	image := func(s corev1.PodSpec) {
		if t.Version == "" && len(s.Containers) > 0 {
			i := s.Containers[len(s.Containers)-1].Image // helpers come first, where there are any
			if at := strings.LastIndex(i, ":"); at > strings.LastIndex(i, "/") && !strings.Contains(i, "@") {
				t.Version = i[at+1:]
			}
		}
	}
	ready := func(d appsv1.Deployment) bool { return d.Status.ReadyReplicas > 0 }
	t.Ready = true
	for _, d := range deps.Items {
		t.Installed = true
		t.Ready = t.Ready && ready(d)
		image(d.Spec.Template.Spec)
	}
	for _, d := range dss.Items {
		t.Installed = true
		t.Ready = t.Ready && d.Status.NumberReady > 0 && d.Status.NumberReady == d.Status.DesiredNumberScheduled
		image(d.Spec.Template.Spec)
	}
	t.Ready = t.Ready && t.Installed
	return t, nil
}

func (c *Cluster) kyverno(ctx context.Context) (Tool, error) {
	return c.tool(ctx, kyvernoLabels)
}

const kyvernoLabels = "app.kubernetes.io/part-of=kyverno,app.kubernetes.io/component=admission-controller"

// policyAPI reports whether the cluster serves the policy type the wizard writes.
func (c *Cluster) policyAPI() bool { return c.serves(policyGVR) }

// serves tells whether the cluster has this kind of object, and so whether the tool behind it is installed.
func (c *Cluster) serves(gvr schema.GroupVersionResource) bool {
	l, err := c.kube.Discovery().ServerResourcesForGroupVersion(gvr.GroupVersion().String())
	if err != nil {
		return false
	}
	return slices.ContainsFunc(l.APIResources, func(r metav1.APIResource) bool { return r.Name == gvr.Resource })
}

// hasKind reports whether the cluster still knows this kind of policy.
func (c *Cluster) hasKind(o *unstructured.Unstructured) bool {
	gvr, ok := gvrOf(o)
	return ok && c.serves(gvr)
}

// Scan reads the cluster. It changes nothing.
func (c *Cluster) Scan(ctx context.Context) (*Overview, error) {
	v, err := c.kube.Discovery().ServerVersion()
	if err != nil {
		return nil, fmt.Errorf("reach the cluster: %w", err)
	}
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	o := &Overview{Context: c.Context, Version: v.GitVersion, Workloads: len(ws), Namespaces: []NamespaceSummary{}, Skipped: systemNamespaces, Places: placesOf(ws), Pieces: piecesIn(ws)}
	nodes, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	o.Nodes = len(nodes.Items)
	if o.Kyverno, err = c.kyverno(ctx); err != nil {
		return nil, err
	}
	k, t, err := c.keeper(ctx)
	if err != nil {
		return nil, err
	}
	o.Keeper, o.KeeperName = t, k.name
	for _, x := range []struct {
		gvr  schema.GroupVersionResource
		tool *Tool
	}{{policyGVR, &o.Kyverno}, {imagePolicyGVR, &o.Kyverno}, {k.gvr, &o.Keeper}} {
		if !c.serves(x.gvr) {
			continue
		}
		l, err := c.dyn.Resource(x.gvr).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("list %s: %w", x.gvr.Resource, err)
		}
		x.tool.Policies += len(l.Items)
		for _, p := range l.Items {
			if p.GetLabels()[managedByLabel] == managedBy {
				o.Managed++
			}
		}
	}
	nps, err := c.kube.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{LabelSelector: managedByLabel + "=" + managedBy})
	if err != nil {
		return nil, fmt.Errorf("list network policies: %w", err)
	}
	o.Managed += len(nps.Items)
	if o.Mesh, err = c.meshNow(ctx); err != nil {
		return nil, err
	}
	o.Scanner, o.ScanFirst = c.scanner(), c.canGate() == nil
	o.Lock, o.Agents = c.serves(lockGVR), c.serves(sandboxGVR)
	if o.Sandboxes, err = c.sandboxes(ctx); err != nil {
		return nil, err
	}
	o.Remediator = c.remediator(ctx)
	for _, gvr := range append([]schema.GroupVersionResource{accessGVR, encryptGVR}, linkerdGVRs...) {
		if _, err := c.each(ctx, gvr, func(x unstructured.Unstructured) {
			if ours(&x) {
				o.Managed++
			}
		}); err != nil {
			return nil, err
		}
	}
	by := map[string]*NamespaceSummary{}
	var names []string
	for _, w := range ws {
		s := by[w.Namespace]
		if s == nil {
			s = &NamespaceSummary{Name: w.Namespace}
			by[w.Namespace] = s
			names = append(names, w.Namespace)
		}
		s.Workloads++
		for i, r := range Rules {
			ok, err := r.Passes(w.Full())
			if err != nil {
				return nil, err
			}
			if !ok {
				s.Affected++
				if at := ruleIndex(s.TopRule); at < 0 || i < at {
					s.TopRule = r.Title
				}
				break
			}
		}
	}
	for _, n := range names {
		o.Namespaces = append(o.Namespaces, *by[n])
	}
	return o, nil
}

func ruleIndex(title string) int {
	return slices.IndexFunc(Rules, func(r Rule) bool { return r.Title == title })
}

// CheckItem is one line of the compatibility step.
type CheckItem struct {
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Status string `json:"status"` // pass, warn, fail or unknown
	Help   string `json:"help,omitempty"`
}

// kyvernoChartVersion is the chart that installs Kyverno v1.20.0, the
// version the wizard is tested against. Pinning it keeps every cluster
// job on the same code; a new chart is a deliberate change here, not a
// surprise from whatever is newest today.
const kyvernoChartVersion = "3.10.0"

const installKyverno = "helm install kyverno oci://ghcr.io/kyverno/charts/kyverno --version " + kyvernoChartVersion + " --namespace kyverno --create-namespace --wait"

// kyvernoInstall is the command that the wizard shows and that CI runs.
// It is a function, not a string built at init time, so CI can ask for
// it through a test instead of scraping the source with sed.
func kyvernoInstall() string { return installKyverno }

// can asks Kubernetes whether you may do something everywhere, without trying it.
func (c *Cluster) can(ctx context.Context, verb, group, resource string) (bool, error) {
	r, err := c.kube.AuthorizationV1().SelfSubjectAccessReviews().Create(ctx, &authv1.SelfSubjectAccessReview{
		Spec: authv1.SelfSubjectAccessReviewSpec{ResourceAttributes: &authv1.ResourceAttributes{Verb: verb, Group: group, Resource: resource}},
	}, metav1.CreateOptions{})
	if err != nil {
		return false, err
	}
	return r.Status.Allowed, nil
}

// Check tests what the wizard needs. It changes nothing.
func (c *Cluster) Check(ctx context.Context) ([]CheckItem, error) {
	var out []CheckItem
	var missing []string
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range [][3]string{
		{"create", policyGVR.Group, policyGVR.Resource}, {"update", policyGVR.Group, policyGVR.Resource},
		{"delete", policyGVR.Group, policyGVR.Resource}, {"create", "", "pods"},
	} {
		ok, err := c.can(ctx, p[0], p[1], p[2])
		if err != nil {
			return nil, fmt.Errorf("check permissions: %w", err)
		}
		if !ok {
			missing = append(missing, p[0]+" "+p[2])
		}
	}
	if len(missing) == 0 {
		out = append(out, CheckItem{Title: "Your permissions", Status: "pass", Detail: "You can create, change and remove policies, and run the tests in step 6."})
	} else {
		out = append(out, CheckItem{Title: "Your permissions", Status: "fail", Detail: "You are not allowed to: " + strings.Join(missing, ", ") + "."})
	}

	lock := CheckItem{Title: "Mutation lock permissions", Status: "pass", Detail: "You can acquire and release the cluster-wide mutation lock."}
	if err := c.mutationLeasePermissions(ctx); err != nil {
		lock.Status, lock.Detail = "fail", err.Error()
	}
	out = append(out, lock)

	journal := CheckItem{Title: "Mutation journal permissions", Status: "pass", Detail: "You can write and inspect the immutable mutation journal."}
	if err := c.mutationJournalPermissions(ctx); err != nil {
		journal.Status, journal.Detail = "fail", err.Error()
	}
	out = append(out, journal)

	state := CheckItem{Title: "Mutation lock status", Status: "pass", Detail: "The mutation lock was absent when checked. Acquisition still has to succeed."}
	if info, err := c.InspectMutationLease(ctx); err != nil {
		state.Status, state.Detail = "warn", "The mutation lock could not be inspected: "+err.Error()
	} else if info.Exists {
		state.Status, state.Detail = "warn", fmt.Sprintf("A cluster change is reserved by holder %q. Inspect with diamondkube mutation-lock. Never assume an old lock is abandoned.", info.Holder)
	}
	out = append(out, state)

	if s := c.scanner(); s != "" {
		out = append(out, CheckItem{Title: "Vulnerability scanner (optional)", Status: "pass", Detail: s + " looks for known vulnerabilities in your images, and DiamondKube reads what it finds."})
	} else {
		i := installScanner()
		out = append(out, CheckItem{Title: "Vulnerability scanner (optional)", Status: "warn", Detail: "Nothing looks for known vulnerabilities in your images. " + i.Text + " " + i.Risk, Help: i.Command})
	}

	if x := c.nirmataCheck(ctx, ws); x.Title != "" {
		out = append(out, x)
	}

	net := CheckItem{Title: "Network rules (optional)", Status: "pass", Detail: "You can create them. Not every cluster follows them, so step 6 tests that with real connections."}
	for _, gvr := range []schema.GroupVersionResource{networkGVR, ciliumGVR, ciliumWideGVR} {
		if gvr != networkGVR && !c.serves(gvr) {
			continue
		}
		for _, verb := range []string{"create", "update", "delete"} {
			ok, err := c.can(ctx, verb, gvr.Group, gvr.Resource)
			if err != nil {
				return nil, fmt.Errorf("check permissions: %w", err)
			}
			if !ok {
				net.Status, net.Detail = "warn", "You are not allowed to "+verb+" "+gvr.Resource+", so leave network protection off."
				break
			}
		}
	}

	k, err := c.kyverno(ctx)
	if err != nil {
		return nil, err
	}
	switch {
	case !k.Installed:
		out = append(out, CheckItem{Title: "Kyverno", Status: "fail", Detail: "Not installed. You can still choose and preview. Install it before step 5.", Help: installKyverno})
	case !c.policyAPI():
		out = append(out, CheckItem{Title: "Kyverno", Status: "fail", Detail: "Version " + k.Version + " is too old for these policies. Upgrade to a version that has policies.kyverno.io/v1."})
	case !k.Ready:
		out = append(out, CheckItem{Title: "Kyverno", Status: "fail", Detail: "Installed, but not running yet."})
	default:
		out = append(out, CheckItem{Title: "Kyverno", Status: "pass", Detail: "Version " + k.Version + " is running."})
	}
	if x := c.legacyCheck(ctx, k); x.Title != "" {
		out = append(out, x)
	}

	sign := CheckItem{Title: "Image checks (optional)", Status: "pass", Detail: "Kyverno can check where images come from and who signed them. For that, it must be able to reach your registry."}
	if !c.serves(imagePolicyGVR) {
		sign.Status, sign.Detail = "unknown", "Kyverno can't check signatures here yet, so leave image checks off."
	} else {
		for _, verb := range []string{"create", "update", "delete"} {
			ok, err := c.can(ctx, verb, imagePolicyGVR.Group, imagePolicyGVR.Resource)
			if err != nil {
				return nil, fmt.Errorf("check permissions: %w", err)
			}
			if !ok {
				sign.Status, sign.Detail = "warn", "You are not allowed to "+verb+" image policies, so leave image checks off."
				break
			}
		}
	}
	out = append(out, sign)

	groups, err := c.kube.Discovery().ServerGroups()
	if err != nil {
		return nil, err
	}
	var others []string
	for _, t := range [][2]string{{"constraints.gatekeeper.sh", "Gatekeeper"}, {"policies.kubewarden.io", "Kubewarden"}} {
		if slices.ContainsFunc(groups.Groups, func(g metav1.APIGroup) bool { return g.Name == t[0] }) {
			others = append(others, t[1])
		}
	}
	// Kubernetes can also check pods by itself. Kyverno may write such rules for its own policies.
	if l, err := c.kube.AdmissionregistrationV1().ValidatingAdmissionPolicies().List(ctx, metav1.ListOptions{}); err == nil {
		if n := len(slices.DeleteFunc(l.Items, func(p admissionv1.ValidatingAdmissionPolicy) bool {
			return p.Labels[managedByLabel] == "kyverno" || p.Labels[managedByLabel] == managedBy || !aboutPods(p)
		})); n > 0 {
			others = append(others, plural(n, "policy of Kubernetes itself", "policies of Kubernetes itself"))
		}
	}
	if len(others) > 0 {
		out = append(out, CheckItem{Title: "Other rules", Status: "warn", Detail: "Also here: " + strings.Join(others, ", ") + ". They work next to Kyverno. A pod only starts if everyone allows it, and DiamondKube can't see what those others refuse."})
	} else {
		out = append(out, CheckItem{Title: "Other rules", Status: "pass", Detail: "Nothing besides Kyverno decides which pods may start."})
	}

	a, err := c.checkKeeper(ctx)
	if err != nil {
		return nil, err
	}
	return append(append(out, a...), net), nil
}

// aboutPods tells whether one of Kubernetes' own policies looks at new pods.
func aboutPods(p admissionv1.ValidatingAdmissionPolicy) bool {
	return p.Spec.MatchConstraints != nil && slices.ContainsFunc(p.Spec.MatchConstraints.ResourceRules, func(r admissionv1.NamedRuleWithOperations) bool {
		return (slices.Contains(r.APIGroups, "") || slices.Contains(r.APIGroups, "*")) && (slices.Contains(r.Resources, "pods") || slices.Contains(r.Resources, "*"))
	})
}
