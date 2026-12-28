package guard

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/tools/clientcmd"
)

var policyGVR = schema.GroupVersionResource{Group: "policies.kyverno.io", Version: "v1", Resource: "validatingpolicies"}

// Cluster is a connection to one Kubernetes cluster.
type Cluster struct {
	Context string
	kube    kubernetes.Interface
	dyn     dynamic.Interface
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
	cfg.UserAgent, cfg.QPS, cfg.Burst = managedBy, 50, 100
	if kubeContext == "" {
		raw, err := cc.RawConfig()
		if err != nil {
			return nil, err
		}
		kubeContext = raw.CurrentContext
	}
	k, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	d, err := dynamic.NewForConfig(cfg)
	if err != nil {
		return nil, err
	}
	return &Cluster{Context: kubeContext, kube: k, dyn: d}, nil
}

// Workload is anything that creates pods.
type Workload struct {
	Namespace string         `json:"namespace"`
	Kind      string         `json:"kind"`
	Name      string         `json:"name"`
	Pod       map[string]any `json:"-"`
}

// Workloads lists everything that creates pods, outside system namespaces.
func (c *Cluster) Workloads(ctx context.Context) ([]Workload, error) {
	var out []Workload
	add := func(m metav1.ObjectMeta, kind string, spec corev1.PodSpec) error {
		// A workload owned by another one is already covered by its owner.
		if metav1.GetControllerOf(&m) != nil || slices.Contains(systemNamespaces, m.Namespace) {
			return nil
		}
		s, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&spec)
		if err != nil {
			return err
		}
		out = append(out, Workload{Namespace: m.Namespace, Kind: kind, Name: m.Name, Pod: map[string]any{"spec": s}})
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
		errs = append(errs, add(x.ObjectMeta, "Deployment", x.Spec.Template.Spec))
	}
	for _, x := range sets.Items {
		errs = append(errs, add(x.ObjectMeta, "StatefulSet", x.Spec.Template.Spec))
	}
	for _, x := range dss.Items {
		errs = append(errs, add(x.ObjectMeta, "DaemonSet", x.Spec.Template.Spec))
	}
	for _, x := range rss.Items {
		errs = append(errs, add(x.ObjectMeta, "ReplicaSet", x.Spec.Template.Spec))
	}
	for _, x := range crons.Items {
		t := x.Spec.JobTemplate.Spec.Template
		errs = append(errs, add(x.ObjectMeta, "CronJob", t.Spec))
	}
	for _, x := range jobs.Items {
		if x.Status.CompletionTime == nil {
			errs = append(errs, add(x.ObjectMeta, "Job", x.Spec.Template.Spec))
		}
	}
	for _, x := range pods.Items {
		if x.Status.Phase != corev1.PodSucceeded && x.Status.Phase != corev1.PodFailed {
			errs = append(errs, add(x.ObjectMeta, "Pod", x.Spec))
		}
	}
	for _, e := range errs {
		if e != nil {
			return nil, e
		}
	}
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
}

// NamespaceSummary counts problems against every rule, whatever the profile.
type NamespaceSummary struct {
	Name      string `json:"name"`
	Workloads int    `json:"workloads"`
	Affected  int    `json:"affected"`
	TopRule   string `json:"topRule"`
}

// Overview is what the first step shows.
type Overview struct {
	Context    string             `json:"context"`
	Version    string             `json:"version"`
	Nodes      int                `json:"nodes"`
	Workloads  int                `json:"workloads"`
	Kyverno    Tool               `json:"kyverno"`
	KubeArmor  Tool               `json:"kubearmor"`
	Namespaces []NamespaceSummary `json:"namespaces"`
	Skipped    []string           `json:"skipped"`
	Managed    int                `json:"managed"` // policies this wizard applied earlier
}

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
			i := s.Containers[0].Image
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
	return c.tool(ctx, "app.kubernetes.io/part-of=kyverno,app.kubernetes.io/component=admission-controller")
}

func (c *Cluster) kubearmor(ctx context.Context) (Tool, error) {
	return c.tool(ctx, "kubearmor-app=kubearmor")
}

// policyAPI reports whether the cluster serves the policy type the wizard writes.
func (c *Cluster) policyAPI() bool {
	l, err := c.kube.Discovery().ServerResourcesForGroupVersion(policyGVR.GroupVersion().String())
	if err != nil {
		return false
	}
	return slices.ContainsFunc(l.APIResources, func(r metav1.APIResource) bool { return r.Name == policyGVR.Resource })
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
	o := &Overview{Context: c.Context, Version: v.GitVersion, Workloads: len(ws), Namespaces: []NamespaceSummary{}, Skipped: systemNamespaces}
	nodes, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	o.Nodes = len(nodes.Items)
	if o.Kyverno, err = c.kyverno(ctx); err != nil {
		return nil, err
	}
	if o.KubeArmor, err = c.kubearmor(ctx); err != nil {
		return nil, err
	}
	if c.policyAPI() {
		l, err := c.dyn.Resource(policyGVR).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("list Kyverno policies: %w", err)
		}
		o.Kyverno.Policies = len(l.Items)
		for _, p := range l.Items {
			if p.GetLabels()[managedByLabel] == managedBy {
				o.Managed++
			}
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
			ok, err := r.Passes(w.Pod)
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

const installKyverno = "helm install kyverno oci://ghcr.io/kyverno/charts/kyverno --namespace kyverno --create-namespace --wait"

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
	for _, p := range [][3]string{
		{"create", policyGVR.Group, policyGVR.Resource}, {"patch", policyGVR.Group, policyGVR.Resource},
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

	groups, err := c.kube.Discovery().ServerGroups()
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(groups.Groups, func(g metav1.APIGroup) bool { return g.Name == "constraints.gatekeeper.sh" }) {
		out = append(out, CheckItem{Title: "Other policy tools", Status: "warn", Detail: "Gatekeeper is installed too. Both tools will check every pod, and either one can block it."})
	} else {
		out = append(out, CheckItem{Title: "Other policy tools", Status: "pass", Detail: "Gatekeeper is not installed."})
	}

	a, err := c.kubearmor(ctx)
	if err != nil {
		return nil, err
	}
	if a.Installed {
		out = append(out, CheckItem{Title: "KubeArmor", Status: "warn", Detail: "Installed. This version of the wizard doesn't manage it yet."})
	} else {
		nodes, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, err
		}
		var kernels []string
		for _, n := range nodes.Items {
			kernels = append(kernels, n.Status.NodeInfo.KernelVersion)
		}
		sort.Strings(kernels)
		out = append(out, CheckItem{Title: "KubeArmor", Status: "unknown", Detail: "Not installed. The node kernels are " + strings.Join(slices.Compact(kernels), ", ") +
			", but the version alone doesn't show whether KubeArmor's monitoring will work there. It also needs kprobes."})
	}
	return out, nil
}
