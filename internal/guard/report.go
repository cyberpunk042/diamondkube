package guard

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"golang.org/x/sync/errgroup"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

// A report for an auditor: what a standard asks, what we measured in this cluster, and how. It never
// says that a cluster complies. Only an auditor can, because most standards also ask about people.

// Status is what we can say about one control.
const (
	Met     = "met"     // measured, and it holds everywhere that we looked
	Partly  = "partly"  // it holds in some places
	NotMet  = "not-met" // measured, and it doesn't hold
	Judge   = "judge"   // we list the facts, and a person has to decide
	Unknown = "unknown" // it can't be seen from here
)

// Control is one point of a standard. Asks is in our own words, because the CIS doesn't allow copies.
type Control struct {
	ID     string   `json:"id"`
	Asks   string   `json:"asks"`
	Status string   `json:"status"`
	Facts  []string `json:"facts"`
	Left   string   `json:"left,omitempty"` // what an auditor still has to look at
	Facets []string `json:"facets,omitempty"`
}

// Standard is the part of a standard that we can say something about.
type Standard struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Edition  string    `json:"edition"`
	Link     string    `json:"link"`
	About    string    `json:"about"` // what is covered, and what isn't
	Controls []Control `json:"controls"`
}

// Attempt is one dangerous pod that we asked the cluster to start, and what it said.
type Attempt struct {
	Control   string `json:"control"`
	What      string `json:"what"`
	Namespace string `json:"namespace"`
	Refused   bool   `json:"refused"`
	Untested  bool   `json:"untested,omitempty"` // even a harmless pod is refused there
	Said      string `json:"said"`
}

// Report is everything an auditor gets.
type Report struct {
	Cluster   string     `json:"cluster"`
	UID       string     `json:"uid"` // tells clusters with the same name apart
	Version   string     `json:"version"`
	Made      time.Time  `json:"made"`
	Level     int        `json:"level"`
	Spaces    []string   `json:"namespaces"`
	Apps      int        `json:"apps"`
	Facets    []Facet    `json:"facets"`
	Standards []Standard `json:"standards"`
	Attempts  []Attempt  `json:"attempts"`
	Limits    []string   `json:"limits"`
	History   []Shift    `json:"history"`          // how the levels changed over time
	Unkept    string     `json:"unkept,omitempty"` // why that isn't known
}

// danger is one setting that an app may not have.
type danger struct {
	id, asks, what string
	add            func(spec, container map[string]any)
	has            func(corev1.PodSpec) bool
}

func eachContainer(s corev1.PodSpec, f func(corev1.Container) bool) bool {
	return slices.ContainsFunc(s.InitContainers, f) || slices.ContainsFunc(s.Containers, f)
}

func securityOf(c corev1.Container) corev1.SecurityContext {
	if c.SecurityContext != nil {
		return *c.SecurityContext
	}
	return corev1.SecurityContext{}
}

func limits(c map[string]any) map[string]any { return c["securityContext"].(map[string]any) }

func dropsAll(c corev1.Container) bool {
	s := securityOf(c)
	return s.Capabilities != nil && slices.ContainsFunc(s.Capabilities.Drop, func(x corev1.Capability) bool { return strings.EqualFold(string(x), "ALL") })
}

var dangers = []danger{
	{"5.2.2", "No privileged containers", "a privileged container", func(_, c map[string]any) {
		limits(c)["privileged"], limits(c)["allowPrivilegeEscalation"] = true, true // one can't be without the other
	}, func(s corev1.PodSpec) bool {
		return eachContainer(s, func(c corev1.Container) bool { p := securityOf(c).Privileged; return p != nil && *p })
	}},
	{"5.2.3", "No sharing of the node's processes", "a pod that sees the node's processes", func(s, _ map[string]any) { s["hostPID"] = true }, func(s corev1.PodSpec) bool { return s.HostPID }},
	{"5.2.4", "No sharing of the node's memory between processes", "a pod that shares the node's IPC", func(s, _ map[string]any) { s["hostIPC"] = true }, func(s corev1.PodSpec) bool { return s.HostIPC }},
	{"5.2.5", "No sharing of the node's network", "a pod on the node's network", func(s, _ map[string]any) { s["hostNetwork"] = true }, func(s corev1.PodSpec) bool { return s.HostNetwork }},
	{"5.2.6", "No gaining more rights while running", "a container that may gain rights", func(_, c map[string]any) { limits(c)["allowPrivilegeEscalation"] = true }, func(s corev1.PodSpec) bool {
		return eachContainer(s, func(c corev1.Container) bool {
			p := securityOf(c).AllowPrivilegeEscalation
			return p == nil || *p
		})
	}},
	{"5.2.7", "No containers that run as root", "a container that runs as root", func(_, c map[string]any) { limits(c)["runAsNonRoot"], limits(c)["runAsUser"] = false, int64(0) }, func(s corev1.PodSpec) bool {
		return eachContainer(s, func(c corev1.Container) bool {
			non, user := securityOf(c).RunAsNonRoot, securityOf(c).RunAsUser
			if p := s.SecurityContext; p != nil {
				if non == nil {
					non = p.RunAsNonRoot
				}
				if user == nil {
					user = p.RunAsUser
				}
			}
			return (non == nil || !*non) && (user == nil || *user == 0)
		})
	}},
	{"5.2.8", "No raw network packets, which help to pretend to be someone else", "a container with NET_RAW", func(_, c map[string]any) { limits(c)["capabilities"] = map[string]any{"add": []any{"NET_RAW"}} }, func(s corev1.PodSpec) bool {
		return eachContainer(s, func(c corev1.Container) bool {
			x := securityOf(c).Capabilities
			if x == nil {
				return true
			}
			named := func(l []corev1.Capability) bool {
				return slices.ContainsFunc(l, func(n corev1.Capability) bool {
					return slices.Contains([]string{"NET_RAW", "CAP_NET_RAW", "ALL"}, strings.ToUpper(string(n)))
				})
			}
			return named(x.Add) || !named(x.Drop)
		})
	}},
	{"5.2.9", "No extra powers of the kernel", "a container that keeps its capabilities", func(_, c map[string]any) { delete(limits(c), "capabilities") }, func(s corev1.PodSpec) bool {
		return eachContainer(s, func(c corev1.Container) bool {
			return !dropsAll(c) || len(slices.DeleteFunc(slices.Clone(securityOf(c).Capabilities.Add), func(x corev1.Capability) bool { return x == "NET_BIND_SERVICE" })) > 0
		})
	}},
	{"5.2.11", "No folders of the node", "a pod that opens the node's files", func(s, c map[string]any) {
		s["volumes"] = []any{map[string]any{"name": "node", "hostPath": map[string]any{"path": "/etc"}}}
		c["volumeMounts"] = []any{map[string]any{"name": "node", "mountPath": "/node", "readOnly": true}}
	}, func(s corev1.PodSpec) bool {
		return slices.ContainsFunc(s.Volumes, func(v corev1.Volume) bool { return v.HostPath != nil })
	}},
	{"5.2.12", "No ports on the node itself", "a container on a port of the node", func(_, c map[string]any) {
		c["ports"] = []any{map[string]any{"containerPort": int64(18080), "hostPort": int64(18080)}}
	}, func(s corev1.PodSpec) bool {
		return eachContainer(s, func(c corev1.Container) bool {
			return slices.ContainsFunc(c.Ports, func(p corev1.ContainerPort) bool { return p.HostPort > 0 })
		})
	}},
	{"5.6.2", "A seccomp profile, which limits what apps may ask of the kernel", "a container without a seccomp profile", func(_, c map[string]any) { delete(limits(c), "seccompProfile") }, func(s corev1.PodSpec) bool {
		on := func(p *corev1.SeccompProfile) bool {
			return p != nil && p.Type != corev1.SeccompProfileTypeUnconfined
		}
		return eachContainer(s, func(c corev1.Container) bool {
			if own := securityOf(c).SeccompProfile; own != nil {
				return !on(own)
			}
			return s.SecurityContext == nil || !on(s.SecurityContext.SeccompProfile)
		})
	}},
}

const strangerImage = "registry.unknown.invalid/stranger@sha256:0000000000000000000000000000000000000000000000000000000000000001"

// attempts asks the cluster to start each dangerous pod in each namespace that has apps. Kubernetes
// answers as it would for a real one, but stores and starts nothing.
func (c *Cluster) attempts(ctx context.Context, v *view) ([]Attempt, error) {
	images := map[string][]string{}
	for _, w := range v.ws {
		for _, x := range podContainers(w) {
			if !slices.Contains(images[w.Namespace], x) && len(images[w.Namespace]) < 3 {
				images[w.Namespace] = append(images[w.Namespace], x)
			}
		}
	}
	out := make([][]Attempt, len(v.spaces))
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(8)
	for i, ns := range v.spaces {
		g.Go(func() error {
			// First a pod that nothing should refuse. Where only some images may start, use one of those.
			base, harmless := "", errors.New("nothing was tried")
			for _, image := range append([]string{""}, images[ns]...) {
				s := compliantPod()
				if image != "" {
					s["containers"].([]any)[0].(map[string]any)["image"] = image
				}
				if harmless = c.tryPod(ctx, ns, s); harmless == nil {
					base = image
					break
				}
				if !refusal(harmless) {
					return harmless
				}
			}
			ask := func(control, what string, change func(s, c map[string]any)) error {
				a := Attempt{Control: control, What: what, Namespace: ns}
				if harmless != nil {
					a.Untested, a.Said = true, "Even a harmless pod is refused here: "+harmless.Error()
				} else {
					s := compliantPod()
					x := s["containers"].([]any)[0].(map[string]any)
					if base != "" {
						x["image"] = base
					}
					change(s, x)
					err := c.tryPod(ctx, ns, s)
					switch {
					case err == nil:
						a.Said = "Accepted."
					case refusal(err):
						a.Refused, a.Said = true, err.Error()
					default:
						return err
					}
				}
				out[i] = append(out[i], a)
				return nil
			}
			for _, d := range dangers {
				if err := ask(d.id, d.what, d.add); err != nil {
					return err
				}
			}
			return ask("5.5.1", "an image from a place that nobody named", func(_, c map[string]any) { c["image"] = strangerImage })
		})
	}
	err := g.Wait()
	return slices.Concat(out...), err
}

// refusal tells a real no from an error, such as a lost connection.
func refusal(err error) bool {
	return apierrors.IsForbidden(err) || apierrors.IsInvalid(err) || apierrors.IsBadRequest(err)
}

// podContainers lists the images of an app's own containers.
func podContainers(w Workload) (images []string) {
	l, _, _ := unstructured.NestedSlice(w.Pod, "spec", "containers")
	for _, x := range l {
		if m, ok := x.(map[string]any); ok && str(m, "image") != "" {
			images = append(images, str(m, "image"))
		}
	}
	return images
}

// tried sums up the attempts for one control.
func tried(control string, l []Attempt) (refused, accepted, untested []string) {
	for _, a := range l {
		switch {
		case a.Control != control:
		case a.Untested:
			untested = append(untested, a.Namespace)
		case a.Refused:
			refused = append(refused, a.Namespace)
		default:
			accepted = append(accepted, a.Namespace)
		}
	}
	return refused, accepted, untested
}

func (x *Control) fact(format string, a ...any) { x.Facts = append(x.Facts, fmt.Sprintf(format, a...)) }

// judgeDanger combines what the cluster refuses with what already runs.
func judgeDanger(d danger, ws []Workload, specs []corev1.PodSpec, l []Attempt) Control {
	x := Control{ID: d.id, Asks: d.asks, Facts: []string{}}
	refused, accepted, untested := tried(d.id, l)
	var bad []string
	for i, w := range ws {
		if d.has(specs[i]) {
			bad = append(bad, w.Namespace+"/"+w.Name)
		}
	}
	if len(refused) > 0 {
		x.fact("We tried to start %s in %s with apps. The cluster refused it in %d.", d.what, plural(len(refused)+len(accepted), "namespace", "namespaces"), len(refused))
	}
	if len(accepted) > 0 {
		x.fact("It accepted %s in %s.", d.what, all(accepted))
	}
	if len(untested) > 0 {
		x.fact("In %s we couldn't try it, because even a harmless pod is refused.", all(untested))
	}
	if len(bad) > 0 {
		x.fact("%s with this: %s.", plural(len(bad), "app already runs", "apps already run"), all(bad))
	} else {
		x.fact("None of the %s that run now does this.", plural(len(ws), "app", "apps"))
	}
	switch {
	case len(refused)+len(accepted) == 0:
		x.Status = Unknown
	case len(accepted) == 0 && len(bad) == 0 && len(untested) == 0:
		x.Status = Met
	case len(refused) == 0:
		x.Status = NotMet
	default:
		x.Status = Partly
	}
	return x
}

// holders lists who has a permission, without what Kubernetes gives its own parts.
func (g *grants) holders(f func(granted) bool) (own, people []string) {
	seen := map[string]bool{}
	take := func(home, role string, l []rbacv1.Subject) {
		if !slices.ContainsFunc(g.roles[role], func(r rbacv1.PolicyRule) bool { return f(granted{rule: r, place: home}) }) {
			return
		}
		for _, s := range l {
			ns := s.Namespace
			if ns == "" {
				ns = home
			}
			name := strings.ToLower(s.Kind) + " " + s.Name
			if s.Kind == rbacv1.ServiceAccountKind {
				name = ns + "/" + s.Name
			}
			if seen[name] {
				continue
			}
			seen[name] = true
			if s.Kind == rbacv1.ServiceAccountKind {
				own = append(own, name)
			} else {
				people = append(people, name)
			}
		}
	}
	for _, b := range g.wide {
		if b.Labels["kubernetes.io/bootstrapping"] == "" {
			take("", b.RoleRef.Name, b.Subjects)
		}
	}
	for _, b := range g.local {
		role := b.RoleRef.Name
		if b.RoleRef.Kind == "Role" {
			role = b.Namespace + "/" + role
		}
		if b.Labels["kubernetes.io/bootstrapping"] == "" {
			take(b.Namespace, role, b.Subjects)
		}
	}
	slices.Sort(own)
	slices.Sort(people)
	return own, people
}

func (p power) forGranted() func(granted) bool { return func(x granted) bool { return p.in(x.rule) } }

// rightsControls answer who may do what. How much is too much is for people to decide.
func rightsControls(g *grants, v *view) []Control {
	tools := map[string]bool{} // accounts of the cluster itself, or of a tool that we know
	for _, r := range g.rights(v.ws) {
		if r.Tool != "" {
			tools[r.Namespace+"/"+r.Account] = true
		}
	}
	who := func(id, asks, may, left string, f func(granted) bool) Control {
		x := Control{ID: id, Asks: asks, Left: left, Facts: []string{}}
		accounts, people := g.holders(f)
		var yours, parts []string
		for _, a := range accounts {
			if ns, _, _ := strings.Cut(a, "/"); tools[a] || clusterSpace(ns) {
				parts = append(parts, a)
			} else {
				yours = append(yours, a)
			}
		}
		x.Status = Met
		if len(yours) > 0 {
			x.Status = Judge
			x.fact("%s of your apps may %s: %s.", plural(len(yours), "account", "accounts"), may, all(yours))
		} else {
			x.fact("No account of your own apps may %s.", may)
		}
		if len(people) > 0 {
			x.Status = Judge
			x.fact("These people and groups may: %s.", all(people))
		}
		if len(parts) > 0 {
			x.Status = Judge
			x.fact("These parts of the cluster and tools may: %s.", all(parts))
		}
		if x.Status == Judge && x.Left == "" {
			x.Left = "Decide whether each of them needs it."
		}
		return x
	}
	may := func(verbs []string, resources ...string) func(granted) bool {
		return power{verbs: verbs, resources: resources}.forGranted()
	}
	write := []string{"create", "update", "patch", "delete", "deletecollection"}
	out := []Control{
		who("5.1.1", "Only those who need it are cluster admin", "do everything", "", func(x granted) bool { return x.place == "" && everything(x.rule) }),
		who("5.1.2", "Few can read secrets", "read secrets", "", may([]string{"get", "list", "watch"}, "/secrets")),
		who("5.1.3", "No permissions with a star", "do something with a star in it", "", granted.wildcard),
		who("5.1.4", "Few can start pods", "start pods directly", "Who may change a Deployment or a Job can start pods too.", may([]string{"create"}, "/pods")),
	}

	x := Control{ID: "5.1.5", Asks: "Apps don't use the account \"default\"", Status: Met, Facts: []string{}}
	var used, open []string
	for _, w := range v.ws {
		if account(w) == "default" && g.token(w) {
			used = append(used, w.Namespace+"/"+w.Name)
		}
	}
	for _, ns := range v.spaces {
		if !g.off[ns+"/default"] {
			open = append(open, ns)
		}
	}
	if len(used) > 0 {
		x.Status = NotMet
		x.fact("%s and get its credentials: %s.", plural(len(used), "app uses it", "apps use it"), all(used))
	} else {
		x.fact("No app gets credentials from it.")
	}
	if len(open) > 0 {
		x.fact("It still hands them out to whoever asks in %s: %s.", plural(len(open), "namespace", "namespaces"), all(open))
		if x.Status == Met {
			x.Status = Partly
		}
	}
	out = append(out, x)

	x = Control{ID: "5.1.6", Asks: "Only apps that need Kubernetes get its credentials", Status: Met, Facts: []string{}}
	var idle []string
	with := 0
	for _, w := range v.ws {
		if !g.token(w) {
			continue
		}
		if with++; len(g.has(w.Namespace, account(w))) == 0 {
			idle = append(idle, w.Namespace+"/"+w.Name)
		}
	}
	x.fact("%d of %s get credentials.", with, plural(len(v.ws), "app", "apps"))
	if len(idle) > 0 {
		x.Status = NotMet
		if len(idle) < with || with < len(v.ws) {
			x.Status = Partly
		}
		x.fact("%s can't do anything with them, so they aren't needed: %s.", plural(len(idle), "of those", "of those"), all(idle))
	}
	out = append(out, x)

	admins := func(l []rbacv1.Subject) bool {
		return slices.ContainsFunc(l, func(s rbacv1.Subject) bool { return s.Kind == rbacv1.GroupKind && s.Name == "system:masters" })
	}
	x = Control{ID: "5.1.7", Asks: "Nobody uses the group system:masters", Status: Unknown, Facts: []string{}, Left: "Look at who has a certificate for this group. It can't be taken back, and Kubernetes keeps no list."}
	n := 0
	for _, b := range g.wide {
		if admins(b.Subjects) && b.Labels["kubernetes.io/bootstrapping"] == "" {
			n++
		}
	}
	x.fact("%s of your own name it, besides the one that comes with Kubernetes. Membership is written in certificates, so it can't be seen from here.", plural(n, "binding", "bindings"))
	out = append(out, x,
		who("5.1.8", "Few can hand out more rights than they have, or act as someone else", "do that", "", func(x granted) bool {
			return may([]string{"bind", "escalate"}, "rbac.authorization.k8s.io/clusterroles", "rbac.authorization.k8s.io/roles")(x) || may([]string{"impersonate"}, "/users", "/groups", "/serviceaccounts")(x)
		}),
		who("5.1.9", "Few can create persistent volumes, which can open a node's files", "create them", "", may([]string{"create"}, "/persistentvolumes")),
		who("5.1.10", "Few can go straight to a node", "do that", "", may([]string{"get", "create", "update", "patch", "delete"}, "/nodes/proxy")),
		who("5.1.11", "Few can approve certificates", "approve them", "", may([]string{"update", "patch"}, "certificates.k8s.io/certificatesigningrequests/approval")),
		who("5.1.12", "Few can change the webhooks that check new objects", "change them", "", may(write, "admissionregistration.k8s.io/validatingwebhookconfigurations", "admissionregistration.k8s.io/mutatingwebhookconfigurations")),
		who("5.1.13", "Few can make credentials for an account", "make them", "", may([]string{"create"}, "/serviceaccounts/token")))
	return out
}

// mentionsSecret tells whether a pod gets a secret as a variable, where it leaks more easily than from a file.
func mentionsSecret(s corev1.PodSpec) bool {
	return eachContainer(s, func(c corev1.Container) bool {
		return slices.ContainsFunc(c.Env, func(e corev1.EnvVar) bool { return e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil }) ||
			slices.ContainsFunc(c.EnvFrom, func(e corev1.EnvFromSource) bool { return e.SecretRef != nil })
	})
}

// cis answers section 5 of the CIS Kubernetes Benchmark, which it leaves to be checked by hand.
func (c *Cluster) cis(ctx context.Context, v *view, d *Diamond, l []Attempt) ([]Control, error) {
	g, err := c.grants(ctx)
	if err != nil {
		return nil, err
	}
	specs := make([]corev1.PodSpec, len(v.ws))
	for i, w := range v.ws {
		var p corev1.Pod
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(w.Full(), &p); err != nil {
			return nil, fmt.Errorf("read %s: %w", w.Name, err)
		}
		specs[i] = p.Spec
	}
	out := rightsControls(g, v)

	k, err := c.kyverno(ctx)
	if err != nil {
		return nil, err
	}
	x := Control{ID: "5.2.1", Asks: "Something checks new pods against your rules", Status: NotMet, Facts: []string{}}
	any := map[string]bool{}
	for _, a := range l {
		any[a.Namespace] = any[a.Namespace] || a.Refused
	}
	n := 0
	for _, yes := range any {
		if yes {
			n++
		}
	}
	if k.Ready {
		x.fact("Kyverno %s runs.", k.Version)
	}
	x.fact("Something refused at least one dangerous pod in %d of %s with apps.", n, plural(len(v.spaces), "namespace", "namespaces"))
	if n > 0 {
		x.Status = Partly
		if n == len(v.spaces) {
			x.Status = Met
		}
	}
	out = append(out, x)
	var late []Control // these belong to section 5.6
	for _, y := range dangers {
		if x := judgeDanger(y, v.ws, specs, l); strings.HasPrefix(y.id, "5.6") {
			late = append(late, x)
		} else {
			out = append(out, x)
		}
	}
	nodes, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{LabelSelector: "kubernetes.io/os=windows"})
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	x = Control{ID: "5.2.10", Asks: "No Windows containers with all rights on their node", Status: Met, Facts: []string{"There are no Windows nodes."}}
	if len(nodes.Items) > 0 {
		x.Status, x.Facts, x.Left = Unknown, []string{fmt.Sprintf("There are %d Windows nodes, and we don't test those.", len(nodes.Items))}, "Try to start a HostProcess container."
	}
	i := slices.IndexFunc(out, func(x Control) bool { return x.ID == "5.2.11" })
	out = slices.Insert(out, i, x)

	facet := func(id string) Facet {
		return d.Facets[slices.IndexFunc(d.Facets, func(f Facet) bool { return f.ID == id })]
	}
	policies, err := c.kube.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list network policies: %w", err)
	}
	have := map[string]bool{}
	for _, p := range policies.Items {
		have[p.Namespace] = true
	}
	if _, err := c.each(ctx, ciliumGVR, func(o unstructured.Unstructured) { have[o.GetNamespace()] = true }); err != nil {
		return nil, err
	}
	var none []string
	for _, ns := range v.spaces {
		if !have[ns] {
			none = append(none, ns)
		}
	}
	x = Control{ID: "5.3.1", Asks: "The network keeps to network rules", Status: Unknown, Facts: []string{}, Left: "Run the network test in the assistant. It starts two small pods and sees whether a rule really keeps them apart."}
	if engine := c.netEngine(ctx); engine != "" {
		x.fact("%s runs here, which is able to.", engine)
	} else {
		x.fact("We didn't recognise what runs the network here.")
	}
	x.fact("This report changes nothing, so it didn't test it.")
	out = append(out, x)
	x = Control{ID: "5.3.2", Asks: "Every namespace has network rules", Status: Met, Facts: []string{}}
	x.fact("%d of %s with apps have at least one.", len(v.spaces)-len(none), plural(len(v.spaces), "namespace", "namespaces"))
	if len(none) > 0 {
		x.fact("Without: %s.", all(none))
		x.Status = Partly
		if len(none) == len(v.spaces) {
			x.Status = NotMet
		}
	}
	for _, f := range facet("network").Facts {
		x.Facts = append(x.Facts, f.Text)
	}
	out = append(out, x)

	var env []string
	for i, w := range v.ws {
		if mentionsSecret(specs[i]) {
			env = append(env, w.Namespace+"/"+w.Name)
		}
	}
	x = Control{ID: "5.4.1", Asks: "Apps read secrets from files, not from environment variables", Status: Met, Facts: []string{"No app gets a secret as an environment variable."}}
	if len(env) > 0 {
		x.Status, x.Facts = Judge, []string{fmt.Sprintf("%s a secret as an environment variable: %s.", plural(len(env), "app gets", "apps get"), all(env))}
		x.Left = "Some apps can't do it any other way. Decide which of these can."
	}
	out = append(out, x)
	x = Control{ID: "5.4.2", Asks: "Think about keeping secrets outside the cluster", Status: Judge, Facts: []string{}, Left: "Decide whether the cluster's own storage is enough for you."}
	var stores []string
	for _, s := range []struct{ group, name string }{{"external-secrets.io", "External Secrets"}, {"secrets-store.csi.x-k8s.io", "The Secrets Store CSI driver"}, {"secrets.hashicorp.com", "The Vault Secrets Operator"}} {
		if c.hasGroup(s.group) {
			stores = append(stores, s.name)
		}
	}
	if len(stores) > 0 {
		x.fact("%s is installed, which brings secrets in from outside.", strings.Join(stores, " and "))
	} else {
		x.fact("We didn't see a tool that brings secrets in from outside.")
	}
	out = append(out, x)

	x = Control{ID: "5.5.1", Asks: "Only images from a source that you can prove", Facts: []string{}}
	refused, accepted, untested := tried(x.ID, l)
	if len(refused)+len(accepted) > 0 {
		x.fact("We tried an image from an unknown place in %s. The cluster refused it in %d.", plural(len(refused)+len(accepted), "namespace", "namespaces"), len(refused))
	}
	if len(untested) > 0 {
		x.fact("In %s we couldn't try it, because even a harmless pod is refused.", all(untested))
	}
	for _, f := range facet("images").Facts {
		x.Facts = append(x.Facts, f.Text)
	}
	switch signed := facet("images").Level == LevelZeroTrust; {
	case len(refused) == 0 && len(accepted) == 0:
		x.Status = Unknown
	case len(refused) == 0:
		x.Status = NotMet
	case len(accepted) == 0 && len(untested) == 0 && signed:
		x.Status = Met
	default:
		x.Status = Partly
		if !signed {
			x.Left = "Knowing the place isn't proof of who made it. Signed images are."
		}
	}
	out = append(out, x)

	x = Control{ID: "5.6.1", Asks: "Namespaces separate what doesn't belong together", Status: Judge, Facts: []string{}, Left: "Decide whether the apps in one namespace belong to the same people."}
	x.fact("There are %d namespaces with %s: %s.", len(v.spaces), plural(len(v.ws), "app", "apps"), all(v.spaces))
	out = append(append(out, x), late...)
	x = Control{ID: "5.6.3", Asks: "Every app says what it may do on its node", Status: Met, Facts: []string{}}
	bad, _, err := standards(v.ws, "restricted")
	if err != nil {
		return nil, err
	}
	x.fact("%d of %s follow Kubernetes' Restricted standard.", len(v.ws)-len(bad), plural(len(v.ws), "app", "apps"))
	if len(bad) > 0 {
		x.fact("These don't: %s.", all(fullNames(bad)))
		x.Status = Partly
		if len(bad) == len(v.ws) {
			x.Status = NotMet
		}
	}
	out = append(out, x)
	x = Control{ID: "5.6.4", Asks: "Nothing runs in the namespace \"default\"", Status: Met, Facts: []string{"No app runs there."}}
	if l := slices.DeleteFunc(slices.Clone(v.ws), func(w Workload) bool { return w.Namespace != "default" }); len(l) > 0 {
		x.Status, x.Facts = NotMet, []string{fmt.Sprintf("%s there: %s.", plural(len(l), "app runs", "apps run"), all(fullNames(l)))}
	}
	return append(out, x), nil
}

// all names everything, because an auditor can't look it up. Only a very long list is cut.
func all(l []string) string {
	const most = 60
	if len(l) > most {
		return fmt.Sprintf("%s and %d more", strings.Join(l[:most], ", "), len(l)-most)
	}
	return strings.Join(l, ", ")
}

func fullNames(ws []Workload) (out []string) {
	for _, w := range ws {
		out = append(out, w.Namespace+"/"+w.Name)
	}
	return out
}

// Report measures everything that an auditor can use. It only reads, and asks what would happen.
func (c *Cluster) Report(ctx context.Context, saved bool) (*Report, error) {
	d, v, err := c.diamond(ctx, saved)
	if err != nil {
		return nil, err
	}
	// Clusters often have the same name. This one never changes.
	r := &Report{Cluster: c.Context, UID: string(v.ns[metav1.NamespaceSystem].UID), Version: d.Version, Made: time.Now().UTC().Truncate(time.Second), Level: d.Level, Spaces: v.spaces, Apps: len(v.ws), Facets: d.Facets}
	if r.Attempts, err = c.attempts(ctx, v); err != nil {
		return nil, fmt.Errorf("try dangerous pods: %w", err)
	}
	policy, err := c.cis(ctx, v, d, r.Attempts)
	if err != nil {
		return nil, err
	}
	r.Standards = append(r.Standards, Standard{ID: "cis", Name: "CIS Kubernetes Benchmark, section 5", Edition: "1.12 and 2.0, which number these points the same way", Link: "https://www.cisecurity.org/benchmark/kubernetes",
		About: "The benchmark leaves this whole section to be checked by hand. Its other sections are about the settings of the control plane and the nodes. For those, use a tool such as kube-bench. The points are in our own words, so read them next to the benchmark.", Controls: policy})
	for _, s := range mapped {
		r.Standards = append(r.Standards, s.answer(d))
	}
	r.Limits = []string{
		"This isn't a certificate, and it doesn't say that you comply with a standard. Only an auditor can say that.",
		"It covers the namespaces with your apps and tools. The cluster's own namespaces, such as kube-system, aren't tested.",
		"It's what we saw at that moment, with the rights of the person who ran it. A rule that makes an exception for that person would look different to others.",
		"Nothing was changed. We asked Kubernetes what it would say to a dangerous pod, without starting one.",
	}
	return r, nil
}

// How well your protection supports a control. That's less than meeting it, so it has other words.
var supports = [4]string{"level-0", "level-1", "level-2", "level-3"}

// mapping links a point of a standard to the sides of the diamond that say something about it.
type mapping struct {
	id, asks string
	facets   []string
	left     string
}

// mappedStandard is a standard, and which sides of the diamond each of its points is about.
type mappedStandard struct {
	Standard
	points []mapping
}

// answer reports how far those sides are. The weakest one counts.
func (m mappedStandard) answer(d *Diamond) Standard {
	s := m.Standard
	for _, p := range m.points {
		x := Control{ID: p.id, Asks: p.asks, Facts: []string{}, Left: p.left, Facets: p.facets, Status: Unknown}
		least, seen := LevelZeroTrust, len(p.facets) > 0
		for _, id := range p.facets {
			f := d.Facets[slices.IndexFunc(d.Facets, func(f Facet) bool { return f.ID == id })]
			if f.Unknown != "" {
				seen = false
				x.fact("%s: we couldn't look.", f.Title)
				continue
			}
			least = min(least, f.Level)
			x.fact("%s: %s.", f.Title, levelNames[f.Level])
		}
		if seen {
			x.Status = supports[least]
		} else if len(p.facets) == 0 {
			x.Status = Judge
		}
		s.Controls = append(s.Controls, x)
	}
	return s
}

var mapped = []mappedStandard{{
	Standard{ID: "nist-800-207", Name: "NIST SP 800-207, Zero Trust Architecture, section 2.1", Edition: "August 2020", Link: "https://doi.org/10.6028/NIST.SP.800-207",
		About: "NIST's seven tenets of zero trust, in its own words. It says: “These tenets are the ideal goal, though it must be acknowledged that not all tenets may be fully implemented in their purest form for a given strategy.” They are about a whole organisation, and a cluster is one part of it. The choice of which side supports which tenet is ours."},
	[]mapping{
		{"1", "All data sources and computing services are considered resources.", nil, "Whether every service and store outside this cluster is known too. The diamond covers each app and tool in the namespaces named above."},
		{"2", "All communication is secured regardless of network location.", []string{"identity", "network"}, "Traffic from visitors to your front door, and from the cluster to places outside."},
		{"3", "Access to individual enterprise resources is granted on a per-session basis.", []string{"identity", "permissions"}, "How long the sessions of people last. Between services, a mesh checks who is calling, and an app's Kubernetes credentials expire by themselves."},
		{"4", "Access to resources is determined by dynamic policy—including the observable state of client identity, application/service, and the requesting asset—and may include other behavioral and environmental attributes.", []string{"identity", "network", "starting"}, "The dynamic part. These rules go by which service is calling. They don't look at its behaviour, the time or the state of a device."},
		{"5", "The enterprise monitors and measures the integrity and security posture of all owned and associated assets.", []string{"vulnerabilities", "watching", "images"}, "The nodes themselves, and the computers of the people who manage the cluster."},
		{"6", "All resource authentication and authorization are dynamic and strictly enforced before access is allowed.", []string{"starting", "identity", "permissions"}, "How people sign in to the cluster, such as with a second factor."},
		{"7", "The enterprise collects as much information as possible about the current state of assets, network infrastructure and communications and uses it to improve its security posture.", []string{"watching", "vulnerabilities", "running"}, "Whether you keep audit logs and network logs, for how long, and who reads them."},
	},
}, {
	Standard{ID: "nist-800-53", Name: "NIST SP 800-53, Security and Privacy Controls", Edition: "Revision 5, release 5.2.0", Link: "https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final",
		About: "Only the controls that a cluster itself can help with. For each, you see how far the sides of your diamond are that support it, and the weakest side counts. The controls also ask for written rules, named people and regular reviews, which no tool can see. The choice of which side supports which control is ours."},
	[]mapping{
		{"AC-3", "Access Enforcement", []string{"permissions", "network"}, "Who approves access, and how."},
		{"AC-4", "Information Flow Enforcement", []string{"network", "identity"}, "Which flows you approved, and why."},
		{"AC-6", "Least Privilege", []string{"permissions", "starting", "running"}, "The rights of people, which come from your sign-in system."},
		{"CA-7", "Continuous Monitoring", []string{"watching", "vulnerabilities"}, "Your strategy, and who reads the results."},
		{"CM-6", "Configuration Settings", []string{"starting", "watching"}, "The settings of the nodes and the control plane."},
		{"CM-7", "Least Functionality", []string{"starting", "running", "network"}, "Which functions you decided to allow."},
		{"CM-14", "Signed Components", []string{"images"}, "How you guard the signing keys."},
		{"IA-9", "Service Identification and Authentication", []string{"identity"}, "Services outside the mesh."},
		{"RA-5", "Vulnerability Monitoring and Scanning", []string{"vulnerabilities"}, "How fast you repair what is found."},
		{"SC-7", "Boundary Protection", []string{"network"}, "The firewall and the network around the cluster."},
		{"SC-7(5)", "Deny by Default — Allow by Exception", []string{"network"}, "Who approves an exception."},
		{"SC-8(1)", "Cryptographic Protection (in transmission)", []string{"identity"}, "Traffic from visitors to your front door."},
		{"SI-3", "Malicious Code Protection", []string{"images", "running"}, "Machines outside the cluster."},
		{"SI-4", "System Monitoring", []string{"watching", "running"}, "Who gets the alerts, and what they do then."},
		{"SI-7(15)", "Code Authentication", []string{"images"}, "The software on the nodes themselves."},
	},
}}

func (c *Cluster) hasGroup(name string) bool {
	l, err := c.kube.Discovery().ServerGroups()
	return err == nil && slices.ContainsFunc(l.Groups, func(g metav1.APIGroup) bool { return g.Name == name })
}

// netEngine names what enforces network rules, if we know it.
func (c *Cluster) netEngine(ctx context.Context) string {
	for _, k := range slices.Sorted(maps.Keys(netEngines)) {
		l, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{LabelSelector: k, Limit: 1})
		if err == nil && len(l.Items) > 0 {
			return netEngines[k]
		}
	}
	return ""
}

var netEngines = map[string]string{"k8s-app=cilium": "Cilium", "k8s-app=calico-node": "Calico", "k8s-app=kindnet": "Kindnet"}
