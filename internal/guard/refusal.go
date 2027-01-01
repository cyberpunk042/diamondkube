package guard

import (
	"cmp"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// Reason is one cause of a refusal, in our own words.
type Reason struct {
	Title string `json:"title"`
	Why   string `json:"why,omitempty"`
	Fix   string `json:"fix,omitempty"`
}

// Refusal is something the cluster didn't let start.
type Refusal struct {
	Namespace string    `json:"namespace"`
	Kind      string    `json:"kind"`
	Name      string    `json:"name"`
	At        time.Time `json:"at"`
	Now       bool      `json:"now"` // it still can't start
	App       bool      `json:"app"` // the app is there, and its pods were refused. Otherwise someone tried to make it
	By        string    `json:"by"`  // who refused it
	Reasons   []Reason  `json:"reasons"`
	// Said is the cluster's own text. Anyone who can write a policy can put words in it.
	Said string `json:"said"`
}

var (
	// Any brand can prefix a policy name, so the match is any label followed by a rule's id.
	// The ruleByID check below rejects what isn't one of ours.
	ownRefusal = regexp.MustCompile(`\b([a-z0-9][a-z0-9-]*?)-([a-z0-9-]+)`)
	podLevel   = regexp.MustCompile(`violates PodSecurity "(baseline|restricted):`)
	// podOf finds the deployment in the name that Kubernetes makes up for a pod.
	podOf = regexp.MustCompile(`^(.+)-[a-z0-9]{6,10}-[a-z0-9]{5}$`)
	// blockedEvent is how Kyverno notes on a policy that it refused something.
	blockedEvent = regexp.MustCompile(`^([A-Z][A-Za-z]*) ([a-z0-9-]+)/([a-z0-9.-]+): \[[^\]]*\] fail \(blocked\)`)
)

// podLevelChecks are the names that Kubernetes gives its own checks on pods.
var podLevelChecks = []struct{ text, rule, title, fix string }{
	{"allowPrivilegeEscalation != false", "no-privilege-gain", "", ""},
	{"runAsNonRoot != true", "no-root", "", ""},
	{"runAsUser=0", "no-root", "", ""},
	{"unrestricted capabilities", "", "Every extra power of root is dropped", `Set securityContext.capabilities.drop: ["ALL"] on every container.`},
	{"non-default capabilities", "", "No extra powers of root", "Remove what securityContext.capabilities.add lists."},
	{"seccompProfile", "", "A filter on system calls", "Set securityContext.seccompProfile.type: RuntimeDefault for the pod."},
	{"privileged (", "no-privileged", "", ""},
	{"host namespaces", "no-host-access", "", ""},
	{"hostPath volumes", "no-host-files", "", ""},
	{"hostPort", "", "No ports on the node itself", "Remove hostPort, and use a service instead."},
	{"restricted volume types", "", "Only ordinary kinds of volumes", "Use a configMap, secret, emptyDir, projected or persistentVolumeClaim volume."},
}

// ruleByID finds a rule, also one that only exists with some choices. It's nil if there is none.
func ruleByID(id string) *Rule {
	c := Choices{}
	for _, l := range [][]Rule{Rules, {exploitedImages(c, nil), scannedImages(nil, nil), signedImages(c, ImageFacts{}), knownImages(c, ImageFacts{})}} {
		for i := range l {
			if l[i].ID == id {
				return &l[i]
			}
		}
	}
	return nil
}

func cut(s string, most int) string {
	if r := []rune(s); len(r) > most {
		return string(r[:most]) + "…"
	}
	return s
}

func (r *Rule) reason() Reason { return Reason{r.Title, r.Why, r.Fix} }

// WhyRefused reads the message of a refusal. Its answer only holds text of our own. It returns ""
// when the message isn't about a refusal.
func WhyRefused(said string) (by string, out []Reason) {
	add := func(r Reason) {
		if !slices.Contains(out, r) {
			out = append(out, r)
		}
	}
	for _, m := range ownRefusal.FindAllStringSubmatch(said, -1) {
		id := strings.TrimSuffix(strings.TrimSuffix(m[2], "-debug"), "-report")
		if r := ruleByID(id); r != nil {
			by = "A rule of DiamondKube"
			add(r.reason())
		}
	}
	if m := podLevel.FindStringSubmatch(said); m != nil {
		by = "Kubernetes' own " + m[1] + " level, which is set on the namespace"
		for _, c := range podLevelChecks {
			if !strings.Contains(said, c.text) {
				continue
			}
			if r := ruleByID(c.rule); r != nil {
				add(r.reason())
			} else {
				add(Reason{Title: c.title, Fix: c.fix})
			}
		}
	}
	if by != "" {
		return by, out
	}
	for _, level := range []int{LevelBaseline, LevelIntermediary} {
		for _, p := range chartPolicies[level] {
			if regexp.MustCompile(`(^|[^a-z-])` + p + `([^a-z-]|$)`).MatchString(said) {
				by = "Kyverno's standard policies"
				add(Reason{Title: "The policy " + p, Fix: "See \"" + p + "\" in Kyverno's list of policies for what it asks."})
			}
		}
	}
	switch {
	case by != "":
	case strings.Contains(said, "failed calling webhook") && strings.Contains(said, "kyverno"):
		by = "Kubernetes, because Kyverno didn't answer"
		add(Reason{"Kyverno isn't answering", "With strict rules, nothing may start while nobody can check it.", "Look at the pods in the namespace kyverno. Everything can start again once they run."})
	case strings.Contains(said, "failed calling webhook"):
		by = "Kubernetes, because a tool that checks new apps didn't answer"
	case strings.Contains(said, "exceeded quota"):
		by = "The namespace's quota"
		add(Reason{"The namespace has used up what it may have", "A quota limits how much one namespace can take.", "Remove something, or ask whoever manages the quota for more."})
	case strings.Contains(said, "denied the request"), strings.Contains(said, "is forbidden"):
		by = "A rule that DiamondKube didn't write"
	}
	return by, out
}

// Refusals lists what the cluster didn't let start, newest first. It only reads. Kubernetes keeps
// its notes for a while, usually an hour, so older ones are gone.
func (c *Cluster) Refusals(ctx context.Context) ([]Refusal, error) {
	all := map[string]*Refusal{}
	note := func(ns, kind, name, said string, at time.Time, app, now bool) {
		if strings.HasPrefix(ns, testPrefix) || strings.HasPrefix(name, testPrefix) {
			return // our own test attacks
		}
		by, why := WhyRefused(said)
		if by == "" {
			return
		}
		k := kind + "/" + ns + "/" + name
		old := all[k]
		if old == nil {
			old = &Refusal{Namespace: ns, Kind: kind, Name: name, At: at, By: by, Reasons: []Reason{}, Said: cut(said, 700)}
			all[k] = old
		} else if at.After(old.At) {
			old.At, old.By, old.Said = at, by, cut(said, 700)
		}
		old.Now, old.App = old.Now || now, old.App || app
		for _, r := range why { // an app that breaks several rules gets a message for each
			if !slices.Contains(old.Reasons, r) {
				old.Reasons = append(old.Reasons, r)
			}
		}
	}

	owner := map[string]string{} // the deployment behind a replica set
	rss, err := c.kube.AppsV1().ReplicaSets("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list replicasets: %w", err)
	}
	for _, x := range rss.Items {
		if o := metav1.GetControllerOf(&x); o != nil && o.Kind == "Deployment" {
			owner[x.Namespace+"/"+x.Name] = o.Name
		}
	}
	deps, err := c.kube.AppsV1().Deployments("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list deployments: %w", err)
	}
	stuck := map[string]bool{}
	for _, d := range deps.Items {
		for _, x := range d.Status.Conditions {
			if x.Type == "ReplicaFailure" && x.Status == corev1.ConditionTrue {
				stuck[d.Namespace+"/"+d.Name] = true
				note(d.Namespace, "Deployment", d.Name, x.Message, x.LastUpdateTime.Time, true, true)
			}
		}
	}
	// An app that's refused gets a new pod name for each try, so name the app instead.
	parent := map[string]string{} // by the name of a pod without its random end
	for k, d := range owner {
		parent[k] = "Deployment/" + d
	}
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	for _, w := range ws {
		if w.Kind != "Pod" && w.Kind != "Deployment" {
			parent[w.Namespace+"/"+w.Name] = w.Kind + "/" + w.Name
		}
	}
	app := func(ns, kind, name string) (string, string) {
		if kind == "ReplicaSet" {
			if d := owner[ns+"/"+name]; d != "" {
				return "Deployment", d
			}
		}
		if i := strings.LastIndex(name, "-"); kind == "Pod" && i > 0 {
			if k, n, ok := strings.Cut(parent[ns+"/"+name[:i]], "/"); ok {
				return k, n
			}
			if m := podOf.FindStringSubmatch(name); m != nil {
				return "Deployment", m[1]
			}
		}
		return kind, name
	}
	events := func(reason string, f func(corev1.Event, time.Time)) error {
		o := metav1.ListOptions{FieldSelector: "reason=" + reason, Limit: 500}
		for {
			l, err := c.kube.CoreV1().Events("").List(ctx, o)
			if err != nil {
				return fmt.Errorf("list events: %w", err)
			}
			for _, e := range l.Items {
				at := e.LastTimestamp.Time
				if at.IsZero() {
					at = cmp.Or(e.EventTime.Time, e.CreationTimestamp.Time)
				}
				f(e, at)
			}
			if o.Continue = l.Continue; o.Continue == "" {
				return nil
			}
		}
	}
	if err := events("FailedCreate", func(e corev1.Event, at time.Time) {
		ns := e.InvolvedObject.Namespace
		kind, name := app(ns, e.InvolvedObject.Kind, e.InvolvedObject.Name)
		note(ns, kind, name, e.Message, at, true, kind == "Deployment" && stuck[ns+"/"+name])
	}); err != nil {
		return nil, err
	}
	// What Kyverno refuses at the door never exists, so it's only noted on the policy.
	if err := events("PolicyViolation", func(e corev1.Event, at time.Time) {
		if m := blockedEvent.FindStringSubmatch(e.Message); m != nil && m[1] != "Policy" {
			kind, name := app(m[2], m[1], m[3])
			note(m[2], kind, name, "Policy "+e.InvolvedObject.Name+" failed: denied the request: "+e.Message, at, false, false)
		}
	}); err != nil {
		return nil, err
	}
	out := []Refusal{}
	for _, r := range all {
		out = append(out, *r)
	}
	slices.SortFunc(out, func(a, b Refusal) int {
		if a.Now != b.Now {
			if a.Now {
				return -1
			}
			return 1
		}
		return cmp.Or(b.At.Compare(a.At), strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name))
	})
	return out[:min(len(out), 100)], nil
}

// breaks lists the rules that an app's own definition doesn't meet.
func breaks(w Workload) (out []*Rule, err error) {
	for i := range Rules {
		ok, err := Rules[i].Passes(w.Full())
		if err != nil {
			return nil, err
		}
		if !ok {
			out = append(out, &Rules[i])
		}
	}
	return out, nil
}

// secretsOf counts the secrets that an app gets. It never reads one.
func secretsOf(w Workload) int {
	found := map[string]bool{}
	spec, _ := w.Pod["spec"].(map[string]any)
	add := func(o map[string]any, path ...string) {
		if n := str(o, path...); n != "" {
			found[n] = true
		}
	}
	for _, v := range list(spec["volumes"]) {
		m, _ := v.(map[string]any)
		add(m, "secret", "secretName")
		parts, _, _ := unstructured.NestedSlice(m, "projected", "sources")
		for _, p := range parts {
			add(p.(map[string]any), "secret", "name")
		}
	}
	for _, v := range slices.Concat(list(spec["initContainers"]), list(spec["containers"])) {
		m, _ := v.(map[string]any)
		for _, e := range list(m["env"]) {
			add(e.(map[string]any), "valueFrom", "secretKeyRef", "name")
		}
		for _, e := range list(m["envFrom"]) {
			add(e.(map[string]any), "secretRef", "name")
		}
	}
	return len(found)
}
