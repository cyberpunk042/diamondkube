package guard

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	psa "k8s.io/pod-security-admission/api"
	pss "k8s.io/pod-security-admission/policy"
)

// Levels of protection. A cluster is only as strong as its weakest facet.
const (
	LevelNone = iota
	LevelBaseline
	LevelIntermediary
	LevelZeroTrust
)

// How a fact counts.
const (
	Good = "good"
	Gap  = "gap"
	Info = "info"
)

// Fact is one thing DiamondKube saw, and what it means for the facet.
type Fact struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
}

// Step is the next thing to do for a facet.
type Step struct {
	Text    string `json:"text"`
	Risk    string `json:"risk,omitempty"`    // what could go wrong
	Command string `json:"command,omitempty"` // to run in a terminal
	Wizard  bool   `json:"wizard,omitempty"`  // the wizard can do it
	Page    string `json:"page,omitempty"`    // the question on the Ask page that helps
}

// Facet is one side of a cluster's protection.
type Facet struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Why   string `json:"why"`
	Level int    `json:"level"`
	// Unknown says why it couldn't be judged. Unknown never counts as protected.
	Unknown string `json:"unknown,omitempty"`
	// Limit is the highest level that DiamondKube can judge so far.
	Limit int       `json:"limit"`
	Goals [3]string `json:"goals"` // what each level asks for
	Facts []Fact    `json:"facts"`
	Next  *Step     `json:"next,omitempty"`
}

func (f *Facet) say(kind, format string, a ...any) {
	f.Facts = append(f.Facts, Fact{kind, fmt.Sprintf(format, a...)})
}

// Diamond is the whole picture.
type Diamond struct {
	Context string    `json:"context"`
	Version string    `json:"version"`
	At      time.Time `json:"at"` // when it was judged
	Level   int       `json:"level"`
	First   string    `json:"first"` // the facet to work on first
	Facets  []Facet   `json:"facets"`
	// Ready is what a cluster needs before you rely on it.
	Ready   []Ready `json:"ready"`
	Unknown string  `json:"unknown,omitempty"` // why we don't know that
	// History is how it got here, if someone kept it.
	History []Shift `json:"history"`
	Kept    string  `json:"kept,omitempty"`   // the file with it
	Unkept  string  `json:"unkept,omitempty"` // why it couldn't be written
}

// view is everything the facets share. Each one reads the rest itself.
type view struct {
	c      *Cluster
	ws     []Workload
	spaces []string // namespaces with apps
	ns     map[string]corev1.Namespace
	saved  bool // this cluster has a saved setup
}

// Diamond judges every facet. It only reads. saved tells whether this cluster has a saved setup.
func (c *Cluster) Diamond(ctx context.Context, saved bool) (*Diamond, error) {
	d, _, err := c.diamond(ctx, saved)
	return d, err
}

// diamond judges every facet. A facet that can't be read says why, and counts as nothing: unknown is never
// protected.
func (c *Cluster) diamond(ctx context.Context, saved bool) (*Diamond, *view, error) {
	d, v, err := c.judge(ctx, saved)
	if err != nil {
		return nil, nil, err
	}
	if d.Ready, err = c.ready(ctx); err != nil {
		d.Ready, d.Unknown = []Ready{}, "We couldn't look: "+err.Error()
	}
	for _, id := range order {
		i := slices.IndexFunc(d.Facets, func(f Facet) bool { return f.ID == id })
		if d.Facets[i].Level == d.Level && d.Facets[i].Next != nil {
			d.First = id
			break
		}
	}
	return d, v, nil
}

// judge asks each facet, except the ones to skip.
func (c *Cluster) judge(ctx context.Context, saved bool, skip ...string) (*Diamond, *view, error) {
	version, err := c.kube.Discovery().ServerVersion()
	if err != nil {
		return nil, nil, fmt.Errorf("reach the cluster: %w", err)
	}
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, nil, err
	}
	l, err := c.kube.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, nil, fmt.Errorf("list namespaces: %w", err)
	}
	v := &view{c: c, ws: ws, ns: map[string]corev1.Namespace{}, saved: saved}
	for _, n := range l.Items {
		v.ns[n.Name] = n
	}
	for _, w := range ws {
		if !slices.Contains(v.spaces, w.Namespace) {
			v.spaces = append(v.spaces, w.Namespace)
		}
	}
	d := &Diamond{Context: c.Context, Version: version.GitVersion, At: time.Now(), Level: LevelZeroTrust, History: []Shift{}}
	for _, x := range facets {
		if slices.Contains(skip, x.ID) {
			continue
		}
		f := x.Facet
		f.Facts = []Fact{}
		if err := x.judge(ctx, v, &f); err != nil {
			// One thing we may not read must not hide the rest.
			f.Level, f.Unknown, f.Next = LevelNone, "We couldn't look: "+err.Error(), nil
		}
		d.Facets = append(d.Facets, f)
		d.Level = min(d.Level, f.Level)
	}
	return d, v, nil
}

// ready reads what the list for production needs, and judges it.
func (c *Cluster) ready(ctx context.Context) ([]Ready, error) {
	nodes, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list nodes: %w", err)
	}
	pods, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	return c.judgeReady(ctx, nodes.Items, pods.Items)
}

// order is what to do first among facets of the same level: what an attacker gains most from.
var order = []string{"permissions", "starting", "network", "running", "images", "vulnerabilities", "watching", "identity"}

var facets = []struct {
	Facet
	judge func(context.Context, *view, *Facet) error
}{
	{Facet{ID: "starting", Title: "Starting apps", Limit: LevelZeroTrust, Why: "Dangerous settings are refused before an app runs.",
		Goals: [3]string{"The standard Baseline policies block", "The standard Restricted policies block", "Apps also can't change their own files, with no exceptions"}}, judgeStarting},
	{Facet{ID: "images", Title: "Images", Limit: LevelZeroTrust, Why: "Only code that you expect can run.",
		Goals: [3]string{"Every image has a fixed version", "Only from places you know", "Only signed by you"}}, judgeImages},
	{Facet{ID: "vulnerabilities", Title: "Vulnerabilities", Limit: LevelZeroTrust, Why: "You know which running apps have holes that attackers know too.",
		Goals: [3]string{"Every running app is scanned", "You're told about those being exploited now", "Images with one of those can't start"}}, judgeVulnerabilities},
	{Facet{ID: "running", Title: "Running apps", Limit: LevelZeroTrust, Why: "Someone who gets inside an app can't do much there.",
		Goals: [3]string{"KubeArmor or Tetragon watches", "It blocks stolen credentials and dropped tools", "It also blocks shells and package managers"}}, judgeRunning},
	{Facet{ID: "network", Title: "Network", Limit: LevelZeroTrust, Why: "A hacked app can't reach the others, or send your data away.",
		Goals: [3]string{"Every app namespace denies everything by default, in and out", "Opened for each app, port and internet address", "System namespaces too"}}, judgeNetwork},
	{Facet{ID: "identity", Title: "Service identity", Limit: LevelZeroTrust, Why: "Services prove who they are, instead of trusting an address.",
		Goals: [3]string{"Your apps are in a service mesh", "Calls must be encrypted", "Calls are denied unless allowed"}}, judgeIdentity},
	{Facet{ID: "permissions", Title: "Permissions and secrets", Limit: LevelZeroTrust, Why: "An app that is cluster admin can switch off everything else.",
		Goals: [3]string{"No app is cluster admin", "Apps get no Kubernetes credentials unless they need them", "Only the permissions they use, and encrypted secrets"}}, judgePermissions},
	{Facet{ID: "watching", Title: "Watching", Limit: LevelZeroTrust, Why: "You find out when protection disappears.",
		Goals: [3]string{"A saved setup that you can check", "It checks by itself, and tells you", "It also tells you when it stops"}}, judgeWatching},
}

// each reads every object of a kind. It reports false if the cluster doesn't have that kind.
func (c *Cluster) each(ctx context.Context, gvr schema.GroupVersionResource, f func(unstructured.Unstructured)) (bool, error) {
	return c.pages(ctx, gvr, 500, f)
}

// pages does the same, with this many objects at a time.
func (c *Cluster) pages(ctx context.Context, gvr schema.GroupVersionResource, size int64, f func(unstructured.Unstructured)) (bool, error) {
	return c.pagesIn(ctx, gvr, "", size, f)
}

// pagesIn is the same for one namespace. Without a name it means all of them.
func (c *Cluster) pagesIn(ctx context.Context, gvr schema.GroupVersionResource, ns string, size int64, f func(unstructured.Unstructured)) (bool, error) {
	if !c.serves(gvr) {
		return false, nil
	}
	o := metav1.ListOptions{Limit: size}
	for {
		l, err := c.dyn.Resource(gvr).Namespace(ns).List(ctx, o)
		if err != nil {
			return true, fmt.Errorf("list %s: %w", gvr.Resource, err)
		}
		for _, x := range l.Items {
			f(x)
		}
		if o.Continue = l.GetContinue(); o.Continue == "" {
			return true, nil
		}
	}
}

// appNames is a short list for a sentence.
func appNames(ws []Workload) string {
	var s []string
	for _, w := range ws {
		s = append(s, w.Name)
	}
	return few3(s)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func there(n int, one, many string) string {
	if n == 1 {
		return "There is 1 " + one
	}
	return fmt.Sprintf("There are %d %s", n, many)
}

// The policies of Kyverno's kyverno-policies chart, by level. disallow-host-probes is left out,
// because the chart only adds it on newer clusters.
var chartPolicies = map[int][]string{
	LevelBaseline: {"disallow-capabilities", "disallow-host-namespaces", "disallow-host-path", "disallow-host-ports", "disallow-host-process",
		"disallow-privileged-containers", "disallow-proc-mount", "disallow-selinux", "restrict-apparmor-profiles", "restrict-seccomp", "restrict-sysctls"},
	LevelIntermediary: {"disallow-capabilities-strict", "disallow-privilege-escalation", "require-run-as-non-root-user",
		"require-run-as-nonroot", "restrict-seccomp-strict", "restrict-volume-types"},
}

const chartCategory = "Pod Security Standards ("

// The chart that belongs to each Kyverno version we know, by its exact content.
const (
	policiesChart        = "oci://ghcr.io/kyverno/charts/kyverno-policies"
	policiesChartVersion = "3.10.0"
	policiesChartFor     = "v1.20."
)

// policiesCommand is the helm command for Kyverno's standard policies. For a Kyverno that we tested, it names
// the version of the chart that belongs to it.
func policiesCommand(verb, kyverno, extra string) string {
	version := ""
	if strings.HasPrefix(kyverno, policiesChartFor) {
		version = " --version " + policiesChartVersion
	}
	return "helm " + verb + " kyverno-policies " + policiesChart + version + " -n kyverno" + extra
}

// standards runs Kubernetes' own checks for a level on each app, and returns those that break it.
func standards(ws []Workload, level psa.Level) (breaks []Workload, why map[string]int, err error) {
	e, err := pss.NewEvaluator(pss.DefaultChecks(), nil)
	if err != nil {
		return nil, nil, err
	}
	why = map[string]int{}
	for _, w := range ws {
		var p corev1.Pod
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(w.Full(), &p); err != nil {
			return nil, nil, err
		}
		r := pss.AggregateCheckResults(e.EvaluatePod(psa.LevelVersion{Level: level, Version: psa.LatestVersion()}, &p.ObjectMeta, &p.Spec))
		if !r.Allowed {
			breaks = append(breaks, w)
			for _, x := range r.ForbiddenReasons {
				why[x]++
			}
		}
	}
	return breaks, why, nil
}

// nodeToolSpaces finds the namespaces where only tools of the nodes themselves break the Baseline
// standard, and names those tools.
func nodeToolSpaces(ws []Workload) (map[string][]string, error) {
	bad, _, err := standards(ws, psa.LevelBaseline)
	if err != nil {
		return nil, err
	}
	out, mixed := map[string][]string{}, map[string]bool{}
	for _, w := range bad {
		if t := nodeToolOf(w); t == nil {
			mixed[w.Namespace] = true
		} else if !slices.Contains(out[w.Namespace], t.name) {
			out[w.Namespace] = append(out[w.Namespace], t.name)
		}
	}
	for ns := range mixed {
		delete(out, ns)
	}
	return out, nil
}

var skippedSpaces = regexp.MustCompile(`request\.namespace in \[([^\]]*)\]`)

// leftOut lists the namespaces that the standard policies skip.
func leftOut(chart map[string]unstructured.Unstructured) map[string]bool {
	out := map[string]bool{}
	for _, o := range chart {
		l, _, _ := unstructured.NestedSlice(o.Object, "spec", "matchConditions")
		for _, x := range l {
			m, _ := x.(map[string]any)
			e, _ := m["expression"].(string)
			if found := skippedSpaces.FindStringSubmatch(e); found != nil && str(m, "name") == "exclude-namespaces" {
				for _, ns := range strings.Split(found[1], ",") {
					out[strings.Trim(ns, ` "'`)] = true
				}
			}
		}
	}
	return out
}

// leaveOut is the part of that command for namespaces whose apps need the node. already are those that the
// chart leaves out now: helm replaces the whole list, so they have to be in it again.
func leaveOut(atNode map[string][]string, already map[string]bool) string {
	all := maps.Clone(already)
	for ns := range atNode {
		all[ns] = true
	}
	if len(all) == 0 {
		return ""
	}
	return " --set 'vpolExclude.excludeNamespaces={" + strings.Join(slices.Sorted(maps.Keys(all)), ",") + "}'"
}

// nodeSystem names the parts of the cluster itself that work on the nodes, so the standard policies
// would refuse them. Kyverno leaves kube-system alone by itself, but not these.
func nodeSystem(there map[string]corev1.Namespace) map[string][]string {
	out := map[string][]string{}
	for ns, name := range map[string]string{"kubearmor": "KubeArmor", "local-path-storage": "The local path provisioner"} {
		if _, ok := there[ns]; ok {
			out[ns] = []string{name}
		}
	}
	return out
}

// limitsTools reports whether the wizard's rules block in a namespace, apart from their exceptions.
// prefix is the cluster's brand's, so a renamed setup's own rules are the ones that count.
func limitsTools(rules map[string]*unstructured.Unstructured, ns, prefix string) bool {
	for _, id := range []string{"no-privileged", "no-host-access", "no-host-files"} {
		if o := rules[prefix+id]; o == nil || !blocks(o) || slices.Contains(excluded(o), ns) {
			return false
		}
	}
	return true
}

// judgeStarting asks what refuses unsafe pods: our own rules, Kyverno's standard policies, or Kubernetes' Pod
// Security Standards. The least protected namespace with apps decides.
func judgeStarting(ctx context.Context, v *view, f *Facet) error {
	k, err := v.c.kyverno(ctx)
	if err != nil {
		return err
	}
	chart, installed, blocking, err := v.c.standardPolicies(ctx)
	if err != nil {
		return err
	}
	if old, err := v.c.oldPolicies(ctx); err != nil {
		f.say(Info, "We couldn't read the old kinds of Kyverno policy, so there could be some that nothing runs.")
	} else if old.left > 0 {
		if yes, known := runsOld(k.Version); known && !yes {
			f.say(Gap, "%s of a kind that this Kyverno doesn't run any more. %d should block. Step 2 replaces them.", plural(old.left, "policy is", "policies are"), old.leftBlocking)
		} else {
			f.say(Info, "%s of a kind that Kyverno 1.%d stops running. Step 2 replaces them.", plural(old.left, "policy is", "policies are"), retiredSince)
		}
	}
	ours, own := map[string]bool{}, 0
	rules := map[string]*unstructured.Unstructured{}
	if _, err := v.c.each(ctx, policyGVR, func(o unstructured.Unstructured) {
		if o.GetLabels()[managedByLabel] == managedBy {
			own++
			ours[o.GetName()] = blocks(&o) && len(excluded(&o)) <= len(systemNamespaces)
			rules[o.GetName()] = &o
		}
	}); err != nil {
		return err
	}
	names := map[int]string{LevelBaseline: "Baseline", LevelIntermediary: "Restricted"}
	switch {
	case installed == LevelNone && len(chart) > 0:
		f.say(Gap, "Only some of Kyverno's standard policies are here (%d).", len(chart))
	case installed == LevelNone && k.Installed:
		f.say(Info, "Kyverno's standard policies aren't installed.")
	case installed > blocking:
		f.say(Gap, "Kyverno's standard %s policies are installed, but they only report. They don't stop anything yet.", names[installed])
	}
	if blocking > LevelNone && k.Ready {
		f.say(Good, "Kyverno's standard %s policies block.", names[blocking])
	} else if blocking > LevelNone {
		f.say(Gap, "Kyverno's standard policies are installed, but Kyverno isn't running properly.")
		blocking = LevelNone
	}

	// Kubernetes' own check works for each namespace, with or without Kyverno.
	f.Level = LevelIntermediary
	labelled := 0
	atNode, err := nodeToolSpaces(v.ws)
	if err != nil {
		return err
	}
	skipped := leftOut(chart)
	leave := nodeSystem(v.ns)
	maps.Copy(leave, atNode)
	var refused []string
	if blocking > LevelNone {
		for _, ns := range slices.Sorted(maps.Keys(nodeSystem(v.ns))) {
			if !skipped[ns] {
				refused = append(refused, leave[ns]...)
				f.say(Gap, "%s can't restart or update in %s, because the standard policies refuse it.", leave[ns][0], ns)
			}
		}
	}
	for _, ns := range v.spaces {
		own := map[string]int{"baseline": LevelBaseline, "restricted": LevelIntermediary}[v.ns[ns].Labels[psa.EnforceLevelLabel]]
		if own > LevelNone {
			labelled++
		}
		here := blocking
		if skipped[ns] {
			here = LevelNone
			if len(atNode[ns]) > 0 && limitsTools(rules, ns, v.c.brandPrefix()) {
				here = LevelIntermediary // every other pod there still has to follow our rules
				f.say(Info, "%s can't follow the standard, so it has exceptions for exactly what it needs. The wizard's rules hold for everything else in %s.", few3(atNode[ns]), ns)
			} else {
				f.say(Gap, "Kyverno's standard policies leave out %s.", ns)
			}
		} else if blocking > LevelNone && len(atNode[ns]) > 0 {
			refused = append(refused, atNode[ns]...)
			f.say(Gap, "%s can't restart or update in %s, because the standard policies refuse it.", few3(atNode[ns]), ns)
		}
		f.Level = min(f.Level, max(own, here))
	}
	if len(v.spaces) == 0 {
		f.Level = blocking
	}
	if labelled > 0 {
		f.say(Good, "Kubernetes' own check blocks in %d of %s.", labelled, plural(len(v.spaces), "namespace", "namespaces"))
	}
	if len(refused) > 0 {
		f.Level = LevelNone
		f.Next = &Step{Text: "Leave these tools out of the standard policies, before a node restarts: " + few3(refused) + ". Then let the wizard allow exactly what they need.",
			Command: policiesCommand("upgrade", k.Version, " --reuse-values"+leaveOut(leave, skipped))}
		return nil
	}
	if own > 0 {
		f.say(Info, "The wizard's rules are on (%d). They don't cover the whole standard set.", own)
		holds := 0
		if _, err := v.c.each(ctx, lockBindGVR, func(o unstructured.Unstructured) {
			if o.GetLabels()[managedByLabel] == managedBy {
				holds += locked([]*unstructured.Unstructured{&o})
			}
		}); err != nil {
			f.say(Info, "We couldn't read which rules Kubernetes itself follows.")
		} else if holds > 0 {
			f.say(Good, "Kubernetes itself follows %s too, so switching Kyverno off doesn't let everything in.", plural(holds, "of them", "of them"))
		} else if v.c.serves(lockGVR) && slices.ContainsFunc(slices.Collect(maps.Values(rules)), blocks) && labelled < len(v.spaces) {
			f.say(Gap, "Whoever switches Kyverno off lets every pod in. In step 3, let Kubernetes follow the rules too.")
		}
	}

	if f.Level < LevelIntermediary {
		// Making the policies that are there block means all of them, not only the next level.
		target := max(f.Level+1, installed)
		next := map[int]psa.Level{LevelBaseline: psa.LevelBaseline, LevelIntermediary: psa.LevelRestricted}[target]
		bad, why, err := standards(v.ws, next)
		if err != nil {
			return err
		}
		title := names[target]
		var toolsToo []Workload
		bad = slices.DeleteFunc(bad, func(w Workload) bool {
			if nodeToolOf(w) == nil || len(atNode[w.Namespace]) == 0 {
				return false
			}
			toolsToo = append(toolsToo, w)
			return true
		})
		if len(toolsToo) > 0 {
			f.say(Info, "The %s standard doesn't fit tools that work on the nodes: %s. The command below leaves them out, and the wizard then allows exactly what they need.", title, appNames(toolsToo))
		}
		if len(bad) == 0 {
			f.say(Good, "All your apps already meet the %s standard.", title)
		} else {
			reasons := slices.SortedFunc(maps.Keys(why), func(a, b string) int { return 2*(why[b]-why[a]) + strings.Compare(a, b) })
			f.say(Info, "The %s standard would refuse %s: %s.", title, plural(len(bad), "app", "apps"), appNames(bad))
			f.say(Info, "What stands in the way: %s", few(reasons))
		}
		risk := ""
		if len(bad) > 0 {
			risk = "Fix " + appNames(bad) + " first. Otherwise " + map[bool]string{true: "it", false: "they"}[len(bad) == 1] + " can't restart or update."
		}
		profile := " --set podSecurityStandard=" + string(next) + leaveOut(leave, skipped)
		var spaces []string // where Kubernetes' own check fits
		for _, ns := range v.spaces {
			if len(atNode[ns]) == 0 {
				spaces = append(spaces, ns)
			}
		}
		switch {
		case !k.Installed:
			f.Next = &Step{Text: "Turn on Kubernetes' own check. It needs nothing installed.", Risk: risk,
				Command: "kubectl label --overwrite namespace " + strings.Join(spaces, " ") + " " + psa.EnforceLevelLabel + "=" + string(next)}
		case installed <= f.Level:
			verb, more := "install", profile
			if len(chart) > 0 {
				verb, more = "upgrade", " --reuse-values"+profile
			}
			if blocking > LevelNone { // what already blocks must go on blocking
				more += " --set validationFailureAction=Enforce"
				f.Next = &Step{Text: "Move up to Kyverno's standard Restricted policies. They block at once, like the ones you have.", Risk: risk, Command: policiesCommand(verb, k.Version, more)}
				break
			}
			f.Next = &Step{Text: "Install Kyverno's standard policies. At first they only report, so nothing stops working.", Command: policiesCommand(verb, k.Version, more)}
		default:
			f.Next = &Step{Text: "Make the standard policies block.", Risk: risk,
				Command: policiesCommand("upgrade", k.Version, " --reuse-values --set validationFailureAction=Enforce"+leaveOut(leave, skipped))}
		}
		return nil
	}
	exceptions := 0
	if _, err := v.c.each(ctx, exceptionGVR, func(unstructured.Unstructured) { exceptions++ }); err != nil {
		return err
	}
	if exceptions > 0 {
		f.say(Gap, "%s to Kyverno's rules.", there(exceptions, "exception", "exceptions"))
	}
	endless := map[string]bool{}
	for _, o := range rules {
		for _, x := range noted(o) {
			if x.Tool == "" && (x.Until == "" || x.over(time.Now())) {
				endless[x.Account+" in "+x.Namespace] = true
			}
		}
	}
	if len(endless) > 0 {
		f.say(Gap, "These exceptions have no end date, or it has passed: %s.", few3(slices.Sorted(maps.Keys(endless))))
	}
	if ours[v.c.brandPrefix()+"read-only-files"] && exceptions+len(endless) == 0 {
		f.Level = LevelZeroTrust
		f.say(Good, "Apps can't change their own files.")
		return nil
	}
	f.Next = &Step{Text: "Turn on read-only files for every app. Remove exceptions, or give each one an end date.", Wizard: true}
	return nil
}

// unsigned lists the apps with an image from a place whose signatures nobody checks.
func unsigned(ws []Workload, signed []string) (mine []Workload, tools []string) {
	re := regexp.MustCompile(placesPattern(signed))
	for _, w := range ws {
		if !slices.ContainsFunc(podImages(w.Pod), func(i string) bool { return !mustBeSigned(re, i) }) {
			continue
		}
		if t := makerOf(w); t == "" {
			mine = append(mine, w)
		} else if !slices.Contains(tools, t) {
			tools = append(tools, t)
		}
	}
	slices.Sort(tools)
	return mine, tools
}

// judgeImages asks whether only known, signed images may run.
func judgeImages(ctx context.Context, v *view, f *Facet) error {
	k, err := v.c.kyverno(ctx)
	if err != nil {
		return err
	}
	on, others := map[string]bool{}, 0
	var signed []string
	for _, gvr := range []schema.GroupVersionResource{policyGVR, imagePolicyGVR} {
		if _, err := v.c.each(ctx, gvr, func(o unstructured.Unstructured) {
			if o.GetLabels()[managedByLabel] == managedBy {
				prefix := v.c.brandPrefix()
				on[strings.TrimPrefix(o.GetName(), prefix)] = blocks(&o) && len(excluded(&o)) <= len(systemNamespaces)
				if x := o.GetAnnotations()[placesNote]; x != "" && o.GetName() == prefix+signedRule {
					signed = strings.Split(x, ",")
				}
			} else if gvr == imagePolicyGVR {
				others++
			}
		}); err != nil {
			return err
		}
	}
	i := slices.IndexFunc(Rules, func(r Rule) bool { return r.ID == "fixed-image-version" })
	var loose []Workload
	for _, w := range v.ws {
		if ok, err := Rules[i].Passes(w.Pod); err != nil {
			return err
		} else if !ok {
			loose = append(loose, w)
		}
	}
	if len(loose) > 0 {
		f.say(Gap, "%s an image without a fixed version: %s.", plural(len(loose), "app uses", "apps use"), appNames(loose))
	} else {
		f.say(Good, "Every app uses a fixed image version today.")
	}
	for _, x := range []struct{ rule, good string }{
		{"fixed-image-version", "New apps can't use an image without a fixed version."},
		{knownRule, "Images from unknown places are refused."},
		{signedRule, "Every image of your own apps needs your signature."},
	} {
		if !on[x.rule] || !k.Ready {
			break
		}
		if x.rule == signedRule {
			mine, tools := unsigned(v.ws, signed)
			f.say(Good, "Images from %s need your signature.", few3(signed))
			if len(tools) > 0 {
				f.say(Info, "The images of these tools are their makers' work, and don't carry your signature: %s.", few3(tools))
			}
			if len(mine) > 0 {
				f.say(Gap, "Nobody checks who built the images of: %s.", appNames(mine))
				f.Next = &Step{Text: "Copy these images to your own registry, sign them there, and use those. Then add that place under \"signed\" in the wizard.", Wizard: true}
				return nil
			}
		}
		f.Level++
		f.say(Good, "%s", x.good)
	}
	if others > 0 {
		f.say(Info, "%s that DiamondKube didn't write, and can't judge.", there(others, "image policy", "image policies"))
	}
	if f.Level < LevelZeroTrust {
		f.Next = &Step{Wizard: true, Text: []string{"Refuse images without a fixed version.", "Accept images only from places you know.", "Accept only images that you signed."}[f.Level]}
	}
	return nil
}

// judgeVulnerabilities asks whether something scans the running apps, and what happens with what it finds.
func judgeVulnerabilities(ctx context.Context, v *view, f *Facet) error {
	s, err := v.c.scans(ctx)
	if err != nil {
		return err
	}
	if s.scanner == "" {
		f.say(Gap, "Nothing scans your running apps.")
		f.Next = installScanner()
		return nil
	}
	f.say(Good, "%s scans this cluster.", s.scanner)
	retired := slices.ContainsFunc(v.ws, func(w Workload) bool { t := toolOf(w); return t != nil && t.name == "ingress-nginx" })
	if retired {
		f.say(Gap, "ingress-nginx lets visitors in here. Its makers retired it in March 2026, so nobody repairs new holes in it.")
	}
	infected := false
	s.each(func(x *scan) {
		infected = infected || s.scanner == trivyOperator && slices.Contains(infectedTrivy, x.version)
	})
	if infected {
		f.say(Gap, "A version of Trivy that scanned here was replaced by attackers in March 2026 (CVE-2026-33634). If you ran it back then, treat the secrets it could read as stolen.")
	}
	var holes, waiting []Workload
	ws := scannable(v.ws)
	serious, rest := 0, 0
	s.each(func(x *scan) { serious, rest = serious+x.serious, rest+x.rest })
	for i, a := range s.risks(ws) {
		if !a.Scanned {
			waiting = append(waiting, ws[i])
		}
		if a.Exploited > 0 {
			holes = append(holes, ws[i])
		}
	}
	if len(holes) > 0 {
		f.say(Gap, "%s a vulnerability that attackers are known to use: %s.", plural(len(holes), "app has", "apps have"), appNames(holes))
	} else if len(waiting) < len(ws) {
		f.say(Good, "None of the scanned apps has a vulnerability that's known to be exploited.")
	}
	if serious+rest > 0 {
		f.say(Info, "It also found %s with a fix, and %d other vulnerabilities. Those can wait for your next update.", plural(serious, "serious one", "serious ones"), rest)
	}
	if old := s.old(); old != "" {
		f.say(Gap, "%s", old)
	} else {
		f.say(Info, "Compared with the US government's list of exploited vulnerabilities from %s.", day0(s.kev.Released))
	}
	if len(waiting) > 0 || len(ws) == 0 {
		f.say(Gap, "Not scanned yet, or not possible: %s.", appNames(waiting))
		f.Next = &Step{Text: "Wait for the first scans, or see why they're missing. Often it's a registry that needs a password.", Command: "kubectl logs -n trivy-system deployment/trivy-operator"}
		if s.scanner == kubescape {
			f.Next.Command = "kubectl logs -n kubescape deployment/kubevuln"
		} else if lost, err := v.c.scansLost(ctx); err != nil {
			return err
		} else if lost {
			f.Next = &Step{Text: "No scan is running, and Trivy Operator doesn't repeat one that failed. Start it again, and it scans what's missing. If an app is still missing after that, look at its log. Often it's a registry that needs a password.", Command: scanAgain}
		}
		return nil
	}
	f.Level = LevelBaseline
	f.say(Good, "Every app is scanned.")
	if retired {
		f.Next = &Step{Text: "Replace ingress-nginx with something that still gets repairs, such as Envoy Gateway, Traefik, Contour, Kong, HAProxy, or the NGINX Ingress Controller, which its own company keeps up. DiamondKube recognises each of these.",
			Risk: "Visitors come in through it, so let both run until the new one answers for every address."}
		return nil
	}

	w, err := v.c.WatcherState(ctx)
	if err != nil {
		return err
	}
	told := len(w.Through) > 0 || w.Prom.Loaded && w.Prom.Routed
	if !w.Running || !told || time.Since(w.Scanned) > time.Hour {
		f.say(Gap, "Nobody tells you when a new one turns up.")
		f.Next = &Step{Text: "Start the watcher in the last step of the wizard, or update it if it's an older one.", Wizard: true}
		return nil
	}
	f.Level = LevelIntermediary
	f.say(Good, "The watcher tells you when one that's being exploited turns up.")

	blocked, skips, waits := false, []string(nil), false
	if _, err := v.c.each(ctx, mutatingGVR, func(o unstructured.Unstructured) { waits = waits || ours(&o) && o.GetName() == waitPolicy }); err != nil {
		return err
	}
	if _, err := v.c.each(ctx, policyGVR, func(o unstructured.Unstructured) {
		if ours(&o) && o.GetName() == v.c.brandPrefix()+exploitedRule && blocks(&o) {
			blocked = true
			for _, ns := range excluded(&o) {
				if !slices.Contains(systemNamespaces, ns) {
					skips = append(skips, ns)
				}
			}
		}
	}); err != nil {
		return err
	}
	m, _, err := v.c.refusedList(ctx)
	if err != nil {
		return err
	}
	switch {
	case !blocked:
		f.say(Gap, "An image with one of those can still start.")
		f.Next = &Step{Text: "Refuse images that attackers know how to break into.", Wizard: true}
	case m == nil || !strings.Contains(m.Data[refusedKey], exploitedTest):
		f.say(Gap, "Kyverno's list of refused images is gone, so it refuses none.")
		f.Next = &Step{Text: "Run the wizard again to write the list.", Wizard: true}
	case len(skips) > 0:
		f.say(Gap, "Images with one of those are refused, but only reported in %s.", few3(skips))
		f.Next = &Step{Text: "Update the apps there, then run the wizard again.", Wizard: true}
	default:
		f.Level = LevelZeroTrust
		f.say(Good, "Images with one of those can't start.")
		if waits {
			f.say(Good, "A new image waits until it was scanned.")
		} else if v.c.canGate() == nil {
			f.say(Info, "A new image already runs while its first scan is on. Step 3 can make it wait.")
		}
		if len(holes) > 0 {
			f.Next = &Step{Text: "Update " + appNames(holes) + ". New copies can't start once the time you gave them is over."}
		}
	}
	return nil
}

// judgeRunning asks what limits an app that already runs. It reads the live policies, so a deleted or
// weakened one shows.
func judgeRunning(ctx context.Context, v *view, f *Facet) error {
	for _, w := range v.ws {
		if t := nodeToolOf(w); t != nil && slices.Contains([]string{"Falco", "Tracee", "NeuVector"}, t.name) && w.Kind == "DaemonSet" {
			f.say(Info, "%s is here too. DiamondKube doesn't read what it sees, or judge its rules.", t.name)
		}
	}
	k, t, err := v.c.keeper(ctx)
	if err != nil {
		return err
	}
	if !t.Installed {
		f.say(Gap, "Nothing limits what happens inside a running app.")
		f.Next = &Step{Text: "Install " + k.name + ".", Risk: "It loads a monitor on every node, so try it on a test cluster first.", Command: k.install}
		return nil
	}
	if !t.Ready {
		what, command := k.whyNot(t)
		f.say(Gap, "%s", what)
		f.Next = &Step{Text: "Find out why " + k.name + " isn't ready.", Command: command}
		if len(t.quit) > 0 {
			f.Next.Text = "Start " + k.name + " again there."
		}
		return nil
	}
	f.Level = LevelBaseline
	f.say(Good, "%s is running.", k.name)
	weak, err := v.c.powerless(ctx, k)
	if err != nil {
		return err
	}
	block, others, err := v.c.guarded(ctx, v.ws)
	if err != nil {
		return err
	}
	if others > 0 {
		f.say(Info, "%s that DiamondKube didn't write, and can't judge.", there(others, "policy about running apps", "policies about running apps"))
	}
	if weak > 0 {
		f.say(Gap, "It can't block anything on %s.", plural(weak, "node", "nodes"))
		return nil
	}
	open := func(ids ...string) (out []Workload) {
		for _, w := range v.ws {
			if slices.ContainsFunc(Guards, func(g Guard) bool {
				return (len(ids) == 0 || slices.Contains(ids, g.ID)) && !block[w.Namespace+"/"+guardName(g, w)]
			}) {
				out = append(out, w)
			}
		}
		return out
	}
	basic, all := open("no-credentials", "no-dropped-tools"), open()
	// A tool keeps what its makers built in, and an app that really uses Kubernetes must read its credentials.
	// The permissions facet limits what those are good for.
	g, err := v.c.grants(ctx)
	if err != nil {
		return err
	}
	var tools []string
	own := func(l []Workload) []Workload {
		return slices.DeleteFunc(l, func(w Workload) bool {
			t := makerOf(w)
			if t != "" {
				tools = append(tools, t)
			}
			return t != ""
		})
	}
	basic, all = own(basic), own(all)
	reads := func(w Workload) bool { // only its own credentials are open
		return len(g.has(w.Namespace, account(w))) > 0 && !slices.ContainsFunc(Guards, func(g Guard) bool {
			return g.ID != "no-credentials" && !block[w.Namespace+"/"+guardName(g, w)]
		})
	}
	var readers []Workload
	for _, w := range basic {
		if reads(w) {
			readers = append(readers, w)
		}
	}
	basic, all = slices.DeleteFunc(basic, reads), slices.DeleteFunc(all, reads)
	if len(readers) > 0 {
		f.say(Info, "These use Kubernetes, so they can read their own credentials: %s.", appNames(readers))
	}
	if len(tools) > 0 {
		slices.Sort(tools)
		f.say(Info, "These tools keep something that they need themselves, such as their credentials or a shell: %s.", few3(slices.Compact(tools)))
	}
	switch {
	case len(basic) > 0 || len(v.ws) == 0:
		f.say(Gap, "%s blocked from using stolen credentials or dropped tools: %s.", plural(len(basic), "app isn't", "apps aren't"), appNames(basic))
	case len(all) > 0:
		f.Level = LevelIntermediary
		f.say(Good, "Stolen credentials and dropped tools are blocked in every app.")
		f.say(Gap, "%s still open a shell or install packages: %s.", plural(len(all), "app can", "apps can"), appNames(all))
	default:
		f.Level = LevelZeroTrust
		f.say(Good, "Shells, package managers, stolen credentials and dropped tools are blocked in every app of yours.")
	}
	if f.Level < LevelZeroTrust {
		f.Next = &Step{Text: "Protect your running apps.", Wizard: true}
	}
	return nil
}

var generatingGVR = schema.GroupVersionResource{Group: "policies.kyverno.io", Version: "v1", Resource: "generatingpolicies"}

// letsEverythingOut recognises our opening to the outside. It's the one that leaves out the cloud's credentials.
func letsEverythingOut(p networkingv1.NetworkPolicy) bool {
	return slices.ContainsFunc(p.Spec.Egress, func(r networkingv1.NetworkPolicyEgressRule) bool {
		return slices.ContainsFunc(r.To, func(x networkingv1.NetworkPolicyPeer) bool {
			return x.IPBlock != nil && x.IPBlock.CIDR == "0.0.0.0/0" && len(x.IPBlock.Except) > 0
		})
	})
}

// denied tells whether a namespace refuses everything it doesn't list, coming in and going out.
func denied(ps []networkingv1.NetworkPolicy) (in, out bool) {
	everywhere := func(peers []networkingv1.NetworkPolicyPeer, ports []networkingv1.NetworkPolicyPort) bool {
		return len(ports) == 0 && (len(peers) == 0 || slices.ContainsFunc(peers, func(p networkingv1.NetworkPolicyPeer) bool {
			return p.IPBlock != nil && (strings.HasSuffix(p.IPBlock.CIDR, "/0"))
		}))
	}
	holeIn, holeOut := false, false
	for _, p := range ps {
		all := len(p.Spec.PodSelector.MatchLabels)+len(p.Spec.PodSelector.MatchExpressions) == 0
		has := func(t networkingv1.PolicyType) bool { return slices.Contains(p.Spec.PolicyTypes, t) }
		in, out = in || (all && has(networkingv1.PolicyTypeIngress)), out || (all && has(networkingv1.PolicyTypeEgress))
		for _, r := range p.Spec.Ingress {
			holeIn = holeIn || everywhere(r.From, r.Ports)
		}
		for _, r := range p.Spec.Egress {
			holeOut = holeOut || everywhere(r.To, r.Ports)
		}
	}
	return in && !holeIn, out && !holeOut
}

// judgeNetwork asks who may connect to whom. It looks at the rules of Kubernetes, Calico and Cilium, whoever
// wrote them, and at whether the network follows them at all.
func judgeNetwork(ctx context.Context, v *view, f *Facet) error {
	if x, err := v.c.readCilium(ctx); err != nil {
		return err
	} else if x != nil && x.off != "" {
		f.say(Gap, "%s So no network rule works here.", x.off)
		f.Next = &Step{Text: "Let Cilium follow network rules again. Its settings are in the config map cilium-config."}
		return nil
	}
	l, err := v.c.kube.NetworkingV1().NetworkPolicies("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list network policies: %w", err)
	}
	by := map[string][]networkingv1.NetworkPolicy{}
	for _, p := range l.Items {
		by[p.Namespace] = append(by[p.Namespace], p)
	}
	var in, out []string // still open
	var opened, free, onPurpose, everyone []string
	spaces := 0
	for _, ns := range v.spaces {
		if clusterSpace(ns) {
			continue
		}
		spaces++
		for _, w := range v.ws {
			if w.Namespace == ns && len(onNode([]Workload{w}, ns)) > 0 {
				if t := nodeToolOf(w); t != nil {
					onPurpose = append(onPurpose, w.Name)
				} else {
					free = append(free, w.Name)
				}
			}
		}
		// What you opened on purpose isn't a hole.
		i, o := denied(slices.DeleteFunc(slices.Clone(by[ns]), func(p networkingv1.NetworkPolicy) bool {
			if argoOwn(&p) {
				return true
			}
			if ours(&p) && strings.HasPrefix(p.Name, linkPrefix) && len(p.Spec.Ingress) == 1 && len(p.Spec.Ingress[0].From) == 0 {
				everyone = append(everyone, strings.TrimPrefix(p.Annotations[linkNote], "everyone to "))
			}
			if p.Name != outPolicy || !ours(&p) {
				return false
			}
			if letsEverythingOut(p) {
				opened = append(opened, ns)
			}
			return true
		}))
		if !i {
			in = append(in, ns)
		}
		if !o {
			out = append(out, ns)
		}
	}
	var bare, public []string // databases that anyone can connect to
	for _, w := range v.ws {
		if keepsData(w) == nil || clusterSpace(w.Namespace) {
			continue
		}
		if slices.Contains(in, w.Namespace) {
			bare = append(bare, storeOf(w).name+" ("+appInWords(w.id())+")")
		}
		if s, err := v.c.outward(ctx, w); err != nil {
			return err
		} else if s != "" {
			public = append(public, storeOf(w).name+" ("+appInWords(w.id())+", by the service "+s+")")
		}
	}
	if len(bare) > 0 {
		f.say(Gap, "Every app in the cluster can connect to these databases, as far as the network goes: %s.", few3(bare))
	}
	if len(public) > 0 {
		f.say(Gap, "These databases are open outside the cluster: %s.", few3(public))
	}
	say := func(open []string, good, gap string) {
		if len(open) == 0 {
			f.say(Good, "%s", good)
		} else {
			f.say(Gap, gap, few3(open))
		}
	}
	say(in, "Every namespace with apps refuses incoming connections by default.", "Anything in the cluster can connect to: %s.")
	say(out, "Every namespace with apps refuses outgoing connections by default.", "Apps can connect to anything, including the internet, from: %s.")

	if len(free) > 0 {
		f.say(Gap, "No network rule applies to %s, because it uses its node's network. Turn that off in the app's settings.", few3(free))
	}
	if len(onPurpose) > 0 {
		f.say(Info, "No network rule applies to these tools, because their work is on the node's own network: %s.", few3(onPurpose))
	}
	if len(opened) > 0 {
		f.say(Info, "These may connect outside the cluster, because you or a tool's settings said so: %s.", few3(opened))
	}

	if len(everyone) > 0 {
		f.say(Info, "You opened these to everyone: %s.", strings.Join(everyone, "; "))
	}

	plugins, own := []string{}, 0
	global, trial := false, false
	if _, err := v.c.each(ctx, calicoStagedGVR, func(o unstructured.Unstructured) { trial = trial || ours(&o) }); err != nil {
		return err
	}
	calico, ok := v.c.calicoReads(calicoGVR.Resource)
	if !ok {
		calico = calicoGVR
	}
	for _, x := range []struct {
		name string
		gvr  schema.GroupVersionResource
	}{
		{"Calico", calico},
		{"Cilium", ciliumWideGVR},
	} {
		has, err := v.c.each(ctx, x.gvr, func(o unstructured.Unstructured) {
			if ours(&o) {
				global = true
			} else if _, forNodes, _ := unstructured.NestedMap(o.Object, "spec", "nodeSelector"); !calicoOwn(o) && !forNodes {
				own++
			}
		})
		if err != nil {
			return err
		}
		if has {
			if plugins = append(plugins, x.name); global {
				f.say(Good, "%s also refuses everything that no rule allows, for the whole cluster at once.", x.name)
				continue
			}
			f.say(Info, "This cluster uses %s, which can deny by default for the whole cluster at once.", x.name)
		}
	}
	if trial {
		f.say(Info, "Calico is trying network limits out. They refuse nothing yet, so they don't count here.")
	}
	var named []string
	whole := map[string]bool{} // where websites are allowed for all apps together
	if _, err := v.c.each(ctx, ciliumGVR, func(o unstructured.Unstructured) {
		if ours(&o) && o.GetName() == sitesPolicy {
			named = append(named, o.GetNamespace())
			whole[o.GetNamespace()] = true
		} else if ours(&o) && strings.HasPrefix(o.GetName(), appPrefix) && !slices.Contains(named, o.GetNamespace()) {
			if b, _ := json.Marshal(o.Object["spec"]); strings.Contains(string(b), "toFQDNs") {
				named = append(named, o.GetNamespace())
			}
		}
	}); err != nil {
		return err
	}
	if len(named) > 0 {
		f.say(Info, "These may only connect to the websites that you allowed by name: %s.", few3(named))
	}
	future := false
	if _, err := v.c.each(ctx, generatingGVR, func(o unstructured.Unstructured) {
		b, _ := json.Marshal(o.Object["spec"])
		future = future || (strings.Contains(string(b), "NetworkPolicy") && strings.Contains(string(b), "namespaces"))
	}); err != nil {
		return err
	}
	if len(in)+len(out) > 0 && own > 0 {
		f.Unknown = there(own, plugins[0]+" rule", strings.Join(plugins, " and ")+" rules") + " for the whole cluster. DiamondKube can't judge those yet."
		return nil
	}
	if future {
		f.say(Good, "New namespaces get network rules by themselves.")
	} else if own == 0 {
		f.say(Gap, "A namespace you create tomorrow starts wide open.")
	}
	f.say(Info, "Not every cluster follows network rules. The wizard's last test tries real connections.")
	if len(in)+len(out)+len(free) == 0 && spaces > 0 && future {
		f.Level = LevelBaseline
		return v.eachApp(ctx, by, whole, f)
	}
	if len(in)+len(out) == 0 && future {
		f.Next = &Step{Text: "Take these apps off their node's network: " + few3(free) + ". The wizard can write the fix.", Wizard: true}
		return nil
	}
	f.Next = &Step{Text: "Choose \"Deny by default\" for the network. It opens only what your apps need.", Wizard: true,
		Risk: "Network rules work at once, also on running apps. The wizard watches them, and puts everything back if one breaks."}
	return nil
}

// broad says how a network rule lets in, or out, more than the apps that need it.
func broad(p networkingv1.NetworkPolicy, isApps func(ns string) bool) string {
	whole := func(peers []networkingv1.NetworkPolicyPeer) bool {
		return slices.ContainsFunc(peers, func(x networkingv1.NetworkPolicyPeer) bool {
			if x.IPBlock != nil || (x.PodSelector != nil && len(x.PodSelector.MatchLabels)+len(x.PodSelector.MatchExpressions) > 0) {
				return false
			}
			if x.NamespaceSelector == nil {
				return true // all of its own namespace
			}
			names := []string{x.NamespaceSelector.MatchLabels["kubernetes.io/metadata.name"]}
			for _, e := range x.NamespaceSelector.MatchExpressions {
				if e.Key == "kubernetes.io/metadata.name" && e.Operator == metav1.LabelSelectorOpIn {
					names = append(names, e.Values...)
				}
			}
			names = slices.DeleteFunc(names, func(s string) bool { return s == "" })
			return len(names) == 0 || slices.ContainsFunc(names, isApps)
		})
	}
	for _, r := range p.Spec.Ingress {
		if whole(r.From) {
			return "in"
		}
	}
	for _, r := range p.Spec.Egress {
		if len(r.To) == 0 || whole(r.To) {
			return "out"
		}
		for _, x := range r.To {
			if x.IPBlock == nil {
				continue
			}
			b, err := netip.ParsePrefix(x.IPBlock.CIDR)
			if err != nil || b.Bits() < 8 {
				return "outside"
			}
			if all := len(p.Spec.PodSelector.MatchLabels)+len(p.Spec.PodSelector.MatchExpressions) == 0; all && !b.Addr().IsPrivate() && !b.Addr().IsLinkLocalUnicast() {
				return "out" // an address outside, open to every app here
			}
		}
	}
	return ""
}

// eachApp judges whether the namespaces that deny by default open only what each app needs.
func (v *view) eachApp(ctx context.Context, by map[string][]networkingv1.NetworkPolicy, whole map[string]bool, f *Facet) error {
	tool := v.toolSpace()
	isApps := func(ns string) bool { return slices.Contains(v.spaces, ns) && !tool(ns) }
	var inside, outside, tools []string
	for _, ns := range v.spaces {
		if clusterSpace(ns) {
			continue
		}
		if tool(ns) {
			tools = append(tools, ns)
			continue
		}
		var how []string
		for _, p := range by[ns] {
			how = append(how, broad(p, isApps))
		}
		if whole[ns] || slices.Contains(how, "in") || slices.Contains(how, "out") {
			inside = append(inside, ns)
		}
		if slices.Contains(how, "outside") {
			outside = append(outside, ns)
		}
	}
	if len(tools) > 0 {
		f.say(Info, "The parts of these tools may connect to each other: %s. Their settings don't show how.", few3(tools))
	}
	if len(outside) > 0 {
		f.say(Gap, "Every address outside the cluster is open to: %s. A stolen file could go anywhere.", few3(outside))
	}
	if len(inside) > 0 {
		f.say(Gap, "Rules here are for a whole namespace, not for each app: %s. One hacked app can reach its neighbours.", few3(inside))
	}
	if len(inside)+len(outside) > 0 {
		f.Next = &Step{Text: "Choose \"App by app\" for the network, and allow single addresses instead of everything outside.", Wizard: true,
			Risk: "A connection that no setting mentions is refused. Look at the live connections first. The wizard also watches your apps, and puts everything back if one breaks."}
		return nil
	}
	f.Level = LevelIntermediary
	f.say(Good, "Each app has a rule of its own, with only the connections it needs.")
	return v.closedSystem(ctx, by, f)
}

// closedSystem looks at the namespaces of the cluster itself. Zero trust closes those too.
func (v *view) closedSystem(ctx context.Context, by map[string][]networkingv1.NetworkPolicy, f *Facet) error {
	pods, err := v.c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list pods: %w", err)
	}
	var open, onNode, closed []string
	system := systemPods(pods.Items)
	for _, ns := range slices.Sorted(maps.Keys(system)) {
		inside := false
		for _, p := range system[ns] {
			if p.host {
				onNode = append(onNode, p.name)
			} else {
				inside = true
			}
		}
		if !inside {
			continue
		}
		if in, out := denied(by[ns]); in && out {
			closed = append(closed, ns)
		} else {
			open = append(open, ns)
		}
	}
	if len(onNode) > 0 {
		f.say(Info, "These parts of the cluster use their node's network, where no network rule applies: %s.", few3(onNode))
	}
	if len(open) > 0 {
		f.say(Gap, "The cluster's own namespaces accept and make any connection: %s.", few3(open))
		f.Next = &Step{Text: "Close these too, one at a time. The wizard's preview has a button for each that it knows every part of.", Wizard: true,
			Risk: "A mistake here can stop every app. The wizard tries a new pod and a name lookup, and puts everything back if one fails."}
		return nil
	}
	f.Level = LevelZeroTrust
	if len(closed) > 0 {
		f.say(Good, "The cluster's own namespaces deny by default too: %s.", few3(closed))
	}
	return nil
}

// judgeIdentity asks whether services know who is calling. That needs a service mesh.
func judgeIdentity(ctx context.Context, v *view, f *Facet) error {
	istio, linkerd := v.c.serves(meshes[0].gvr), v.c.serves(meshes[1].gvr)
	if !istio && !linkerd {
		f.say(Gap, "There's no service mesh, so services trust any caller that can reach them.")
		f.say(Info, "A small cluster can do without one. A mesh adds work and uses memory.")
		return nil
	}
	if istio {
		m, err := v.c.istioNow(ctx)
		if err != nil {
			return err
		}
		if m != nil {
			return judgeIstio(ctx, v, f, m)
		}
		if !linkerd {
			f.Unknown = "This cluster has parts of Istio, but we couldn't find what controls it."
			return nil
		}
	}
	m, err := v.c.linkerdNow(ctx)
	if err != nil {
		return err
	}
	if m == nil {
		f.Unknown = "This cluster has parts of Linkerd, but we couldn't find what controls it."
		return nil
	}
	return judgeLinkerd(ctx, v, f, m)
}

// spacesIn lists the namespaces that a rule of Istio allows as a whole.
func spacesIn(rules []any) (out []string) {
	for _, r := range rules {
		m, _ := r.(map[string]any)
		from, _, _ := unstructured.NestedSlice(m, "from")
		for _, x := range from {
			l, _, _ := unstructured.NestedStringSlice(x.(map[string]any), "source", "namespaces")
			out = append(out, l...)
		}
	}
	return out
}

// toolSpace returns what tells whether a namespace only has a tool, a gateway or a part of the cluster.
func (v *view) toolSpace() func(ns string) bool {
	n := newNetwork()
	n.findTools(v.ws)
	return func(ns string) bool {
		return clusterSpace(ns) || slices.Contains(toolSpaces, ns) || len(n.tools[ns].names) > 0 || onlyGateway(ns, v.ws)
	}
}

// judgeIstio judges Istio's rules: which namespaces are in the mesh, take only encrypted calls, and say who
// may call.
func judgeIstio(ctx context.Context, v *view, f *Facet, m *istio) error {
	f.say(Good, "Istio is installed.")
	var spaces, outside []string
	for _, ns := range v.spaces {
		if clusterSpace(ns) || slices.ContainsFunc(m.control, func(k string) bool { return strings.HasPrefix(k, ns+"/") }) {
			continue
		}
		if spaces = append(spaces, ns); m.out[ns] != "" {
			outside = append(outside, ns)
		}
	}
	if len(spaces) == 0 {
		f.say(Info, "There are no apps yet.")
		return nil
	}

	// A tool or a gateway is one thing in a namespace of its own, so there its namespace says enough.
	n := newNetwork()
	n.findTools(v.ws)
	tool := func(ns string) bool {
		return clusterSpace(ns) || slices.Contains(toolSpaces, ns) || len(n.tools[ns].names) > 0 || onlyGateway(ns, v.ws)
	}
	isApps := func(ns string) bool { return slices.Contains(v.spaces, ns) && !tool(ns) }
	strict, denies := map[string]bool{}, map[string]bool{}
	var doors, byNamespace []string // exceptions to encryption, and limits that only name a namespace
	var gateways []string
	place := func(o unstructured.Unstructured) string {
		if o.GetNamespace() == m.root {
			return ""
		}
		return o.GetNamespace()
	}
	if _, err := v.c.each(ctx, encryptGVR, func(o unstructured.Unstructured) {
		_, some := o.Object["spec"].(map[string]any)["selector"]
		ns, mode := place(o), str(o.Object, "spec", "mtls", "mode")
		if !some && mode == "STRICT" {
			strict[ns] = true
		}
		ports, _, _ := unstructured.NestedMap(o.Object, "spec", "portLevelMtls")
		loose := mode == "PERMISSIVE" || mode == "DISABLE"
		for p := range ports {
			loose = loose || str(ports, p, "mode") != "STRICT"
		}
		if some && loose && hasGateway(ns, v.ws) { // visitors don't have an identity in the mesh
			gateways = append(gateways, strings.TrimPrefix(o.GetName(), plainPrefix)+" in "+ns)
		} else if some && loose && ns != "" {
			doors = append(doors, strings.TrimPrefix(o.GetName(), plainPrefix)+" in "+ns)
		} else if !some && loose && ns != "" { // it wins over the rule for the whole mesh
			doors = append(doors, "all of "+ns)
		}
	}); err != nil {
		return err
	}
	if _, err := v.c.each(ctx, accessGVR, func(o unstructured.Unstructured) {
		spec, _ := o.Object["spec"].(map[string]any)
		rules, _ := spec["rules"].([]any)
		if a := str(spec, "action"); (a == "" || a == "ALLOW") && spec["selector"] == nil && spec["targetRefs"] == nil && len(rules) == 0 {
			denies[place(o)] = true // allows nothing
		}
		if ours(&o) && slices.ContainsFunc(spacesIn(rules), isApps) && !tool(o.GetNamespace()) && !slices.Contains(byNamespace, o.GetNamespace()) {
			byNamespace = append(byNamespace, o.GetNamespace())
		}
	}); err != nil {
		return err
	}
	var plain, open []string
	for _, ns := range spaces {
		if !strict[""] && !strict[ns] {
			plain = append(plain, ns)
		}
		if !denies[""] && !denies[ns] {
			open = append(open, ns)
		}
	}

	if len(outside) > 0 {
		f.say(Gap, "Not fully in the mesh: %s.", few3(outside))
		f.Next = &Step{Text: "Add your namespaces to the mesh, one at a time. " + outside[0] + ": " + m.out[outside[0]]}
		if m.ambient {
			f.Next.Command = "kubectl label namespace " + outside[0] + " istio.io/dataplane-mode=ambient"
		}
		return nil
	}
	f.Level = LevelBaseline
	f.say(Good, "Every namespace with apps is in the mesh.")
	if len(plain) > 0 {
		f.say(Gap, "Calls may still come in without encryption: %s.", few3(plain))
		f.Next = &Step{Text: "Choose \"Require encryption\" for service identity.", Wizard: true,
			Risk: "Callers outside the mesh are cut off. The wizard keeps a door open where it sees that one is needed, watches your apps, and puts everything back if one breaks."}
		return nil
	}
	f.Level = LevelIntermediary
	f.say(Good, "Calls must be encrypted.")
	if len(gateways) > 0 {
		f.say(Info, "Visitors come in through a gateway, which nobody can ask for an identity: %s.", few3(gateways))
	}
	if len(doors) > 0 {
		f.say(Gap, "Exceptions, which still accept calls without encryption: %s. A gateway of Istio in front of them would solve that.", few3(doors))
	}
	if len(open) > 0 {
		f.say(Gap, "Any service in the mesh may call any app in: %s.", few3(open))
		f.Next = &Step{Text: "Choose \"Only known callers\" for service identity.", Wizard: true,
			Risk: "A call that the wizard can't see is refused. It watches your apps, and puts everything back if one breaks."}
		return nil
	}
	f.say(Good, "Calls are denied unless a rule allows them.")
	if len(byNamespace) > 0 {
		f.say(Gap, "Callers are allowed by their namespace, not one app at a time: %s.", few3(byNamespace))
		f.Next = &Step{Text: "Choose \"App by app\" for service identity.", Wizard: true, Risk: "A call that the wizard can't see is refused. It watches your apps, and puts everything back if one breaks."}
		return nil
	}
	var shared []string
	fix := ""
	for _, ns := range spaces {
		if tool(ns) {
			continue
		}
		for _, x := range sharedAccounts(ns, v.ws) {
			shared = append(shared, strings.Join(x.Apps, " and ")+" in "+ns)
			fix = cmp.Or(fix, x.Fix)
		}
	}
	if len(shared) > 0 {
		f.say(Gap, "Istio knows an app by its account, and these share one or use the default: %s.", few3(shared))
		f.Next = &Step{Text: "Give each app an account of its own. Then run the wizard again.", Command: fix, Risk: "The apps restart. If one has permissions in Kubernetes, give the new account those too."}
		return nil
	}
	f.say(Good, "Each app only accepts the apps that need it, by their own identity.")
	if len(doors) == 0 {
		f.Level = LevelZeroTrust
		return nil
	}
	f.Next = &Step{Text: "Put a gateway of Istio in front of the exceptions, in a namespace of its own. Then run the wizard again."}
	return nil
}

// judgePermissions asks who could take over the cluster with the permissions they have.
func judgePermissions(ctx context.Context, v *view, f *Facet) error {
	rbac := v.c.kube.RbacV1()
	roles, err := rbac.ClusterRoles().List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list cluster roles: %w", err)
	}
	admin := map[string]bool{}
	for _, r := range roles.Items {
		admin[r.Name] = slices.ContainsFunc(r.Rules, func(x rbacv1.PolicyRule) bool {
			return slices.Contains(x.APIGroups, "*") && slices.Contains(x.Resources, "*") && slices.Contains(x.Verbs, "*")
		})
	}
	crbs, err := rbac.ClusterRoleBindings().List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list cluster role bindings: %w", err)
	}
	rbs, err := rbac.RoleBindings("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list role bindings: %w", err)
	}
	needs := map[string]bool{} // service accounts that someone gave a permission
	var admins, bindings []string
	subject := func(s rbacv1.Subject, ns string) (who string, account string) {
		switch {
		case s.Kind == "ServiceAccount":
			if s.Namespace != "" {
				ns = s.Namespace
			}
			return ns + "/" + s.Name, ns + "/" + s.Name
		case s.Kind == "Group" && slices.Contains([]string{"system:serviceaccounts", "system:authenticated", "system:unauthenticated"}, s.Name):
			return "every app (" + s.Name + ")", ""
		case s.Kind == "Group" && strings.HasPrefix(s.Name, "system:serviceaccounts:"):
			return "every app in " + strings.TrimPrefix(s.Name, "system:serviceaccounts:"), ""
		}
		return "", ""
	}
	for _, b := range crbs.Items {
		for _, s := range b.Subjects {
			who, account := subject(s, "")
			needs[account] = true
			if ns, _, _ := strings.Cut(account, "/"); who == "" || !admin[b.RoleRef.Name] || slices.Contains(systemNamespaces, ns) ||
				(s.Kind == "Group" && slices.Contains(systemNamespaces, strings.TrimPrefix(s.Name, "system:serviceaccounts:"))) {
				continue
			}
			admins, bindings = append(admins, who), append(bindings, b.Name)
		}
	}
	for _, b := range rbs.Items {
		for _, s := range b.Subjects {
			_, account := subject(s, b.Namespace)
			needs[account] = true
		}
	}
	if len(admins) > 0 {
		f.say(Gap, "Cluster admin: %s. Whoever takes one over owns the cluster.", few3(admins))
		slices.Sort(bindings)
		f.Next = &Step{Text: "Give each of these only the permissions it needs, then remove its admin role.",
			Risk: "Some tools, such as those that install other apps, really need this. Check each one.", Command: "kubectl get clusterrolebinding -o wide " + strings.Join(slices.Compact(bindings), " ")}
		return nil
	}
	f.Level = LevelBaseline
	f.say(Good, "No app is cluster admin.")

	sas, err := v.c.kube.CoreV1().ServiceAccounts("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list service accounts: %w", err)
	}
	off := map[string]bool{}
	for _, s := range sas.Items {
		off[s.Namespace+"/"+s.Name] = s.AutomountServiceAccountToken != nil && !*s.AutomountServiceAccountToken
	}
	var spare []Workload
	for _, w := range v.ws {
		spec := w.Pod["spec"].(map[string]any)
		name, _ := spec["serviceAccountName"].(string)
		if name == "" {
			name = "default"
		}
		mounts, set := spec["automountServiceAccountToken"].(bool)
		if !set {
			mounts = !off[w.Namespace+"/"+name]
		}
		if mounts && !needs[w.Namespace+"/"+name] && makerOf(w) == "" {
			spare = append(spare, w)
		}
	}
	if len(spare) > 0 {
		f.say(Gap, "%s Kubernetes credentials that nobody gave a use: %s.", plural(len(spare), "app has", "apps have"), appNames(spare))
		f.Next = &Step{Text: "Set automountServiceAccountToken: false in the pod settings of these apps."}
		return nil
	}
	f.Level = LevelIntermediary
	f.say(Good, "Of your own apps, only those that were given a permission have Kubernetes credentials.")
	return judgeRights(ctx, v, f)
}

// judgeWatching asks whether anyone would notice if a protection stopped working.
func judgeWatching(ctx context.Context, v *view, f *Facet) error {
	if v.saved {
		f.Level = LevelBaseline
		f.say(Good, "You have a saved setup. Run diamondkube check to compare your cluster with it.")
	} else {
		f.say(Gap, "There's no saved setup, so nobody would notice if a rule disappeared.")
		f.Next = &Step{Text: "Turn on your rules, then save your setup in the last step.", Wizard: true}
	}
	pods, err := v.c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name in (prometheus, grafana, alertmanager)"})
	if err != nil {
		return fmt.Errorf("list pods: %w", err)
	}
	found := map[string]bool{}
	for _, p := range pods.Items {
		found[p.Labels["app.kubernetes.io/name"]] = true
	}
	var names []string
	for _, x := range [][2]string{{"prometheus", "Prometheus"}, {"alertmanager", "Alertmanager"}, {"grafana", "Grafana"}} {
		if found[x[0]] {
			names = append(names, x[1])
		}
	}
	if len(names) > 0 {
		f.say(Info, "Found %s.", strings.Join(names, ", "))
	}
	s, err := v.c.WatcherState(ctx)
	if err != nil {
		return err
	}
	switch {
	case !s.Installed:
		if v.saved {
			f.say(Gap, "Nothing checks by itself. You only find out when you run the check.")
			f.Next = &Step{Text: "Start the watcher in the last step of the wizard. It tells you by Slack, by email, or through Prometheus.", Wizard: true}
		}
		return nil
	case s.Starting && s.Problem == "":
		f.say(Info, "The watcher is starting. Its first check isn't done yet.")
		return nil
	case !s.Running:
		f.say(Gap, "The watcher isn't working. %s", s.Problem)
		f.Next = &Step{Text: "Find out why.", Command: "kubectl logs -n " + v.c.brandName() + " deployment/" + v.c.watcherName(WatcherNotes)}
		return nil
	case s.Failing:
		f.say(Gap, "The watcher runs, but its checks don't work.")
		f.Next = &Step{Text: "Find out why.", Command: "kubectl logs -n " + v.c.brandName() + " deployment/" + v.c.watcherName(WatcherNotes)}
		return nil
	}
	told := s.Through
	if s.Prom.Loaded && s.Prom.Routed {
		told = append(told, "Prometheus")
	}
	switch {
	case len(told) == 0:
		f.say(Gap, "The watcher runs, but nobody hears from it. Your Alertmanager sends its alert to nobody.")
		f.Next = &Step{Text: "Add Slack or email in the last step of the wizard, or add a receiver to your Alertmanager and a route that leads to it.", Wizard: true}
		return nil
	case s.Waiting > 0:
		f.say(Gap, "The watcher can't send its messages: %s waiting.", plural(s.Waiting, "is", "are"))
		f.Next = &Step{Text: "Find out why.", Command: "kubectl logs -n " + v.c.brandName() + " deployment/" + v.c.watcherName(WatcherNotes)}
		return nil
	}
	f.say(Good, "The watcher checks every minute, and tells you through %s.", strings.Join(told, " and "))
	if !v.saved {
		return nil // the first gap is above
	}
	f.Level = LevelIntermediary
	if s.Prom.Loaded && s.Prom.Routed {
		f.Level = LevelZeroTrust
		f.say(Good, "If the watcher stops, Prometheus tells you.")
		return nil
	}
	f.say(Gap, "If the watcher stops, only a missing daily summary shows it.")
	switch {
	case s.Prom.Loaded:
		f.Next = &Step{Text: "Prometheus has the alert for this, but your Alertmanager sends it to nobody. Add a receiver, and a route that leads to it."}
	case s.Prom.Found:
		f.Next = &Step{Text: "You have Prometheus, but it doesn't use the watcher's rules. Start the watcher again in the last step of the wizard.", Wizard: true}
	default:
		f.Next = &Step{Text: "Install Prometheus with its operator, then start the watcher again. Something outside the watcher has to notice when it stops."}
	}
	return nil
}
