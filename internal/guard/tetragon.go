package guard

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Tetragon follows what happens in the kernel. We measured version 1.8.0 on Linux 7.0, and wrote our
// policies around what we saw:
//
//   - The cluster accepts a policy that Tetragon then can't load. Only Tetragon itself says so, and
//     nothing is protected. So we ask it, see tetragonLoaded.
//   - Refusing a call (Override) works with a part of the kernel that takes at most 38 programs for one
//     call. Tetragon loaded 36 policies like that, and failed the rest. Every node loads the policies of
//     all apps, so one policy for each app would stop working at the 37th.
//   - Stopping a program (Sigkill) has no such limit. A forbidden program is stopped before its first
//     instruction, and the app that started it goes on.
//   - A program that comes in from outside, as with kubectl exec, is stopped while it still belongs to the
//     container runtime. Its event names no pod, and Tetragon leaves such events out of its log unless
//     it's told not to. So our policies also report the name of the kernel's control group, which holds
//     the ID of the container.
//   - It never tries a failed policy again, until the policy changes or Tetragon restarts. When a policy
//     changes, it removes the old one before it loads the new one, so there's a gap of about a second.
//   - A policy in Tetragon's own monitor mode still says "KPROBE_ACTION_OVERRIDE" in its events, though
//     nothing was refused. Ours that only watch have no action at all, so their events can't mislead.
//
// So apps with the same guards share a policy, and forbidden programs are stopped. Reading credentials
// is the exception: that's done by the app itself, so there the call is refused.

var tracingGVR = schema.GroupVersionResource{Group: "cilium.io", Version: "v1alpha1", Resource: "tracingpoliciesnamespaced"}

const (
	programsPrefix    = policyPrefix + "programs-"
	credentialsPrefix = policyPrefix + "credentials-"

	startCall = "security_bprm_check" // the kernel asks this before it starts a program
	openCall  = "security_file_open"  // and this before it opens a file

	stopProgram = "Sigkill"
	refuseCall  = "Override"
	notAllowed  = -13 // EACCES, "permission denied"

	// maxRefusing is how many of our policies refuse calls. It leaves room for your own.
	maxRefusing = 30
)

// patterns writes what a guard is about as conditions on a program or a file.
func (g Guard) patterns() (operator string, values []any) {
	if len(g.programs) > 0 {
		for _, p := range g.programs {
			values = append(values, "/"+p)
		}
		return "Postfix", values
	}
	for _, f := range slices.Concat(g.folders, g.reads) {
		values = append(values, f)
	}
	return "Prefix", values
}

// tracingGroup is the apps that share a policy.
type tracingGroup struct {
	namespace, key string // the label that tells the apps apart
	fixed          map[string]string
	guards         []string // their IDs
	block          bool
	values         []string // of the label
	apps           []int
}

// reads tells whether the group is about reading the credentials. Those need another hook, so they never share a
// policy with programs.
func (g *tracingGroup) reads() bool { return g.guards[0] == "no-credentials" }

// name is made from what the policy holds. A changed one is a new policy, so that the old one keeps working
// until the new one is loaded.
func (g *tracingGroup) name() string {
	b, _ := json.Marshal([]any{g.key, g.fixed, g.guards, g.block})
	sum, prefix, mode := sha256.Sum256(b), programsPrefix, "watch-"
	if g.reads() {
		prefix = credentialsPrefix
	}
	if g.block {
		mode = "block-"
	}
	return prefix + mode + hex.EncodeToString(sum[:4])
}

// nameLabel picks the label that most likely differs between apps that are otherwise alike.
func nameLabel(selector map[string]string) string {
	for _, k := range []string{"app.kubernetes.io/name", "app", "k8s-app", "name"} {
		if selector[k] != "" {
			return k
		}
	}
	return slices.Min(slices.Collect(maps.Keys(selector)))
}

// tracingGroups puts apps with the same guards together.
func tracingGroups(ws []Workload, guards [][]GuardResult) []*tracingGroup {
	by := map[string]*tracingGroup{}
	for i, w := range ws {
		if len(guards[i]) == 0 {
			continue
		}
		for _, block := range []bool{true, false} {
			var reads, programs []string
			for _, r := range guards[i] {
				if (r.Mode == RuntimeBlock) != block {
					continue
				}
				if r.Guard == "no-credentials" {
					reads = append(reads, r.Guard)
				} else {
					programs = append(programs, r.Guard)
				}
			}
			for _, ids := range [][]string{reads, programs} {
				if len(ids) == 0 {
					continue
				}
				g := &tracingGroup{namespace: w.Namespace, key: nameLabel(w.Selector), fixed: maps.Clone(w.Selector), guards: ids, block: block}
				value := g.fixed[g.key]
				delete(g.fixed, g.key)
				k := g.namespace + "/" + g.name()
				if by[k] == nil {
					by[k] = g
				}
				if g = by[k]; !slices.Contains(g.values, value) {
					g.values = append(g.values, value)
				}
				g.apps = append(g.apps, i)
			}
		}
	}
	var out []*tracingGroup
	for _, k := range slices.Sorted(maps.Keys(by)) {
		slices.Sort(by[k].values)
		out = append(out, by[k])
	}
	return out
}

// tracingPolicies writes Tetragon's policies.
func tracingPolicies(ws []Workload, guards [][]GuardResult) []*unstructured.Unstructured {
	groups, refusing := tracingGroups(ws, guards), 0
	for _, g := range groups {
		if !g.block || !g.reads() {
			continue
		}
		if refusing++; refusing <= maxRefusing {
			continue
		}
		for _, i := range g.apps {
			for j := range guards[i] {
				if guards[i][j].Guard == g.guards[0] {
					guards[i][j].Mode = RuntimeWatch
					guards[i][j].Why = fmt.Sprintf("The kernel only lets Tetragon refuse this in about 36 policies, and there are %d before this one.", maxRefusing)
				}
			}
		}
	}
	if refusing > maxRefusing {
		groups = tracingGroups(ws, guards)
	}
	var out []*unstructured.Unstructured
	for _, g := range groups {
		out = append(out, g.policy())
	}
	return out
}

// policy writes it for Tetragon: one hook, with one selector for each guard. A selector without an action
// only reports.
func (g *tracingGroup) policy() *unstructured.Unstructured {
	hook := map[string]any{"call": startCall, "syscall": false, "message": "DiamondKube: a program that this app doesn't need",
		"args": []any{map[string]any{"index": int64(0), "type": "linux_binprm"}}}
	action := map[string]any{"action": stopProgram}
	if g.reads() {
		hook["call"], hook["message"] = openCall, "DiamondKube: the app's Kubernetes credentials"
		hook["args"] = []any{map[string]any{"index": int64(0), "type": "file"}}
		action = map[string]any{"action": refuseCall, "argError": int64(notAllowed)}
	}
	var selectors []any
	for _, id := range g.guards {
		operator, values := guardByID(id).patterns()
		s := map[string]any{"matchArgs": []any{map[string]any{"index": int64(0), "operator": operator, "values": values}}}
		if g.block {
			s["matchActions"] = []any{action}
		}
		selectors = append(selectors, s)
	}
	hook["selectors"] = selectors
	hook["data"] = []any{map[string]any{"index": int64(0), "type": "string", "source": "current_task", "resolve": "cgroups.dfl_cgrp.kn.name"}}
	var values []any
	for _, v := range g.values {
		values = append(values, v)
	}
	pods := map[string]any{"matchExpressions": []any{map[string]any{"key": g.key, "operator": "In", "values": values}}}
	if len(g.fixed) > 0 {
		m := map[string]any{}
		for k, v := range g.fixed {
			m[k] = v
		}
		pods["matchLabels"] = m
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": tracingGVR.GroupVersion().String(), "kind": "TracingPolicyNamespaced",
		"metadata": map[string]any{"name": g.name(), "namespace": g.namespace, "labels": map[string]any{managedByLabel: managedBy}},
		"spec": map[string]any{
			"podSelector": pods,
			// The faster way to attach can't refuse calls.
			"options": []any{map[string]any{"name": "disable-kprobe-multi", "value": "true"}},
			"kprobes": []any{hook},
		},
	}}
}

func guardByID(id string) Guard {
	return Guards[slices.IndexFunc(Guards, func(g Guard) bool { return g.ID == id })]
}

// tracingGuards reads a policy back. It goes by what the policy really does, not by its name.
func tracingGuards(o *unstructured.Unstructured, ws []Workload) map[string]bool {
	out := map[string]bool{}
	pods, _, _ := unstructured.NestedMap(o.Object, "spec", "podSelector")
	match := selectorOf(pods)
	hooks, _, _ := unstructured.NestedSlice(o.Object, "spec", "kprobes")
	for _, h := range hooks {
		selectors, _, _ := unstructured.NestedSlice(h.(map[string]any), "selectors")
		for _, x := range selectors {
			s, _ := x.(map[string]any)
			args, actions := list(s["matchArgs"]), list(s["matchActions"])
			if len(args) != 1 {
				continue
			}
			a, _ := args[0].(map[string]any)
			for _, g := range Guards {
				operator, values := g.patterns()
				if a["operator"] != operator || !same(a["values"], values) {
					continue
				}
				blocks := slices.ContainsFunc(actions, func(y any) bool {
					m, _ := y.(map[string]any)
					return m["action"] == stopProgram || m["action"] == refuseCall
				})
				for _, w := range ws {
					if w.Namespace == o.GetNamespace() && len(w.Selector) > 0 && match.Matches(labels.Set(w.Selector)) {
						out[w.Namespace+"/"+guardName(g, w)] = blocks
					}
				}
			}
		}
	}
	return out
}

// tetragonPods are the running agents, one on each node.
func (c *Cluster) tetragonPods(ctx context.Context) ([]corev1.Pod, error) {
	l, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{LabelSelector: tetragon.pods})
	if err != nil {
		return nil, fmt.Errorf("list Tetragon's pods: %w", err)
	}
	return slices.DeleteFunc(l.Items, func(p corev1.Pod) bool { return p.Status.Phase != corev1.PodRunning }), nil
}

// tetragonLoaded asks Tetragon on every node about these policies. wrong says which ones it couldn't
// load and why, and waiting lists the ones it hasn't got to yet.
func (c *Cluster) tetragonLoaded(ctx context.Context, ps []*unstructured.Unstructured) (wrong, waiting []string, err error) {
	pods, err := c.tetragonPods(ctx)
	if err != nil {
		return nil, nil, err
	}
	for _, p := range pods {
		r := c.execIn(ctx, &p, "tetragon", 20*time.Second, "tetra", "tracingpolicy", "list", "-o", "json")
		if r.err != nil {
			if apierrors.IsForbidden(r.err) || strings.Contains(r.reason(), "forbidden") {
				l, err := c.tetragonSaid(ctx, p, ps)
				if err != nil {
					return nil, nil, err
				}
				wrong = append(wrong, l...)
				continue
			}
			return nil, nil, fmt.Errorf("on %s: %s", p.Spec.NodeName, shorten(r.reason()))
		}
		w, l, err := loadedPolicies([]byte(r.out), ps)
		if err != nil {
			return nil, nil, fmt.Errorf("on %s: %w", p.Spec.NodeName, err)
		}
		wrong, waiting = append(wrong, w...), append(waiting, l...)
	}
	slices.Sort(wrong)
	slices.Sort(waiting)
	return slices.Compact(wrong), slices.Compact(waiting), nil
}

// loadedPolicies reads the answer of "tetra tracingpolicy list -o json".
func loadedPolicies(answer []byte, ps []*unstructured.Unstructured) (wrong, waiting []string, err error) {
	var l struct {
		Policies []struct{ Name, Namespace, State, Error string }
	}
	if err := json.Unmarshal(answer, &l); err != nil {
		return nil, nil, fmt.Errorf("read Tetragon's list of policies: %w", err)
	}
	for _, o := range ps {
		name := o.GetNamespace() + "/" + o.GetName()
		i := slices.IndexFunc(l.Policies, func(p struct{ Name, Namespace, State, Error string }) bool {
			return p.Name == o.GetName() && p.Namespace == o.GetNamespace()
		})
		switch {
		case i < 0 || l.Policies[i].State == "TP_STATE_LOADING" || l.Policies[i].State == "TP_STATE_UNLOADING":
			waiting = append(waiting, name)
		case l.Policies[i].State != "TP_STATE_ENABLED":
			wrong = append(wrong, name+": "+shorten(cmp.Or(l.Policies[i].Error, l.Policies[i].State)))
		}
	}
	return wrong, waiting, nil
}

const tetragonFailed = "adding namespaced tracing policy failed"

// tetragonSaid finds the same in Tetragon's log, for an account that may only read. A policy that
// changed after the line was written gets the benefit of the doubt: Tetragon tried again since.
func (c *Cluster) tetragonSaid(ctx context.Context, p corev1.Pod, ps []*unstructured.Unstructured) ([]string, error) {
	limit := int64(16 << 20)
	b, err := c.kube.CoreV1().Pods(p.Namespace).GetLogs(p.Name, &corev1.PodLogOptions{Container: "tetragon", Timestamps: true, LimitBytes: &limit}).DoRaw(ctx)
	if err != nil {
		return nil, fmt.Errorf("read Tetragon's log on %s: %w", p.Spec.NodeName, err)
	}
	return failedPolicies(b, ps), nil
}

// failedPolicies reads from an agent's log which policies it couldn't load. Older lines are about an earlier
// version of the policy, so they don't count.
func failedPolicies(log []byte, ps []*unstructured.Unstructured) (wrong []string) {
	for _, o := range ps {
		changed := o.GetCreationTimestamp().Time
		for _, f := range o.GetManagedFields() {
			if f.Subresource == "" && f.Time != nil && f.Time.After(changed) {
				changed = f.Time.Time
			}
		}
		why := ""
		s := bufio.NewScanner(bytes.NewReader(log))
		s.Buffer(nil, 1<<20)
		for s.Scan() {
			at, line, _ := strings.Cut(s.Text(), " ")
			if !strings.Contains(line, tetragonFailed) || !strings.Contains(line, " name="+o.GetName()+" ") || !strings.Contains(line, " namespace="+o.GetNamespace()+" ") {
				continue
			}
			if t, err := time.Parse(time.RFC3339Nano, at); err != nil || !t.Before(changed) {
				_, why, _ = strings.Cut(line, " error=")
			}
		}
		if why != "" {
			wrong = append(wrong, o.GetNamespace()+"/"+o.GetName()+": "+shorten(strings.Trim(why, `"`)))
		}
	}
	return wrong
}

// tetragonHelp explains an error of the kernel in plain words.
func tetragonHelp(why string) string {
	if strings.Contains(why, "argument list too long") {
		return " The kernel only lets about 36 policies refuse the same call, and other policies on this cluster use that too."
	}
	return ""
}

// tetragonAgents finds Tetragon, and how its log is set up. allowed means that the log gets what our policies
// report, and exports that we can read it. space is empty if there's no Tetragon.
func (c *Cluster) tetragonAgents(ctx context.Context) (space string, allowed, exports bool, err error) {
	l, err := c.kube.AppsV1().DaemonSets("").List(ctx, metav1.ListOptions{LabelSelector: tetragon.pods})
	if err != nil {
		return "", false, false, err
	}
	for _, d := range l.Items {
		space = d.Namespace
		exports = exports || slices.ContainsFunc(d.Spec.Template.Spec.Containers, func(x corev1.Container) bool { return x.Name == exportContainer })
	}
	if space == "" {
		return "", false, false, nil
	}
	allowed = true
	if m, err := c.kube.CoreV1().ConfigMaps(space).Get(ctx, "tetragon-config", metav1.GetOptions{}); err == nil {
		allowed = exportsOurs(m.Data)
	} else if !apierrors.IsNotFound(err) {
		return "", false, false, err
	}
	return space, allowed, exports, nil
}

// exportsOurs reads from Tetragon's settings whether its log gets everything that our policies report.
func exportsOurs(settings map[string]string) bool {
	if settings["export-filename"] == "" {
		return false
	}
	if a := settings["export-allowlist"]; strings.Contains(a, "event_set") && !strings.Contains(a, "PROCESS_KPROBE") {
		return false
	}
	for _, l := range strings.Split(settings["export-denylist"], "\n") {
		var f struct{ Namespace []string }
		if json.Unmarshal([]byte(l), &f) == nil && slices.Contains(f.Namespace, "") {
			return false // events without a pod, see above
		}
	}
	return true
}

// exportContainer writes Tetragon's events to its log, where we can read them.
const exportContainer = "export-stdout"

// tetragonExports tells whether we can read what Tetragon saw.
func (c *Cluster) tetragonExports(ctx context.Context) (bool, error) {
	_, allowed, exports, err := c.tetragonAgents(ctx)
	return allowed && exports, err
}

// tetragonUpgrade is the command that makes it write its alerts.
func (c *Cluster) tetragonUpgrade(ctx context.Context) string {
	space, _, _, _ := c.tetragonAgents(ctx)
	return "helm upgrade tetragon tetragon --repo https://helm.cilium.io --version 1.8.0 --namespace " + cmp.Or(space, metav1.NamespaceSystem) +
		" --reuse-values --set export.mode=stdout --set tetragon.exportFilename=tetragon.log " + tetragonLogs
}

// tetragonAlerts reads what Tetragon saw of our policies on every node.
func (c *Cluster) tetragonAlerts(ctx context.Context, since time.Duration) ([]alert, error) {
	pods, err := c.tetragonPods(ctx)
	if err != nil {
		return nil, err
	}
	if len(pods) == 0 {
		return nil, fmt.Errorf("%w: Tetragon isn't running", errNoAlerts)
	}
	var known map[string]Workload
	var unknown error
	at := func(id string) Workload { // most events name their pod, so this is rarely needed
		if known == nil && unknown == nil {
			known, unknown = c.containers(ctx)
		}
		return known[id]
	}
	var out []alert
	for _, p := range pods {
		limit := int64(32 << 20)
		o := &corev1.PodLogOptions{Container: exportContainer, LimitBytes: &limit}
		if since > 0 {
			s := int64(since.Seconds()) + 1
			o.SinceSeconds = &s
		}
		b, err := c.kube.CoreV1().Pods(p.Namespace).GetLogs(p.Name, o).DoRaw(ctx)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errNoAlerts, err)
		}
		l, err := readTetragon(b, at, c.brandPrefix())
		if err != nil {
			return nil, err
		}
		out = append(out, l...)
	}
	return out, unknown
}

// containers finds the app that each running container belongs to, by the container's ID.
func (c *Cluster) containers(ctx context.Context) (map[string]Workload, error) {
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	pods, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("list pods: %w", err)
	}
	by := map[string][]Workload{}
	for _, w := range ws {
		if len(w.Selector) > 0 {
			by[w.Namespace] = append(by[w.Namespace], w)
		}
	}
	out := map[string]Workload{}
	for _, p := range pods.Items {
		i := slices.IndexFunc(by[p.Namespace], func(w Workload) bool { return labels.SelectorFromSet(w.Selector).Matches(labels.Set(p.Labels)) })
		if i < 0 {
			continue
		}
		for _, s := range slices.Concat(p.Status.InitContainerStatuses, p.Status.ContainerStatuses, p.Status.EphemeralContainerStatuses) {
			for _, id := range []string{s.ContainerID, lastID(s)} {
				if id = containerID.FindString(id); id != "" {
					out[id] = by[p.Namespace][i]
				}
			}
		}
	}
	return out, nil
}

// lastID is the container that ran before a restart, whose alerts may still be in the log.
func lastID(s corev1.ContainerStatus) string {
	if t := s.LastTerminationState.Terminated; t != nil {
		return t.ContainerID
	}
	return ""
}

// containerID is how every container runtime names a container, also inside a longer name.
var containerID = regexp.MustCompile("[0-9a-f]{64}")

// tetragonEvent is the part of its events that we use.
type tetragonEvent struct {
	Time   string `json:"time"`
	Kprobe struct {
		Policy string `json:"policy_name"`
		Action string `json:"action"`
		Call   string `json:"function_name"`
		Args   []struct {
			Program struct{ Path string } `json:"linux_binprm_arg"`
			File    struct{ Path string } `json:"file_arg"`
		} `json:"args"`
		Data []struct {
			Text string `json:"string_arg"`
		} `json:"data"` // the control group
		Process struct {
			Binary string `json:"binary"`
			Pod    struct {
				Namespace string `json:"namespace"`
				Name      string `json:"name"`
				App       string `json:"workload"`
				Kind      string `json:"workload_kind"`
			} `json:"pod"`
		} `json:"process"`
	} `json:"process_kprobe"`
}

// readTetragon turns events about our policies into alerts like KubeArmor's, one for each guard.
// at names the app of each container. prefix is the brand's, so a renamed setup's policies are
// recognised and another brand's are not.
func readTetragon(log []byte, at func(id string) Workload, prefix string) ([]alert, error) {
	var out []alert
	s := bufio.NewScanner(bytes.NewReader(log))
	s.Buffer(nil, 4<<20)
	for s.Scan() {
		if !bytes.Contains(s.Bytes(), []byte(prefix)) {
			continue
		}
		var e tetragonEvent
		if json.Unmarshal(s.Bytes(), &e) != nil || !strings.HasPrefix(e.Kprobe.Policy, prefix) || len(e.Kprobe.Args) == 0 {
			continue
		}
		k := e.Kprobe
		what, program := k.Args[0].Program.Path, k.Args[0].Program.Path
		if k.Call == openCall {
			what, program = k.Args[0].File.Path, k.Process.Binary
		}
		a := alert{by: tetragon.name, NamespaceName: k.Process.Pod.Namespace, Action: "Audit", ProcessName: program, UpdatedTime: e.Time, id: sha256.Sum256(s.Bytes())}
		if k.Action == "KPROBE_ACTION_SIGKILL" || k.Action == "KPROBE_ACTION_OVERRIDE" {
			a.Action = "Block"
		}
		if k.Call == openCall {
			a.Resource = what
		}
		w := Workload{Namespace: a.NamespaceName, Kind: cmp.Or(k.Process.Pod.Kind, "Pod"), Name: cmp.Or(k.Process.Pod.App, k.Process.Pod.Name)}
		if w.Namespace == "" && len(k.Data) > 0 {
			w = at(containerID.FindString(k.Data[0].Text))
			a.NamespaceName = w.Namespace
		}
		if w.Namespace == "" {
			continue // its pod is gone
		}
		for _, g := range Guards {
			if (k.Call == openCall) == (len(g.reads) > 0) && g.about(what) {
				a.PolicyName = guardName(g, w)
				out = append(out, a)
				break // Tetragon also stops at the first
			}
		}
	}
	return out, s.Err()
}

// about tells whether a guard is about this program or file.
func (g Guard) about(path string) bool {
	operator, values := g.patterns()
	return slices.ContainsFunc(values, func(v any) bool {
		if operator == "Postfix" {
			return strings.HasSuffix(path, v.(string))
		}
		return strings.HasPrefix(path, v.(string))
	})
}
