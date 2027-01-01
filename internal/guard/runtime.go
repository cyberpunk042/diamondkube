package guard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/remotecommand"
)

var guardGVR = schema.GroupVersionResource{Group: "security.kubearmor.com", Version: "v1", Resource: "kubearmorpolicies"}

// Runtime protection levels.
const (
	RuntimeOff   = "Off"
	RuntimeWatch = "Watch"
	RuntimeBlock = "Block"
)

// Guard is one limit on what a running app may do. KubeArmor or Tetragon keeps it.
type Guard struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Why      string `json:"why"`
	Attack   string `json:"attack"`
	severity int64
	// One of these says what the app may not do.
	programs []string // start these, in any folder
	folders  []string // start anything from these folders
	reads    []string // open files in these folders
	// conflict explains why the app's own definition suggests it needs this, or returns "".
	conflict func(pod map[string]any) string
}

// armor writes what the guard is about in KubeArmor's words.
func (g Guard) armor() map[string]any {
	var paths, folders []any
	for _, n := range g.programs {
		paths = append(paths, map[string]any{"execname": n})
	}
	for _, n := range slices.Concat(g.folders, g.reads) {
		folders = append(folders, map[string]any{"dir": n, "recursive": true})
	}
	switch {
	case len(g.programs) > 0:
		return map[string]any{"process": map[string]any{"matchPaths": paths}}
	case len(g.folders) > 0:
		return map[string]any{"process": map[string]any{"matchDirectories": folders}}
	}
	return map[string]any{"file": map[string]any{"matchDirectories": folders}}
}

var (
	shellWord = regexp.MustCompile(`(^|/)(sh|bash|dash|ash|zsh|ksh)$|\.sh$`)
	// These start a shell themselves to run scripts.
	shellUser   = regexp.MustCompile(`(^|/)(npm|npx|yarn|pnpm|make)$`)
	packageWord = regexp.MustCompile(`(^|[\s/;&|])(apt|apt-get|dpkg|apk|yum|dnf|microdnf|rpm)([\s;&|]|$)`)
)

// Guards lists every runtime guard.
var Guards = []Guard{
	{
		ID: "no-credentials", Title: "Nothing reads the app's Kubernetes credentials", Attack: "Read the app's Kubernetes credentials",
		Why: "Stolen credentials let an attacker talk to your cluster.", severity: 9,
		// /var/run is a link to /run in most images, but not in small ones such as BusyBox.
		reads: []string{"/run/secrets/kubernetes.io/serviceaccount/", "/var/run/secrets/kubernetes.io/serviceaccount/"},
		conflict: func(pod map[string]any) string {
			spec, _ := pod["spec"].(map[string]any)
			if mounts, set := spec["automountServiceAccountToken"].(bool); set && !mounts {
				return "" // it has an account, but no credentials for it
			}
			if sa, _ := spec["serviceAccountName"].(string); sa != "" && sa != "default" {
				return "It has its own service account (" + sa + "), so it probably uses Kubernetes."
			}
			return ""
		},
	},
	{
		ID: "no-dropped-tools", Title: "Nothing runs from temporary folders", Attack: "Drop a tool and run it",
		Why: "Attackers often save their tools there, then start them.", severity: 8,
		folders: []string{"/tmp/", "/var/tmp/", "/dev/shm/"},
		conflict: func(pod map[string]any) string {
			for _, c := range commands(pod) {
				if len(c) > 0 && (strings.HasPrefix(c[0], "/tmp/") || strings.HasPrefix(c[0], "/var/tmp/") || strings.HasPrefix(c[0], "/dev/shm/")) {
					return "It starts from " + c[0] + "."
				}
			}
			return ""
		},
	},
	{
		ID: "no-shell", Title: "Nobody opens a shell", Attack: "Open a shell",
		Why: "A shell is the usual first step after a break-in. This also stops kubectl exec with a shell.", severity: 7,
		programs: []string{"sh", "bash", "dash", "ash", "zsh", "ksh"},
		conflict: func(pod map[string]any) string {
			for _, c := range commands(pod) {
				for i, word := range c {
					if shellWord.MatchString(word) || (i == 0 && shellUser.MatchString(word)) {
						return "Its own definition uses " + path.Base(word) + "."
					}
				}
			}
			spec, _ := pod["spec"].(map[string]any)
			for _, c := range slices.Concat(list(spec["containers"]), list(spec["initContainers"])) {
				if len(list(c.(map[string]any)["command"])) == 0 {
					return "Its start command is inside the image, where we can't see it. Many images start with a shell script."
				}
			}
			return ""
		},
	},
	{
		ID: "no-package-managers", Title: "Nobody installs packages", Attack: "Start the package manager",
		Why: "A running app shouldn't install software. Attackers do.", severity: 6,
		programs: []string{"apt", "apt-get", "dpkg", "apk", "yum", "dnf", "microdnf", "rpm"},
		conflict: func(pod map[string]any) string {
			for _, c := range commands(pod) {
				if m := packageWord.FindStringSubmatch(strings.Join(c, " ")); m != nil {
					return "Its own definition uses " + m[2] + "."
				}
			}
			return ""
		},
	},
}

func list(v any) []any {
	l, _ := v.([]any)
	return l
}

// commands returns every command in the app's definition: start, checks and hooks.
func commands(pod map[string]any) [][]string {
	words := func(vs ...any) []string {
		var out []string
		for _, v := range vs {
			for _, w := range list(v) {
				out = append(out, fmt.Sprint(w))
			}
		}
		return out
	}
	var out [][]string
	spec, _ := pod["spec"].(map[string]any)
	for _, v := range slices.Concat(list(spec["initContainers"]), list(spec["containers"])) {
		c, _ := v.(map[string]any)
		out = append(out, words(c["command"], c["args"]))
		for _, p := range [][]string{{"livenessProbe"}, {"readinessProbe"}, {"startupProbe"}, {"lifecycle", "postStart"}, {"lifecycle", "preStop"}} {
			if cmd, ok, _ := unstructured.NestedSlice(c, append(p, "exec", "command")...); ok {
				out = append(out, words(cmd))
			}
		}
	}
	return out
}

// GuardResult is the preview of one guard on one app.
type GuardResult struct {
	Guard string `json:"guard"`
	Mode  string `json:"mode"` // Block or Watch
	Why   string `json:"why,omitempty"`
}

// Seen maps a guard ("namespace/name", see guardName) to what a tool saw the app do while only watching,
// as a sentence.
type Seen map[string]string

// guardName names one guard on one app. KubeArmor's policies have this name. Alerts and proofs use it for
// every tool.
func guardName(g Guard, w Workload) string {
	n := policyPrefix + g.ID + "-" + strings.ToLower(w.Kind) + "-" + w.Name
	if len(n) > 253 {
		sum := sha256.Sum256([]byte(n))
		n = strings.TrimRight(n[:240], "-.") + "-" + hex.EncodeToString(sum[:4])
	}
	return n
}

// guardsFor works out the guards for one app. Without labels, nothing can pick out its pods.
func guardsFor(w Workload, c Choices, seen Seen) []GuardResult {
	if len(w.Selector) == 0 || c.Runtime == RuntimeOff {
		return nil
	}
	var out []GuardResult
	for _, g := range Guards {
		r := GuardResult{Guard: g.ID, Mode: RuntimeBlock}
		if used := seen[w.Namespace+"/"+guardName(g, w)]; used != "" {
			r.Mode, r.Why = RuntimeWatch, used
		} else if t := nodeToolOf(w); t != nil {
			r.Mode, r.Why = RuntimeWatch, t.why+" Blocking part of that could stop your other apps too."
		} else if r.Why = g.conflict(w.Pod); r.Why != "" {
			r.Mode = RuntimeWatch
		} else if slices.Contains(c.AuditNamespaces, w.Namespace) {
			r.Mode, r.Why = RuntimeWatch, "You chose to only report in "+w.Namespace+"."
		}
		if c.Runtime == RuntimeWatch {
			r.Mode = RuntimeWatch
		}
		out = append(out, r)
	}
	return out
}

// armorPolicies writes KubeArmor's policies: one for each guard on each app.
func armorPolicies(ws []Workload, guards [][]GuardResult) []*unstructured.Unstructured {
	var out []*unstructured.Unstructured
	for i, w := range ws {
		selector := map[string]any{}
		for k, v := range w.Selector {
			selector[k] = v
		}
		for _, r := range guards[i] {
			g, action := guardByID(r.Guard), "Block"
			if r.Mode == RuntimeWatch {
				action = "Audit"
			}
			spec := g.armor()
			spec["severity"], spec["message"], spec["action"] = g.severity, g.Attack, action
			spec["selector"] = map[string]any{"matchLabels": runtime.DeepCopyJSON(selector)}
			out = append(out, &unstructured.Unstructured{Object: map[string]any{
				"apiVersion": guardGVR.GroupVersion().String(), "kind": "KubeArmorPolicy",
				"metadata": map[string]any{"name": guardName(g, w), "namespace": w.Namespace, "labels": map[string]any{managedByLabel: managedBy}},
				"spec":     spec,
			}})
		}
	}
	return out
}

// armorGuards reads one of KubeArmor's policies back. Its name says which app and guard it's for.
func armorGuards(o *unstructured.Unstructured, _ []Workload) map[string]bool {
	return map[string]bool{o.GetNamespace() + "/" + o.GetName(): str(o.Object, "spec", "action") == "Block"}
}

// enforcers counts nodes by how KubeArmor can block there: "bpf", "apparmor", or "" for not at all.
func (c *Cluster) enforcers(ctx context.Context) (map[string]int, error) {
	nodes, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := map[string]int{}
	for _, n := range nodes.Items {
		e := n.Labels["kubearmor.io/enforcer"]
		if e != "bpf" && e != "apparmor" {
			e = ""
		}
		out[e]++
	}
	return out, nil
}

// alert is one line of KubeArmor or Tetragon about our guards. The names of the fields are KubeArmor's.
type alert struct {
	NamespaceName, PolicyName, Action, ProcessName, Resource, UpdatedTime string

	id [sha256.Size]byte // the same line gives the same one
	by string            // the tool that saw it
}

var errNoAlerts = errors.New("the alerts about running apps can't be read")

// armorAlerts reads KubeArmor's alerts about this wizard's policies from its relay.
func (c *Cluster) armorAlerts(ctx context.Context, since time.Duration) ([]alert, error) {
	pods, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{LabelSelector: "kubearmor-app=kubearmor-relay"})
	if err != nil {
		return nil, err
	}
	if len(pods.Items) == 0 {
		return nil, fmt.Errorf("%w: KubeArmor's relay isn't running", errNoAlerts)
	}
	var out []alert
	for _, p := range pods.Items {
		limit := int64(32 << 20)
		o := &corev1.PodLogOptions{LimitBytes: &limit}
		if since > 0 {
			s := int64(since.Seconds()) + 1
			o.SinceSeconds = &s
		}
		b, err := c.kube.CoreV1().Pods(p.Namespace).GetLogs(p.Name, o).DoRaw(ctx)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errNoAlerts, err)
		}
		s := bufio.NewScanner(bytes.NewReader(b))
		s.Buffer(nil, 4<<20)
		prefix := c.brandPrefix()
		for s.Scan() {
			i := bytes.IndexByte(s.Bytes(), '{')
			if i < 0 || !bytes.Contains(s.Bytes(), []byte(prefix)) {
				continue
			}
			var a alert
			if json.Unmarshal(s.Bytes()[i:], &a) == nil {
				a.id, a.by = sha256.Sum256(s.Bytes()[i:]), kubeArmor.name
				out = append(out, a)
			}
		}
		if err := s.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// armorAlertsOn reports whether KubeArmor writes its alerts where the wizard can read them.
func (c *Cluster) armorAlertsOn(ctx context.Context) (bool, error) {
	l, err := c.kube.AppsV1().Deployments("").List(ctx, metav1.ListOptions{LabelSelector: "kubearmor-app=kubearmor-relay"})
	if err != nil {
		return false, err
	}
	for _, d := range l.Items {
		for _, ct := range d.Spec.Template.Spec.Containers {
			for _, e := range ct.Env {
				if e.Name == "ENABLE_STDOUT_ALERTS" && e.Value == "true" {
					return true, nil
				}
			}
		}
	}
	return false, nil
}

// Seen lists what KubeArmor or Tetragon saw apps do that a watching guard would have blocked.
func (c *Cluster) Seen(ctx context.Context) (Seen, error) {
	out := Seen{}
	as, err := c.alerts(ctx, 0)
	if errors.Is(err, errNoAlerts) {
		return out, nil // the check step tells the person about this
	}
	if err != nil {
		return nil, err
	}
	for _, a := range as {
		if a.Action != "Audit" {
			continue
		}
		what := a.ProcessName
		if strings.HasPrefix(a.Resource, "/run/secrets/") || strings.HasPrefix(a.Resource, "/var/run/secrets/") {
			what += " read its credentials"
		}
		for _, n := range strings.Split(a.PolicyName, ",") {
			out[a.NamespaceName+"/"+n] = a.by + " saw the app do this: " + what
		}
	}
	return out, nil
}

const maxTestedApps = 20

// ProveRuntime runs harmless commands inside one pod of each app that has blocking guards.
func (c *Cluster) ProveRuntime(ctx context.Context) ([]Proof, error) {
	out := []Proof{}
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	blocks, _, err := c.guarded(ctx, ws)
	if err != nil {
		return nil, err
	}
	if len(blocks) == 0 {
		return out, nil
	}
	defer c.testing(ctx)()
	start := time.Now()
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		slots  = make(chan struct{}, 5)
		tested int
	)
	for _, w := range ws {
		var active []Guard
		for _, g := range Guards {
			if blocks[w.Namespace+"/"+guardName(g, w)] {
				active = append(active, g)
			}
		}
		if len(active) == 0 {
			continue
		}
		if tested++; tested > maxTestedApps {
			mu.Lock()
			for _, g := range active {
				out = append(out, proof(g, w, "not-tested", fmt.Sprintf("We test %d apps at a time.", maxTestedApps)))
			}
			mu.Unlock()
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			ps := c.attackApp(ctx, w, active)
			mu.Lock()
			defer mu.Unlock()
			out = append(out, ps...)
		})
	}
	wg.Wait()
	c.confirm(ctx, out, start)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Namespace+"/"+out[i].App < out[j].Namespace+"/"+out[j].App })
	return out, nil
}

func proof(g Guard, w Workload, outcome, detail string) Proof {
	return Proof{Rule: g.ID, Name: g.Attack, Namespace: w.Namespace, App: w.Name, Outcome: outcome, Detail: detail, policy: guardName(g, w)}
}

// confirm looks for the tool's own alert behind every refusal.
func (c *Cluster) confirm(ctx context.Context, ps []Proof, start time.Time) {
	refused := func(p Proof) bool { return p.Outcome == "blocked" }
	if !slices.ContainsFunc(ps, refused) {
		return
	}
	for try := range 6 {
		if try > 0 {
			time.Sleep(time.Second)
		}
		as, err := c.alerts(ctx, time.Since(start))
		if err != nil {
			break
		}
		missing := false
		for i, p := range ps {
			if !refused(p) || p.confirmed {
				continue
			}
			at := slices.IndexFunc(as, func(a alert) bool {
				return a.Action == "Block" && a.NamespaceName == p.Namespace && slices.Contains(strings.Split(a.PolicyName, ","), p.policy)
			})
			if ps[i].confirmed = at >= 0; at >= 0 {
				ps[i].Detail = "The app was refused, and " + as[at].by + " reported it."
			}
			missing = missing || at < 0
		}
		if !missing {
			break
		}
	}
	for i, p := range ps {
		if refused(p) && !p.confirmed {
			ps[i].Outcome = "blocked-by-other"
			ps[i].Detail = "The app was refused, but we found no alert about it. Something else may have stopped it."
		}
	}
}

// attackApp tries each guard's attack in one running pod.
func (c *Cluster) attackApp(ctx context.Context, w Workload, gs []Guard) []Proof {
	all := func(outcome, detail string) []Proof {
		var out []Proof
		for _, g := range gs {
			out = append(out, proof(g, w, outcome, detail))
		}
		return out
	}
	pods, err := c.kube.CoreV1().Pods(w.Namespace).List(ctx, metav1.ListOptions{LabelSelector: labels.Set(w.Selector).String()})
	if err != nil {
		return all("invalid", "We couldn't list its pods: "+err.Error())
	}
	i := slices.IndexFunc(pods.Items, func(p corev1.Pod) bool { return ready(&p) })
	if i < 0 {
		return all("not-tested", "It has no running pod right now.")
	}
	pod := pods.Items[i]
	var out []Proof
	for _, g := range gs {
		var outcome, detail string
		// A tool may need some time before it follows a new policy.
		for try := range 5 {
			if try > 0 {
				time.Sleep(3 * time.Second)
			}
			if outcome, detail = c.attack(ctx, &pod, g.ID); outcome != "allowed" {
				break
			}
		}
		out = append(out, proof(g, w, outcome, detail))
	}
	return out
}

const marker = "diamondkube-test"

// attack tries one harmless version of an attack in a running container. "absent" means that the app doesn't
// have what the attack needs.
func (c *Cluster) attack(ctx context.Context, pod *corev1.Pod, guard string) (outcome, detail string) {
	run := func(cmd ...string) execResult { return c.exec(ctx, pod, cmd...) }
	var tries [][]string
	want := marker
	switch guard {
	case "no-shell":
		for _, s := range []string{"/bin/sh", "/bin/bash", "/bin/dash", "/bin/ash"} {
			tries = append(tries, []string{s, "-c", "echo " + marker})
		}
	case "no-package-managers":
		want = ""
		for _, m := range []string{"/usr/bin/apt-get", "/usr/bin/dpkg", "/sbin/apk", "/usr/bin/apk", "/usr/bin/dnf", "/usr/bin/microdnf", "/usr/bin/yum", "/usr/bin/rpm"} {
			tries = append(tries, []string{m, "--version"})
		}
	case "no-credentials":
		// One character is enough to prove it, and gives nothing away.
		want = "e"
		tries = [][]string{{"head", "-c", "1", "/var/run/secrets/kubernetes.io/serviceaccount/token"}}
	case "no-dropped-tools":
		// echo is copied under its own name, because BusyBox tools look at theirs.
		dir := fmt.Sprintf("/tmp/%s-%d", marker, time.Now().UnixNano())
		if r := run("mkdir", dir); r.err != nil {
			return "absent", "The app can't save anything in /tmp."
		}
		defer run("rm", "-r", dir)
		if r := run("cp", "/bin/echo", dir+"/echo"); r.err != nil {
			return "absent", "We couldn't copy a tool to /tmp."
		}
		tries = [][]string{{dir + "/echo", marker}}
	}
	refused := false
	for _, cmd := range tries {
		r := run(cmd...)
		switch {
		case r.err == nil && strings.Contains(r.out, want):
			if guard == "no-shell" {
				return "allowed", cmd[0] + " started. In Alpine and similar images, the shell is part of BusyBox, which also runs most other commands. No tool can block one without the other."
			}
			return "allowed", "It worked. This guard isn't stopping it."
		case r.denied() || r.killed(): // KubeArmor refuses programs, and Tetragon stops them
			refused = true
		case r.missing():
		default:
			return "invalid", "The test couldn't finish: " + shorten(r.reason())
		}
	}
	if refused {
		return "blocked", ""
	}
	return "absent", map[string]string{
		"no-shell":            "This image has no shell we could find.",
		"no-package-managers": "This image has no package manager we could find.",
		"no-credentials":      "There are no credentials in this pod, or no tool to read them with.",
	}[guard]
}

// execResult is what a command in a container gave.
type execResult struct {
	out, stderr string
	err         error
}

// reason is why a command didn't work, as far as anyone said.
func (r execResult) reason() string {
	s := strings.TrimSpace(r.stderr)
	if r.err != nil {
		s = strings.TrimSpace(s + " " + r.err.Error())
	}
	return s
}

func shorten(s string) string { return cut(s, 300) }

// denied tells whether the command was refused.
func (r execResult) denied() bool {
	return strings.Contains(strings.ToLower(r.reason()), "permission denied")
}

// killed means that something stopped the program from outside.
func (r execResult) killed() bool {
	return strings.Contains(r.reason(), "exit code 137")
}

// missing tells whether the image doesn't have that program. Then its silence proves nothing.
func (r execResult) missing() bool {
	s := strings.ToLower(r.reason())
	return strings.Contains(s, "no such file or directory") || strings.Contains(s, "executable file not found")
}

// exec runs a command in the first container of a pod.
func (c *Cluster) exec(ctx context.Context, pod *corev1.Pod, cmd ...string) execResult {
	return c.execIn(ctx, pod, pod.Spec.Containers[0].Name, 15*time.Second, cmd...)
}

// execIn runs a command in a container. It's given as separate words, so no shell reads it.
func (c *Cluster) execIn(ctx context.Context, pod *corev1.Pod, container string, limit time.Duration, cmd ...string) execResult {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	req := c.kube.CoreV1().RESTClient().Post().Resource("pods").Namespace(pod.Namespace).Name(pod.Name).SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{Container: container, Command: cmd, Stdout: true, Stderr: true}, scheme.ParameterCodec)
	ws, err := remotecommand.NewWebSocketExecutor(c.cfg, "GET", req.URL().String())
	if err != nil {
		return execResult{err: err}
	}
	var stdout, stderr bytes.Buffer
	err = ws.StreamWithContext(ctx, remotecommand.StreamOptions{Stdout: &stdout, Stderr: &stderr})
	return execResult{stdout.String(), stderr.String(), err}
}
