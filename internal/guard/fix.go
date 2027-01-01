package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/strategicpatch"
	"sigs.k8s.io/yaml"
)

// How sure we are of one part of a fix.
const (
	FixReady = "ready" // what the app does right now supports it
	FixCheck = "check" // likely right, but someone who knows the app should look
	FixYours = "yours" // not in the patch, because only a person can decide
)

// fixUser is an ordinary user. Kubernetes doesn't need it to exist in the image.
const fixUser = int64(10001)

// watchedLongEnough is how long an app must have run before we trust what we saw it write.
const watchedLongEnough = 24 * time.Hour

// Change is one part of a fix.
type Change struct {
	Rule  string `json:"rule"`
	Level string `json:"level"`
	Text  string `json:"text"`
}

// Fix is a patch for one app.
type Fix struct {
	Namespace string   `json:"namespace"`
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	File      string   `json:"file"`
	Patch     string   `json:"patch"` // empty if there's nothing we can write
	Changes   []Change `json:"changes"`
	Note      string   `json:"note,omitempty"` // how this app has to be changed
	// Left lists the rules the app would still break.
	Left []string `json:"left"`
	// Accepted says whether the cluster took the patch in a dry run: yes, no or unknown.
	Accepted string `json:"accepted"`
	Problem  string `json:"problem,omitempty"`
	// Waits is set for a Job or CronJob if a look inside its next run would tell us more.
	Waits bool `json:"waits,omitempty"`
}

// looked is what one running container shows about itself.
type looked struct {
	ok      bool
	why     string        // why we couldn't look
	ran     time.Duration // how long it has been running
	user    int64         // -1 if unknown
	folders []string      // folders it needs to write to
	stuck   []string      // files it wrote where an empty folder can't go
	lowPort bool          // it listens on a port below 1024
	fullTmp bool          // its image has files in /tmp
	run     string        // how we watched a job from beginning to end. Empty for a single look
}

// imageUser is who an image runs as.
type imageUser struct {
	known bool
	name  string // such as "", "0", "1000" or "node"
}

// evidence is everything a fix is based on. Maps use the container's name or image as key.
type evidence struct {
	containers map[string]looked
	users      map[string]imageUser
	digests    map[string]string
	running    map[string]bool // the digest is the one running now
	newer      map[string]*Newer
	past       bool   // running is about the last run, because nothing runs now
	noOwnUsers string // why it can't be root inside and an ordinary user on the node, or "" if it can
}

// Fixes writes a patch for every app that breaks a rule. It changes nothing. What we saw inside jobs may be nil.
func (c *Cluster) Fixes(ctx context.Context, ch Choices, jobs *Runs) ([]Fix, error) {
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	f, err := c.Facts(ctx, ws, ch)
	if err != nil {
		return nil, err
	}
	p, err := BuildPlan(ws, ch, f)
	if err != nil {
		return nil, err
	}
	opts, _, err := c.registry(ctx)
	if err != nil {
		return nil, err
	}
	nodes := "we couldn't look at the nodes"
	if l, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{}); err == nil {
		nodes = ownUsers(l.Items)
	}
	out := []Fix{}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var errs []error
	slots := make(chan struct{}, 5)
	for i, w := range ws {
		if len(p.Results[i].Findings) == 0 {
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			spec, err := podSpec(w)
			var x Fix
			if err == nil {
				e := c.look(ctx, w, spec, p.Results[i].Findings, f.Refused, opts, jobs.of(w))
				e.noOwnUsers = c.ownUsersFor(ctx, w.Namespace, spec, nodes)
				x, err = writeFix(w, p.Results[i].Findings, p.Rules, e)
				x.Waits = isJob(w.Kind) && x.Patch+strings.Join(x.Left, "") != "" && w.Operator == "" && needsLook(p.Results[i].Findings) && !e.watched()
			}
			if err == nil && x.Patch != "" {
				x.Accepted, x.Problem = c.tryFix(ctx, w, x.Patch)
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, fmt.Errorf("%s/%s: %w", w.Namespace, w.Name, err))
				return
			}
			out = append(out, x)
		})
	}
	wg.Wait()
	slices.SortFunc(out, func(a, b Fix) int { return strings.Compare(a.File, b.File) })
	return out, errors.Join(append(errs, ctx.Err())...)
}

func podSpec(w Workload) (*corev1.PodSpec, error) {
	s := &corev1.PodSpec{}
	return s, runtime.DefaultUnstructuredConverter.FromUnstructured(w.Pod["spec"].(map[string]any), s)
}

// needsLook tells whether a broken rule can only be fixed well after a look inside the app.
func needsLook(fs []Finding) bool {
	return slices.ContainsFunc(fs, func(f Finding) bool { return f.Rule == "read-only-files" || f.Rule == "no-root" })
}

// watched tells whether we saw every container during a whole run, or for long enough.
func (e evidence) watched() bool {
	for _, x := range e.containers {
		if !x.ok || x.run == "" && x.ran < watchedLongEnough {
			return false
		}
	}
	return true
}

// look gathers evidence from the app's newest running pod and from its registry. A Job or a CronJob often doesn't run
// now. Then its last pod still says which image it had, and seenBefore is what we saw inside an earlier run.
func (c *Cluster) look(ctx context.Context, w Workload, spec *corev1.PodSpec, fs []Finding, refused []refusedImage, opts []remote.Option, seenBefore map[string]looked) evidence {
	e := evidence{containers: map[string]looked{}, users: map[string]imageUser{}, digests: map[string]string{}, running: map[string]bool{}, newer: map[string]*Newer{}}
	broke := func(id string) bool { return slices.ContainsFunc(fs, func(f Finding) bool { return f.Rule == id }) }
	inside := needsLook(fs)

	var pod *corev1.Pod
	why := "it has no running pod right now"
	if isJob(w.Kind) {
		var err error
		why = "it isn't running right now"
		if pod, err = c.lastRun(ctx, w); err != nil {
			why = "we couldn't list its pods"
		}
		e.past = pod != nil && pod.Status.Phase != corev1.PodRunning
	} else if len(w.Selector) > 0 {
		l, err := c.kube.CoreV1().Pods(w.Namespace).List(ctx, metav1.ListOptions{LabelSelector: labels.Set(w.Selector).String()})
		if err != nil {
			why = "we couldn't list its pods"
		} else {
			for i, p := range l.Items {
				if ready(&p) && (pod == nil || pod.CreationTimestamp.Before(&p.CreationTimestamp)) {
					pod = &l.Items[i]
				}
			}
		}
	}
	for _, ct := range slices.Concat(spec.InitContainers, spec.Containers) {
		seen := looked{why: why, user: -1}
		if pod != nil {
			for _, s := range slices.Concat(pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses) {
				if s.Name != ct.Name {
					continue
				}
				// The version tag may have moved since, so the pod knows better than the registry.
				if at := strings.LastIndex(s.ImageID, "@sha256:"); at >= 0 && imageIn(pod, s.Name) == ct.Image {
					e.digests[ct.Image], e.running[ct.Image] = s.ImageID[at+1:], true
				}
				if inside && s.State.Running != nil {
					seen = c.lookInside(ctx, pod, ct)
				} else if s.State.Running == nil && !e.past {
					seen.why = "it had already finished"
				}
			}
		}
		if x, ok := seenBefore[ct.Name]; ok && seen.ran < watchedLongEnough {
			seen = x
		}
		e.containers[ct.Name] = seen
		one, cancel := context.WithTimeout(ctx, 20*time.Second)
		ref, err := name.ParseReference(ct.Image)
		if err == nil {
			ro := append(slices.Clone(opts), remote.WithContext(one))
			if broke("fixed-image-version") && e.digests[ct.Image] == "" {
				if d, err := remote.Head(ref, ro...); err == nil {
					e.digests[ct.Image] = d.Digest.String()
				}
			}
			if broke("no-root") && (!seen.ok || seen.user < 0) {
				if img, err := remote.Image(ref, ro...); err == nil {
					if cfg, err := img.ConfigFile(); err == nil {
						u, _, _ := strings.Cut(cfg.Config.User, ":")
						e.users[ct.Image] = imageUser{true, u}
					}
				}
			}
		}
		cancel()
		if x := matchRefused(refused, ct.Image); x != nil && broke(exploitedRule) && e.newer[ct.Image] == nil {
			list, _ := kev.now(ctx)
			var holes []Hole
			for _, id := range x.IDs {
				holes = append(holes, Hole{Added: list.List[id].Added})
			}
			e.newer[ct.Image] = newer(ctx, ct.Image, x.Digest, known(holes), opts)
		}
	}
	return e
}

// imageIn returns the image of one container.
func imageIn(p *corev1.Pod, container string) string {
	for _, c := range slices.Concat(p.Spec.InitContainers, p.Spec.Containers) {
		if c.Name == container {
			return c.Image
		}
	}
	return ""
}

// lookInside asks a running container who it is, and what it has written since it started.
// It only reads: it runs date, id, cat and find.
func (c *Cluster) lookInside(ctx context.Context, pod *corev1.Pod, ct corev1.Container) looked {
	var started time.Time
	for _, s := range slices.Concat(pod.Status.ContainerStatuses, pod.Status.InitContainerStatuses) {
		if s.Name == ct.Name && s.State.Running != nil {
			started = s.State.Running.StartedAt.Time
		}
	}
	return lookWith(func(cmd ...string) execResult { return c.execIn(ctx, pod, ct.Name, time.Minute, cmd...) }, started, pod.Spec.HostNetwork)
}

// lookWith is lookInside, for a container in which run starts a command. A container can end at any moment, so
// each answer may be missing. Then the whole look doesn't count: half of one would lead to a wrong fix.
func lookWith(run func(cmd ...string) execResult, started time.Time, hostNetwork bool) looked {
	seen := looked{user: -1}
	if n, err := strconv.ParseInt(strings.TrimSpace(run("id", "-u").out), 10, 64); err == nil {
		seen.user = n
	}
	for _, f := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		seen.lowPort = seen.lowPort || (!hostNetwork && listensLow(run("cat", f).out))
	}
	// Use the node's clock, because this computer's may be off.
	now, err := strconv.ParseInt(strings.TrimSpace(run("date", "-u", "+%s").out), 10, 64)
	if err != nil || started.IsZero() {
		seen.why = "its image has no tools to look with"
		return seen
	}
	seen.ran = max(0, time.Unix(now, 0).Sub(started))
	since := "-" + strconv.Itoa(int(seen.ran.Minutes())+2) // whole minutes, and one to spare
	mounts := run("cat", "/proc/mounts")
	files := run("find", "/", "-xdev", "!", "-type", "d", "-mmin", since)
	// find also fails when it may not read a folder. Then the app can't write there either.
	if mounts.err != nil || (files.err != nil && !isRefusal(files.err)) || strings.Contains(files.stderr, "unrecognized") {
		seen.why = "its image has no tools to look with"
		return seen
	}
	broke := false
	old := func(dir string) bool {
		r := run("find", dir, "-xdev", "-mindepth", "1", "!", "-mmin", since)
		broke = broke || r.err != nil && !isRefusal(r.err)
		return strings.TrimSpace(r.out) != "" || strings.Contains(r.stderr, "unrecognized") // if in doubt, we hide nothing
	}
	seen.folders, seen.stuck = writtenTo(lines(files.out), mountPoints(mounts.out), old)
	seen.fullTmp = old("/tmp")
	if broke {
		return looked{user: seen.user, lowPort: seen.lowPort, why: "it ended or stopped answering while we looked"}
	}
	seen.ok = true
	return seen
}

func lines(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == '\n' || r == '\r' })
}

// mountPoints reads /proc/mounts. What's mounted there isn't part of the image, so it needs no fix.
func mountPoints(mounts string) []string {
	var out []string
	for _, l := range lines(mounts) {
		if f := strings.Fields(l); len(f) > 1 && f[1] != "/" {
			out = append(out, f[1])
		}
	}
	return out
}

// listensLow reads /proc/net/tcp, where 0A means listening.
func listensLow(table string) bool {
	for _, l := range lines(table) {
		f := strings.Fields(l)
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		at := strings.LastIndex(f[1], ":")
		if n, err := strconv.ParseInt(f[1][at+1:], 16, 32); err == nil && n > 0 && n < 1024 {
			return true
		}
	}
	return false
}

// shared are folders that hold more than one program's files, so we don't replace them as a whole
// just because something below them was written.
var shared = []string{"/", "/usr", "/usr/local", "/usr/share", "/var", "/etc", "/home", "/root", "/opt", "/srv", "/mnt", "/data",
	"/var/lib", "/var/log", "/var/cache", "/var/spool", "/run", "/var/run"}

var plainPath = regexp.MustCompile(`^(/[A-Za-z0-9._@+-]+)+$`)

const maxFolders = 10

// notTheApps are files that the cluster puts in containers: Kubernetes the first, and kind the others.
var notTheApps = []string{"/etc/mtab", "/product_name", "/product_uuid"}

// writtenTo turns the files an app wrote into folders to give it. An empty folder hides what the
// image has there, so it's only possible where the image has nothing.
func writtenTo(files, mounts []string, old func(dir string) bool) (folders, stuck []string) {
	under := func(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }
	clean := map[string]bool{}
	empty := func(dir string) bool {
		if _, ok := clean[dir]; !ok {
			clean[dir] = !old(dir)
		}
		return clean[dir]
	}
	for _, f := range files {
		if slices.ContainsFunc(mounts, func(m string) bool { return under(f, m) }) || strings.Contains(f, "/__pycache__/") || // Python does without
			slices.Contains(notTheApps, f) || slices.ContainsFunc(folders, func(d string) bool { return under(f, d) }) {
			continue
		}
		dir, best := path.Dir(f), ""
		if len(folders) < maxFolders && plainPath.MatchString(dir) {
			for d := dir; d == dir || !slices.Contains(shared, d); d = path.Dir(d) {
				// A folder with a mount inside it isn't ours to replace.
				if d == "/" || slices.ContainsFunc(mounts, func(m string) bool { return under(m, d) }) || !empty(d) {
					break
				}
				best = d
			}
		}
		if best == "" {
			stuck = append(stuck, f)
			continue
		}
		folders = append(slices.DeleteFunc(folders, func(d string) bool { return under(d, best) }), best)
	}
	slices.Sort(folders)
	return folders, stuck
}

// writeFix works out the patch for one app.
func writeFix(w Workload, broken []Finding, rules []Rule, e evidence) (Fix, error) {
	x := Fix{Namespace: w.Namespace, Kind: w.Kind, Name: w.Name, Changes: []Change{}, Left: []string{}, Note: w.managedNote(),
		File: strings.ToLower(w.Namespace + "-" + w.Kind + "-" + w.Name + ".yaml")}
	spec, err := podSpec(w)
	if err != nil {
		return x, err
	}
	add := func(rule, level, text string, args ...any) {
		x.Changes = append(x.Changes, Change{rule, level, fmt.Sprintf(text, args...)})
	}
	if w.Operator != "" {
		for _, f := range broken {
			if f.Rule == "no-root" && isScan(w) {
				add(f.Rule, FixYours, "Trivy Operator starts these scans. If this rule blocks them, nothing is scanned any more. In its chart's values, set runAsNonRoot to true and runAsUser to 10000 under trivyOperator.scanJobPodTemplatePodSecurityContext.")
				x.Left = append(x.Left, f.Rule)
				continue
			}
			add(f.Rule, FixYours, "Another program creates this app from its own settings (%s), and would undo a patch. Change it there.", w.Operator)
			x.Left = append(x.Left, f.Rule)
		}
		return x, nil
	}

	b := &patchBuilder{spec: spec, pod: map[string]any{}, containers: map[string]map[string]any{}}
	all := slices.Concat(spec.InitContainers, spec.Containers)
	for _, f := range broken {
		if len(w.Added) > 0 {
			i := slices.IndexFunc(rules, func(r Rule) bool { return r.ID == f.Rule })
			if ok, err := rules[i].follows(w.Pod); err != nil {
				return x, err
			} else if ok {
				add(f.Rule, FixYours, "%s", sidecarBreaks(w))
				continue
			}
		}
		switch f.Rule {
		case "no-privileged":
			add(f.Rule, FixYours, "It asks for full control of the node, and its settings don't say why. Find out what it needs. Often it's nothing, or one capability.")
		case "no-host-access":
			fixHostAccess(w, b, add)
		case "no-host-files":
			for _, v := range spec.Volumes {
				if v.HostPath != nil {
					add(f.Rule, FixYours, "%s", hostFileAdvice(v.HostPath.Path))
				}
			}
		case "no-privilege-gain":
			var no []string
			for _, ct := range all {
				if privileged(ct) || adds(ct, "SYS_ADMIN") {
					no = append(no, ct.Name)
				} else if s := ct.SecurityContext; s == nil || s.AllowPrivilegeEscalation == nil || *s.AllowPrivilegeEscalation {
					b.secure(ct.Name)["allowPrivilegeEscalation"] = false
				}
			}
			if len(no) < len(all) {
				add(f.Rule, FixReady, "Its programs can't gain extra privileges any more. This only matters to an app that uses sudo or something like it.")
			}
			if len(no) > 0 {
				add(f.Rule, FixYours, "Kubernetes can't limit %s while it has full control of the node. Solve that first.", words(no))
			}
		case "fixed-image-version":
			fixImages(b, all, e, add)
		case "no-root":
			fixRoot(b, all, e, add)
		case "read-only-files":
			fixFiles(b, all, e, add)
		case exploitedRule: // the rules for images come last, so this wins over a fixed version of the old one
			done := map[string]bool{}
			for _, ct := range all {
				n := e.newer[ct.Image]
				if n == nil {
					continue
				}
				if n.Image != "" {
					b.container(ct.Name)["image"] = n.Image
				}
				if done[ct.Image] {
					continue
				}
				if done[ct.Image] = true; n.Image == "" {
					add(f.Rule, FixYours, "%s: %s", ct.Image, n.Why)
				} else {
					add(f.Rule, FixCheck, "%s becomes %s. %s Test it first. Your scanner looks at it once it runs.", ct.Image, n.Image, n.Why)
				}
			}
		case scannedRule:
			add(f.Rule, FixYours, "Nothing to change. A new copy waits until your scanner has looked at its image.")
		case "signed-images":
			add(f.Rule, FixYours, "Sign its image, or ask whoever builds it to.")
		case "known-images":
			add(f.Rule, FixYours, "Use an image from a place you know, or tick its place in step 3.")
		default:
			add(f.Rule, FixYours, "We can't write this one.")
		}
	}

	pod := b.done()
	after := w.Pod
	if len(pod) > 0 {
		if after, err = patched(spec, pod); err != nil {
			return x, err
		}
	}
	for _, f := range broken {
		i := slices.IndexFunc(rules, func(r Rule) bool { return r.ID == f.Rule })
		ok := false
		if rules[i].check == nil { // the others depend on more than the settings
			if ok, err = rules[i].Passes(withAdded(after, w.Added)); err != nil {
				return x, err
			}
		} else if f.Rule == exploitedRule {
			ok = rules[i].check(withAdded(after, w.Added)) == ""
		}
		if !ok {
			x.Left = append(x.Left, f.Rule)
		}
	}
	if len(pod) == 0 {
		return x, nil
	}
	x.Patch, err = patchFile(w, x, pod)
	return x, err
}

// adder notes what was fixed, or why a person has to decide.
type adder func(rule, level, text string, args ...any)

// fixHostAccess gives an app a network address of its own instead of the node's. Access to the node's
// processes, and anything that runs on every node, is left to a person.
func fixHostAccess(w Workload, b *patchBuilder, add adder) {
	const rule = "no-host-access"
	if w.Kind == "DaemonSet" {
		add(rule, FixYours, "It runs on every node, so it probably looks after the node itself and needs this. If so, move it to a namespace of its own and only report there.")
		return
	}
	if b.spec.HostPID || b.spec.HostIPC {
		add(rule, FixYours, "It can see the node's processes or their memory. If it doesn't watch the node itself, remove hostPID and hostIPC.")
	}
	if !b.spec.HostNetwork {
		return
	}
	b.pod["hostNetwork"] = nil
	// Kubernetes filled these in because of hostNetwork. Left behind, they would keep the port open on the node.
	for _, ct := range b.spec.Containers {
		var ports []any
		for _, p := range ct.Ports {
			if p.HostPort != 0 && p.HostPort == p.ContainerPort {
				ports = append(ports, map[string]any{"containerPort": int64(p.ContainerPort), "protocol": string(p.Protocol), "hostPort": nil})
			}
		}
		if ports != nil {
			b.container(ct.Name)["ports"] = ports
		}
	}
	add(rule, FixCheck, "It gets a network address of its own instead of the node's. Check that nothing connects to it through the node's address, and that it doesn't call anything on the node's localhost.")
}

// hostFileAdvice says how an app could do without a folder of the node. There's no safe automatic fix.
func hostFileAdvice(p string) string {
	switch path.Clean(p) {
	case "/proc":
		return "It reads the node's /proc. For the node's load and memory it doesn't need to: its own /proc/loadavg and /proc/meminfo show the same. Then remove this volume."
	case "/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock", "/run/containerd":
		return fmt.Sprintf("It can control every container on the node through %s. That's as good as full control. Look for another way to do its job.", p)
	}
	return fmt.Sprintf("It uses %s on the node. If the data must survive, move it to a PersistentVolumeClaim. If not, an emptyDir is enough. We can't tell which, and the files there aren't moved for you.", p)
}

// fixImages ties an image to the exact copy that's running now.
func fixImages(b *patchBuilder, all []corev1.Container, e evidence, add adder) {
	const rule = "fixed-image-version"
	done := map[string]bool{}
	for _, ct := range all {
		ok, err := fixedVersion(ct.Image)
		if err != nil || ok {
			continue
		}
		ref, err := name.ParseReference(ct.Image)
		d := e.digests[ct.Image]
		if err == nil && d != "" {
			repo := strings.TrimSuffix(ct.Image, ":"+ref.Identifier())
			b.container(ct.Name)["image"] = repo + "@" + d
		}
		if done[ct.Image] {
			continue
		}
		done[ct.Image] = true
		switch {
		case d == "":
			add(rule, FixYours, "We couldn't find out which version of %s is in use. Choose one yourself.", ct.Image)
		case e.running[ct.Image] && e.past:
			add(rule, FixReady, "%s is tied to the exact copy that its last run used. From now on, you decide when it's updated.", ct.Image)
		case e.running[ct.Image]:
			add(rule, FixReady, "%s is tied to the exact copy that runs now. From now on, you decide when it's updated.", ct.Image)
		default:
			add(rule, FixCheck, "%s is tied to the newest copy, because no pod is running to compare with. The last run may have used an older one.", ct.Image)
		}
	}
}

var imageRule = sync.OnceValue(func() Rule {
	return Rules[slices.IndexFunc(Rules, func(r Rule) bool { return r.ID == "fixed-image-version" })]
})

func fixedVersion(image string) (bool, error) {
	return imageRule().Passes(map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"image": image}}}})
}

// fixRoot lets an app run as an ordinary user: the one it already is, or a new one. It leaves alone what we
// saw needing root.
func fixRoot(b *patchBuilder, all []corev1.Container, e evidence, add adder) {
	const rule = "no-root"
	changed, low, keep := []string{}, false, []string{}
	// needs notes that a container has to stay root. If the node can, it's only root inside its own pod then.
	needs := func(name, why, instead string) {
		if e.noOwnUsers == "" {
			keep = append(keep, name+" "+why)
			return
		}
		add(rule, FixYours, "%s %s. %s It can't get users of its own instead: %s.", name, why, instead, e.noOwnUsers)
	}
	defer func() {
		if len(keep) > 0 {
			b.pod["hostUsers"] = false
			add(rule, FixCheck, "%s. So it stays root, but only inside its own pod: on the node it's now an ordinary user with no rights (hostUsers: false). Its files stay the same. Check that it still does its work.", strings.Join(keep, ", and "))
		}
	}()
	for _, ct := range all {
		s := ct.SecurityContext
		nonRoot, user := podValue(b.spec, func(p *corev1.PodSecurityContext) *bool { return p.RunAsNonRoot }), podValue(b.spec, func(p *corev1.PodSecurityContext) *int64 { return p.RunAsUser })
		if s != nil && s.RunAsNonRoot != nil {
			nonRoot = s.RunAsNonRoot
		}
		if s != nil && s.RunAsUser != nil {
			user = s.RunAsUser
		}
		if nonRoot != nil && *nonRoot {
			continue
		}
		if privileged(ct) {
			add(rule, FixYours, "%s has extra rights that only work for root. Find out if it needs them first.", ct.Name)
			continue
		}
		if s != nil && s.Capabilities != nil && len(s.Capabilities.Add) > 0 {
			needs(ct.Name, "has extra rights that only work for root", "Find out if it needs them first.")
			continue
		}
		seen, img := e.containers[ct.Name], e.users[ct.Image]
		now := seen.user // who it runs as, or -1
		if now < 0 && user != nil {
			now = *user
		} else if now < 0 && img.known {
			if n, err := strconv.ParseInt(img.name, 10, 64); err == nil {
				now = n
			} else if img.name == "" || img.name == "root" {
				now = 0
			} else {
				add(rule, FixYours, "%s runs as the user %q. Kubernetes needs its number: set runAsUser to it, and runAsNonRoot to true.", ct.Name, img.name)
				continue
			}
		}
		if now <= 0 && len(seen.stuck) > 0 {
			needs(ct.Name, "runs as root, and wrote "+few3(seen.stuck)+", which an ordinary user probably can't", "First tell the app to write somewhere else, such as /tmp.")
			continue
		}
		sec := b.secure(ct.Name)
		sec["runAsNonRoot"] = true
		if now > 0 {
			sec["runAsUser"] = now
			add(rule, FixReady, "%s already runs as an ordinary user, number %d. Now it can't start as root either.", ct.Name, now)
			continue
		}
		sec["runAsUser"] = fixUser
		changed = append(changed, ct.Name)
		low = low || seen.lowPort || slices.ContainsFunc(ct.Ports, func(p corev1.ContainerPort) bool { return p.ContainerPort < 1024 })
		// Root can write anywhere. An ordinary user needs folders that are open to it.
		b.folders(ct, seen.folders)
	}
	if len(changed) == 0 {
		return
	}
	text := fmt.Sprintf("%s runs as root now, and would run as user %d. Check that it still does its work, because some programs need files that only root may read.", words(changed), fixUser)
	if low && !b.spec.HostNetwork {
		b.lowPorts()
		text += " It uses a port below 1024, so the patch also allows that for ordinary users in this pod."
	}
	if p := podValue(b.spec, func(p *corev1.PodSecurityContext) *int64 { return p.FSGroup }); p == nil &&
		slices.ContainsFunc(b.spec.Volumes, func(v corev1.Volume) bool { return v.PersistentVolumeClaim != nil }) {
		b.podSecure()["fsGroup"] = fixUser
		text += " Its stored files are opened to that user too. That can take a while the first time, if there are many."
	}
	add(rule, FixCheck, "%s", text)
}

// fixFiles makes an app's own files read-only, and gives it folders for what we saw it write.
func fixFiles(b *patchBuilder, all []corev1.Container, e evidence, add adder) {
	const rule = "read-only-files"
	for _, ct := range all {
		if s := ct.SecurityContext; s != nil && s.ReadOnlyRootFilesystem != nil && *s.ReadOnlyRootFilesystem {
			continue
		}
		seen := e.containers[ct.Name]
		if len(seen.stuck) > 0 {
			add(rule, FixYours, "%s wrote %s, in a folder that also holds files from its image. An empty folder would hide those. Tell the app to write somewhere else, such as /tmp.", ct.Name, few3(seen.stuck))
			continue
		}
		b.secure(ct.Name)["readOnlyRootFilesystem"] = true
		folders := seen.folders
		// Most programs expect to find this one, even if they rarely use it.
		if !slices.Contains(folders, "/tmp") && !seen.fullTmp {
			folders = append(slices.Clone(folders), "/tmp")
		}
		got := b.folders(ct, folders)
		room := "It has room to write already."
		if len(got) > 0 {
			room = "It can still write to " + words(got) + "."
		}
		switch {
		case !seen.ok:
			add(rule, FixCheck, "The files of %s become read-only. %s We couldn't see what else it writes, because %s.", ct.Name, room, seen.why)
		case seen.run != "" && seen.ran < watchedLongEnough:
			add(rule, FixCheck, "The files of %s become read-only. %s %s. We found nothing else it wrote, but we can't see its very last moments.", ct.Name, room, seen.run)
		case seen.ran < watchedLongEnough:
			add(rule, FixCheck, "The files of %s become read-only. %s We found nothing else it wrote, but it has run for only %s. Come back when it has done all its usual work.", ct.Name, room, span(seen.ran))
		default:
			add(rule, FixReady, "The files of %s become read-only. %s We found nothing else it wrote in the %s since it started.", ct.Name, room, span(seen.ran))
		}
	}
}

// span writes a duration for people: 5 minutes, 3 hours, 2 days.
func span(d time.Duration) string {
	n, unit := int(d.Minutes()), "minute"
	if d >= 48*time.Hour {
		n, unit = int(d.Hours()/24), "day"
	} else if d >= 2*time.Hour {
		n, unit = int(d.Hours()), "hour"
	}
	if n = max(n, 1); n > 1 {
		unit += "s"
	}
	return fmt.Sprint(n, " ", unit)
}

func words(s []string) string {
	if len(s) < 2 {
		return strings.Join(s, "")
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}

func few3(s []string) string {
	if len(s) > 3 {
		return strings.Join(s[:3], ", ") + fmt.Sprintf(" and %d more", len(s)-3)
	}
	return words(s)
}

func privileged(c corev1.Container) bool {
	return c.SecurityContext != nil && c.SecurityContext.Privileged != nil && *c.SecurityContext.Privileged
}

// adds tells whether a container asks for one of root's powers, by either of its names.
func adds(c corev1.Container, capability corev1.Capability) bool {
	return c.SecurityContext != nil && c.SecurityContext.Capabilities != nil &&
		slices.ContainsFunc(c.SecurityContext.Capabilities.Add, func(x corev1.Capability) bool {
			return x == capability || x == "CAP_"+capability || x == "ALL"
		})
}

// podValue reads a setting that the pod may not have.
func podValue[T any](s *corev1.PodSpec, f func(*corev1.PodSecurityContext) *T) *T {
	if s.SecurityContext == nil {
		return nil
	}
	return f(s.SecurityContext)
}

// patchBuilder collects changes to a pod's definition, as a strategic merge patch.
type patchBuilder struct {
	spec       *corev1.PodSpec
	pod        map[string]any
	containers map[string]map[string]any
	volumes    []any
}

// container returns the part of the patch for one container.
func (b *patchBuilder) container(name string) map[string]any {
	if b.containers[name] == nil {
		b.containers[name] = map[string]any{"name": name}
	}
	return b.containers[name]
}

// sub returns the map inside a map, and makes it if it's missing.
func sub(m map[string]any, k string) map[string]any {
	if m[k] == nil {
		m[k] = map[string]any{}
	}
	return m[k].(map[string]any)
}

func (b *patchBuilder) secure(container string) map[string]any {
	return sub(b.container(container), "securityContext")
}

func (b *patchBuilder) podSecure() map[string]any { return sub(b.pod, "securityContext") }

// lowPorts lets every user in the pod open ports below 1024. Kubernetes counts this setting as safe.
func (b *patchBuilder) lowPorts() {
	const setting = "net.ipv4.ip_unprivileged_port_start"
	all := []any{} // a patch replaces the whole list
	if s := b.spec.SecurityContext; s != nil {
		for _, x := range s.Sysctls {
			if x.Name != setting {
				all = append(all, map[string]any{"name": x.Name, "value": x.Value})
			}
		}
	}
	b.podSecure()["sysctls"] = append(all, map[string]any{"name": setting, "value": "0"})
}

var notInName = regexp.MustCompile(`[^a-z0-9]+`)

// folders gives a container empty folders to write to. It returns all of them that it can use.
func (b *patchBuilder) folders(ct corev1.Container, dirs []string) []string {
	var got []string
	for _, d := range dirs {
		under := func(p string) bool { return p == d || strings.HasPrefix(d, p+"/") }
		c := b.container(ct.Name)
		mounts, _ := c["volumeMounts"].([]any)
		if slices.ContainsFunc(ct.VolumeMounts, func(m corev1.VolumeMount) bool { return under(path.Clean(m.MountPath)) }) {
			continue
		}
		got = append(got, d)
		if slices.ContainsFunc(mounts, func(m any) bool { return under(m.(map[string]any)["mountPath"].(string)) }) {
			continue
		}
		v := "writable-" + strings.Trim(notInName.ReplaceAllString(strings.ToLower(d), "-"), "-")
		if len(b.spec.Containers)+len(b.spec.InitContainers) > 1 {
			// Each container keeps its own files, as before.
			v += "-" + ct.Name
		}
		if v = v[:min(len(v), 55)]; b.taken(v) {
			for n := 2; ; n++ {
				if next := fmt.Sprint(v, "-", n); !b.taken(next) {
					v = next
					break
				}
			}
		}
		b.volumes = append(b.volumes, map[string]any{"name": v, "emptyDir": map[string]any{}})
		c["volumeMounts"] = append(mounts, map[string]any{"name": v, "mountPath": d})
	}
	return got
}

// taken tells whether a volume has this name already.
func (b *patchBuilder) taken(volume string) bool {
	return slices.ContainsFunc(b.spec.Volumes, func(v corev1.Volume) bool { return v.Name == volume }) ||
		slices.ContainsFunc(b.volumes, func(v any) bool { return v.(map[string]any)["name"] == volume })
}

// done puts the patch together. Containers without a change are left out.
func (b *patchBuilder) done() map[string]any {
	put := func(field string, cts []corev1.Container) {
		var out []any
		for _, ct := range cts {
			if c := b.containers[ct.Name]; len(c) > 1 {
				out = append(out, c)
			}
		}
		if out != nil {
			b.pod[field] = out
		}
	}
	put("containers", b.spec.Containers)
	put("initContainers", b.spec.InitContainers)
	if b.volumes != nil {
		b.pod["volumes"] = b.volumes
	}
	return b.pod
}

// patched returns the pod as it would be with the patch, worked out as Kubernetes does it.
func patched(spec *corev1.PodSpec, patch map[string]any) (map[string]any, error) {
	was, err := json.Marshal(spec)
	if err != nil {
		return nil, err
	}
	p, err := json.Marshal(patch)
	if err != nil {
		return nil, err
	}
	now, err := strategicpatch.StrategicMergePatch(was, p, corev1.PodSpec{})
	if err != nil {
		return nil, err
	}
	out := map[string]any{}
	return map[string]any{"spec": out}, json.Unmarshal(now, &out)
}

// kinds says where each kind keeps its pod's definition, and which API it belongs to.
var kinds = map[string]struct {
	gvr  schema.GroupVersionResource
	path []string
	// again means that an existing one can't be changed
	again bool
}{
	"Deployment":  {schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}, []string{"template"}, false},
	"StatefulSet": {schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "statefulsets"}, []string{"template"}, false},
	"DaemonSet":   {schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "daemonsets"}, []string{"template"}, false},
	"ReplicaSet":  {schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "replicasets"}, []string{"template"}, false},
	"CronJob":     {schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "cronjobs"}, []string{"jobTemplate", "spec", "template"}, false},
	"Job":         {schema.GroupVersionResource{Group: "batch", Version: "v1", Resource: "jobs"}, []string{"template"}, true},
	"Pod":         {schema.GroupVersionResource{Version: "v1", Resource: "pods"}, nil, true},
}

// managedNote warns when a patch in the cluster wouldn't last, because something else owns the app.
func (w Workload) managedNote() string {
	switch {
	case kinds[w.Kind].again:
		return "Kubernetes can't change a " + w.Kind + " that already exists. Change the file you created it from, then delete it and create it again."
	case w.Tool == "Helm":
		return "Helm installed this app. Look for these settings in the chart's values first. A patch made directly in the cluster can get lost at the next upgrade."
	case w.Tool != "":
		return w.Tool + " keeps this app the way Git says. Make the change in Git, or it will be undone."
	}
	return ""
}

// patchFile writes a patch as YAML. Where the pod is inside the object depends on the kind.
func patchFile(w Workload, x Fix, pod map[string]any) (string, error) {
	k, ok := kinds[w.Kind]
	if !ok {
		return "", fmt.Errorf("unknown kind %s", w.Kind)
	}
	spec := map[string]any{"spec": pod}
	if k.path == nil {
		spec = pod
	}
	for _, f := range slices.Backward(k.path) {
		spec = map[string]any{f: spec}
	}
	b, err := yaml.Marshal(map[string]any{"apiVersion": k.gvr.GroupVersion().String(), "kind": w.Kind,
		"metadata": map[string]any{"name": w.Name, "namespace": w.Namespace}, "spec": spec})
	if err != nil {
		return "", err
	}
	head := "# Written by DiamondKube. Only what must change.\n"
	if len(x.Left) > 0 {
		head += "# Still to solve by hand: " + strings.Join(x.Left, ", ") + "\n"
	}
	return head + string(b), nil
}

// tryFix asks the cluster whether it would accept the patch, without making the change.
func (c *Cluster) tryFix(ctx context.Context, w Workload, patch string) (accepted, problem string) {
	k := kinds[w.Kind]
	if k.again {
		return "unknown", ""
	}
	j, err := yaml.YAMLToJSON([]byte(patch))
	if err != nil {
		return "no", err.Error()
	}
	_, err = c.dyn.Resource(k.gvr).Namespace(w.Namespace).Patch(ctx, w.Name, types.StrategicMergePatchType, j,
		metav1.PatchOptions{DryRun: []string{metav1.DryRunAll}, FieldManager: managedBy})
	switch {
	case err == nil:
		return "yes", ""
	case apierrors.IsForbidden(err) && !strings.Contains(err.Error(), "admission webhook"), errors.Is(err, context.DeadlineExceeded):
		return "unknown", "We couldn't ask the cluster to try it: " + err.Error()
	}
	return "no", err.Error()
}

// savedFixes reads the patches that SaveFixes wrote, by the names of their files.
func savedFixes(dir string) (map[string]string, error) {
	out := map[string]string{}
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || filepath.Ext(e.Name()) != ".yaml" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		out[e.Name()] = string(b)
	}
	return out, nil
}

// SaveFixes writes the patches to a folder. It never replaces a file. It returns the names of the
// files that hold them, in the same order as the patches.
func SaveFixes(dir string, fixes []Fix) (map[string]string, error) {
	out := map[string]string{}
	parse := func(b []byte) (v any) {
		if yaml.Unmarshal(b, &v) != nil {
			return nil
		}
		return v
	}
	for _, x := range fixes {
		if x.Patch == "" {
			continue
		}
		if x.File != filepath.Base(x.File) {
			return out, fmt.Errorf("unexpected file name %q", x.File)
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return out, err
		}
		base, want := strings.TrimSuffix(x.File, ".yaml"), parse([]byte(x.Patch))
		for n := 1; ; n++ {
			file := x.File
			if n > 1 {
				file = fmt.Sprintf("%s-%d.yaml", base, n)
			}
			// Someone may have edited an earlier fix, or it may still be needed. So keep it.
			f, err := os.OpenFile(filepath.Join(dir, file), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
			if errors.Is(err, fs.ErrExist) {
				old, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil {
					return out, err
				}
				if !reflect.DeepEqual(parse(old), want) {
					continue
				}
			} else if err != nil {
				return out, err
			} else {
				_, err = f.WriteString(x.Patch)
				if err = errors.Join(err, f.Close()); err != nil {
					return out, err
				}
			}
			out[x.File] = file
			break
		}
	}
	return out, nil
}
