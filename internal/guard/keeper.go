package guard

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// A keeper is a tool that limits what running apps do. It runs on every node and follows policies of
// its own kind. The guards are the same whoever keeps them: only how they are written differs.
type keeper struct {
	name    string
	kind    string // of its policies
	gvr     schema.GroupVersionResource
	pods    string // the label of its pods, one on each node
	install string
	broken  string // a command that shows why it isn't ready
	// write turns the guards of every app into policies. It may change a guard to only watch, with a
	// reason, if this tool can't do more.
	write func(ws []Workload, guards [][]GuardResult) []*unstructured.Unstructured
	// guards finds the apps and guards in one of its policies, as "namespace/guard name", and whether it blocks.
	guards func(o *unstructured.Unstructured, ws []Workload) map[string]bool
}

const (
	installKubeArmor = "helm install kubearmor-operator kubearmor-operator --repo https://kubearmor.github.io/charts --version 1.7.8 --namespace kubearmor --create-namespace --set autoDeploy=true --set kubearmorConfig.enableStdOutAlerts=true"
	installTetragon  = "helm install tetragon tetragon --repo https://helm.cilium.io --version 1.8.0 --namespace kube-system " + tetragonLogs
	// Its log gets what policies saw, not every program that starts anywhere. It also gets what has no pod
	// yet, see tetragon.go.
	tetragonLogs = `--set-literal 'tetragon.exportAllowList={"event_set":["PROCESS_KPROBE"]}' --set-literal 'tetragon.exportDenyList={"health_check":true}'`
)

var (
	kubeArmor = &keeper{name: "KubeArmor", kind: "KubeArmorPolicy", gvr: guardGVR, pods: "kubearmor-app=kubearmor", install: installKubeArmor,
		broken: "kubectl get pods -n kubearmor", write: armorPolicies, guards: armorGuards}
	tetragon = &keeper{name: "Tetragon", kind: "TracingPolicyNamespaced", gvr: tracingGVR, pods: "app.kubernetes.io/name=tetragon", install: installTetragon,
		broken: "kubectl get pods -A -l app.kubernetes.io/name=tetragon", write: tracingPolicies, guards: tracingGuards}
	keepers = []*keeper{kubeArmor, tetragon}
)

// keeperOf finds the tool that follows this kind of policy, or nil if the policy isn't about running apps.
func keeperOf(o *unstructured.Unstructured) *keeper {
	for _, k := range keepers {
		if o.GetKind() == k.kind {
			return k
		}
	}
	return nil
}

// keptBy returns the tool that a set of policies was written for, or nil.
func keptBy(ps []*unstructured.Unstructured) *keeper {
	for _, o := range ps {
		if k := keeperOf(o); k != nil {
			return k
		}
	}
	return nil
}

// keeper finds the tool that this cluster has. With both, it's the one that already holds our guards,
// and otherwise KubeArmor. With none, it's the one to install, and Tool.Installed is false.
func (c *Cluster) keeper(ctx context.Context) (*keeper, Tool, error) {
	type found struct {
		k    *keeper
		tool Tool
		ours bool
	}
	var l []found
	for _, k := range keepers {
		t, err := c.keeperTool(ctx, k)
		if err != nil {
			return nil, t, err
		}
		if !t.Installed {
			continue
		}
		f := found{k: k, tool: t}
		if _, err := c.each(ctx, k.gvr, func(o unstructured.Unstructured) { f.ours = f.ours || ours(&o) }); err != nil {
			return nil, t, err
		}
		l = append(l, f)
	}
	for _, good := range []func(found) bool{
		func(f found) bool { return f.ours && f.tool.Ready },
		func(f found) bool { return f.tool.Ready },
		func(found) bool { return true },
	} {
		if i := slices.IndexFunc(l, good); i >= 0 {
			return l[i].k, l[i].tool, nil
		}
	}
	if c.serves(ciliumGVR) { // from the same makers
		return tetragon, Tool{}, nil
	}
	return kubeArmor, Tool{}, nil
}

// keeperTool looks at one of them. Ready also means that the cluster accepts its policies.
func (c *Cluster) keeperTool(ctx context.Context, k *keeper) (Tool, error) {
	t, err := c.tool(ctx, k.pods)
	t.Ready = t.Ready && c.serves(k.gvr)
	if err != nil || !t.Ready || k != kubeArmor {
		return t, err
	}
	t.quit, err = c.armorQuit(ctx)
	t.Ready = len(t.quit) == 0
	return t, err
}

// quitPod is a pod of KubeArmor that does nothing any more, although Kubernetes says that it runs.
type quitPod struct{ namespace, name, node string }

// armorQuit finds the pods where KubeArmor has ended its work. When it can't load everything within a
// minute after it started, it switches everything off, and then waits forever for its own parts to end. So
// Kubernetes never starts it again: the pod stays "Running" and ready, and nothing is blocked there. Seen in
// 1.7.8. Only its log tells. If we may not read that, this finds nothing.
func (c *Cluster) armorQuit(ctx context.Context) ([]quitPod, error) {
	pods, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{LabelSelector: kubeArmor.pods})
	if err != nil {
		return nil, fmt.Errorf("list KubeArmor's pods: %w", err)
	}
	var mu sync.Mutex
	var out []quitPod
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(8)
	for _, p := range pods.Items {
		if p.DeletionTimestamp != nil || !ready(&p) { // it says goodbye when it's stopped on purpose, too
			continue
		}
		g.Go(func() error {
			lines, limit := int64(100), int64(1<<20)
			b, err := c.kube.CoreV1().Pods(p.Namespace).GetLogs(p.Name, &corev1.PodLogOptions{Container: "kubearmor", TailLines: &lines, LimitBytes: &limit}).DoRaw(ctx)
			if err == nil && bytes.Contains(b, []byte("Terminated KubeArmor")) {
				mu.Lock()
				defer mu.Unlock()
				out = append(out, quitPod{p.Namespace, p.Name, p.Spec.NodeName})
			}
			return ctx.Err()
		})
	}
	err = g.Wait()
	slices.SortFunc(out, func(a, b quitPod) int { return cmp.Compare(a.name, b.name) })
	return out, err
}

// whyNot says what's wrong with a tool that isn't ready, and which command helps.
func (k *keeper) whyNot(t Tool) (what, command string) {
	if len(t.quit) == 0 {
		return k.name + " is installed, but not running properly.", k.broken
	}
	var nodes, names []string
	for _, p := range t.quit {
		nodes, names = append(nodes, p.node), append(names, p.name)
	}
	return fmt.Sprintf("%s switched itself off on %s: %s. Kubernetes still says that it runs, but nothing is blocked there.", k.name, plural(len(nodes), "node", "nodes"), few3(nodes)),
		"kubectl delete pod -n " + t.quit[0].namespace + " " + strings.Join(names, " ")
}

// guarded reads which guards are on, from the live policies: "namespace/guard name" → whether it blocks.
// others counts the policies that DiamondKube didn't write. Live names carry the cluster's brand, so
// each key is put back to the default brand's, and every caller can look it up by guardName().
func (c *Cluster) guarded(ctx context.Context, ws []Workload) (on map[string]bool, others int, err error) {
	on = map[string]bool{}
	brand := c.brandPrefix()
	for _, k := range keepers {
		if _, err := c.each(ctx, k.gvr, func(o unstructured.Unstructured) {
			if !ours(&o) {
				others++
				return
			}
			for g, blocks := range k.guards(&o, ws) {
				on[unbrand(g, brand)] = on[unbrand(g, brand)] || blocks
			}
		}); err != nil {
			return nil, 0, err
		}
	}
	return on, others, nil
}

// unbrand puts a live policy key back to the default brand's, so a renamed setup's guards are
// found by the same names the default ones use. It only touches the policy name part of the key.
func unbrand(key, prefix string) string {
	ns, name, ok := strings.Cut(key, "/")
	if !ok || !strings.HasPrefix(name, prefix) {
		return key
	}
	return ns + "/" + policyPrefix + strings.TrimPrefix(name, prefix)
}

// powerless counts the nodes where the tool can only watch.
func (c *Cluster) powerless(ctx context.Context, k *keeper) (int, error) {
	if k != kubeArmor {
		return 0, nil // Tetragon says it for each policy
	}
	modes, err := c.enforcers(ctx)
	return modes[""], err
}

// waitKept waits until the policies about running apps work, as far as their tool tells.
func (c *Cluster) waitKept(ctx context.Context, ps []*unstructured.Unstructured) error {
	var l []*unstructured.Unstructured
	for _, o := range ps {
		if keeperOf(o) == tetragon {
			l = append(l, o)
		}
	}
	if len(l) == 0 {
		return nil
	}
	// It loads about one each second.
	ctx, cancel := context.WithTimeout(ctx, time.Minute+3*time.Duration(len(l))*time.Second)
	defer cancel()
	time.Sleep(2 * time.Second) // until it hears about a change, it still says that the old one is loaded
	for {
		wrong, waiting, err := c.tetragonLoaded(ctx, l)
		if err == nil && len(wrong) > 0 {
			return errors.New("Tetragon took the policies, but couldn't load them all, so it wouldn't protect those apps. " + wrong[0] + "." + tetragonHelp(wrong[0]))
		}
		if err == nil && len(waiting) == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			if err != nil {
				return fmt.Errorf("ask Tetragon whether it loaded the policies: %w", err)
			}
			return fmt.Errorf("tetragon didn't load %s in time, such as %s", plural(len(waiting), "policy", "policies"), waiting[0])
		case <-time.After(2 * time.Second):
		}
	}
}

// checkKeeper looks at the optional protection for running apps.
func (c *Cluster) checkKeeper(ctx context.Context) ([]CheckItem, error) {
	k, t, err := c.keeper(ctx)
	if err != nil {
		return nil, err
	}
	item := func(status, detail, help string) []CheckItem {
		return []CheckItem{{Title: k.name + " (optional)", Status: status, Detail: detail, Help: help}}
	}
	if !t.Installed {
		other := kubeArmor.name
		if k == kubeArmor {
			other = tetragon.name
		}
		out := item("unknown", "Not installed. You only need it to protect apps while they run. It loads a monitor on every node, so try it on a test cluster first. "+other+" works too.", k.install)
		out[0].Title = "KubeArmor or Tetragon (optional)"
		return out, nil
	}
	if !t.Ready {
		if len(t.quit) > 0 {
			what, command := k.whyNot(t)
			return item("warn", what+" This starts it again:", command), nil
		}
		return item("warn", "Installed, but not running yet. Without it, you can still use every other step.", k.broken), nil
	}
	out := item("pass", "Version "+t.Version+" is running, and can block on every node.", "")
	if k == kubeArmor {
		modes, err := c.enforcers(ctx)
		if err != nil {
			return nil, err
		}
		if modes[""] > 0 {
			out = item("warn", fmt.Sprintf("Version %s is running, but it can't block anything on %d of your nodes.", t.Version, modes[""]), "")
		} else if modes["apparmor"] > 0 {
			out = item("warn", "Version "+t.Version+" is running with AppArmor. Apps that started before KubeArmor aren't protected until you restart them.", "")
		}
	} else {
		out[0].Detail = "Version " + t.Version + " is running. After you apply, DiamondKube asks it whether it really loaded each limit."
	}
	for _, verb := range []string{"create", "update", "delete"} {
		ok, err := c.can(ctx, verb, k.gvr.Group, k.gvr.Resource)
		if err != nil {
			return nil, err
		}
		if !ok {
			return append(out, CheckItem{Title: k.name + " permissions", Status: "warn", Detail: "You are not allowed to " + verb + " " + k.name + " policies, so leave runtime protection off."}), nil
		}
	}
	on, err := c.alertsOn(ctx, k)
	if err != nil {
		return nil, err
	}
	if !on {
		help := allowAlerts
		if k == tetragon {
			help = c.tetragonUpgrade(ctx)
		}
		out = append(out, CheckItem{Title: k.name + " alerts", Status: "warn", Help: help,
			Detail: "They aren't written to its log, so the wizard can't see what apps really do or confirm what stopped a test. This turns them on:"})
	}
	return out, nil
}

const allowAlerts = "kubectl patch kubearmorconfig kubearmor-default -n kubearmor --type merge -p '{\"spec\":{\"enableStdOutAlerts\":true}}'"

// alertsOn reports whether the tool writes its alerts where we can read them.
func (c *Cluster) alertsOn(ctx context.Context, k *keeper) (bool, error) {
	if k == tetragon {
		return c.tetragonExports(ctx)
	}
	return c.armorAlertsOn(ctx)
}

// alerts reads what the tools saw of our guards. The error is errNoAlerts if none of them can say.
func (c *Cluster) alerts(ctx context.Context, since time.Duration) ([]alert, error) {
	var out []alert
	missing, can := []string{}, false
	for _, k := range keepers {
		if !c.serves(k.gvr) {
			continue
		}
		read := c.armorAlerts
		if k == tetragon {
			read = c.tetragonAlerts
		}
		l, err := read(ctx, since)
		if errors.Is(err, errNoAlerts) {
			missing = append(missing, err.Error())
			continue
		}
		if err != nil {
			return nil, err
		}
		can, out = true, append(out, l...)
	}
	if !can {
		return nil, fmt.Errorf("%w: %s", errNoAlerts, strings.Join(missing, "; "))
	}
	return out, nil
}
