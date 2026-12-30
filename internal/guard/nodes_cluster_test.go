//go:build cluster

package guard

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Apps that keep calling each other, on every node. "stranger" may call nobody.
const movingYAML = `
apiVersion: v1
kind: Namespace
metadata: {name: moving}
---
apiVersion: v1
kind: Service
metadata: {name: back, namespace: moving}
spec: {selector: {app: back}, ports: [{port: 7070}]}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: asker, namespace: moving}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: asker, namespace: moving}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: view}
subjects: [{kind: ServiceAccount, name: asker, namespace: moving}]
`

func movingApp(name, account, env, command string) string {
	return `---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata: {name: ` + name + `, namespace: moving}
spec: {maxUnavailable: 1, selector: {matchLabels: {app: ` + name + `}}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ` + name + `, namespace: moving}
spec:
  replicas: 3
  selector: {matchLabels: {app: ` + name + `}}
  template:
    metadata: {labels: {app: ` + name + `}}
    spec:
      serviceAccountName: ` + account + `
      terminationGracePeriodSeconds: 8
      topologySpreadConstraints: [{maxSkew: 1, topologyKey: kubernetes.io/hostname, whenUnsatisfiable: ScheduleAnyway, labelSelector: {matchLabels: {app: ` + name + `}}}]
      securityContext: {runAsNonRoot: true, runAsUser: 1000, seccompProfile: {type: RuntimeDefault}}
      containers:
        - name: c
          image: docker.io/rancher/mirrored-library-busybox:1.38.0
          command: [sh, -c, '` + command + `']
          env: [{name: CALLS, value: "` + env + `"}]
          resources: {requests: {cpu: 5m, memory: 8Mi}, limits: {memory: 32Mi}}
          securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
`
}

// tries keeps creating pods in dry runs: dangerous ones that must always be refused, and good ones.
type tries struct {
	bad, badIn, good, goodOut atomic.Int64
	worst                     atomic.Int64 // the longest time without a good one, in ms
	how                       atomic.Pointer[string]
}

func (x *tries) run(ctx context.Context, c *Cluster) {
	client := c.dyn.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace("moving")
	try := func(name string, spec map[string]any) error {
		ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
		defer cancel()
		o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": name}, "spec": spec}}
		_, err := client.Create(ctx, o, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
		return err
	}
	go func() {
		for ctx.Err() == nil {
			s := compliantPod()
			s["containers"].([]any)[0].(map[string]any)["securityContext"] = map[string]any{"privileged": true}
			if err := try("bad", s); err == nil {
				x.badIn.Add(1)
			}
			x.bad.Add(1)
			time.Sleep(200 * time.Millisecond)
		}
	}()
	last := time.Now()
	for ctx.Err() == nil {
		x.good.Add(1)
		if err := try("good", compliantPod()); err != nil && ctx.Err() == nil {
			x.goodOut.Add(1)
			s := err.Error()
			x.how.Store(&s)
		} else {
			last = time.Now()
		}
		if ms := time.Since(last).Milliseconds(); ms > x.worst.Load() {
			x.worst.Store(ms)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// What a production cluster lives through must neither open a door nor stop an app. This needs the
// cluster of demo/nodes-kind.yaml, and stops its nodes with docker.
func TestNodesComeAndGo(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_NODES") == "" {
		t.Skip("set DIAMONDKUBE_TEST_NODES to stop nodes of a kind cluster")
	}
	run := func(name string, args ...string) string {
		t.Helper()
		b, err := exec.Command(name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, b)
		}
		return string(b)
	}
	until := func(what string, limit time.Duration, f func() bool) {
		t.Helper()
		for end := time.Now().Add(limit); !f(); time.Sleep(2 * time.Second) {
			if time.Now().After(end) {
				t.Fatalf("waited %s for %s", limit, what)
			}
		}
	}
	const third = "diamondkube-control-plane3"
	run("docker", "stop", third)
	defer func() { _ = exec.Command("docker", "start", third).Run() }()

	c, ctx := testCluster(t)
	at := func() int {
		l, err := c.kubernetesAt(ctx)
		if err != nil {
			return 0
		}
		return len(l) - 1 // without the service's own address
	}
	until("Kubernetes to notice", 2*time.Minute, func() bool { return at() == 2 })
	// Before this, a deleted pod could be put on the same node again, and wait there forever.
	until("the scheduler to avoid it", 2*time.Minute, func() bool {
		return strings.Contains(run("kubectl", "get", "node", third, "-o", "jsonpath={.spec.taints[*].key}"), "node.kubernetes.io/unreachable")
	})
	// Its pods would only move after five minutes. Calico can't take any rule until one of them runs again.
	run("kubectl", "delete", "pods", "-A", "--field-selector=spec.nodeName="+third, "--force", "--grace-period=0")
	run("kubectl", "wait", "--for=condition=Available", "deployments", "-A", "--all", "--timeout=4m")

	// Its own advice must work.
	ready := func(id string) Ready {
		t.Helper()
		l, err := c.ready(ctx)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(l, func(r Ready) bool { return r.ID == id })
		if i < 0 {
			t.Fatalf("nothing about %s in %+v", id, l)
		}
		return l[i]
	}
	r := ready("kyverno")
	if r.Kind != Gap || r.Next == nil || r.Next.Command == "" {
		t.Fatalf("one copy of Kyverno isn't enough: %+v", r)
	}
	t.Log(r.Next.Command)
	run("sh", "-c", r.Next.Command)
	if r = ready("kyverno"); r.Kind != Good {
		t.Fatalf("we did what it said, and it still isn't happy: %+v", r)
	}

	call := func(to string) string {
		return `while true; do if nc -z -w 2 ` + to + `; then echo ok; else echo lost; fi; sleep 0.5; done`
	}
	// Nobody can read from the stranger's settings where it goes, so nothing should allow it.
	kubectl(t, movingYAML+movingApp("back", "default", "", "trap exit TERM; nc -lk -p 7070 -e cat & wait")+movingApp("front", "default", "back:7070", call("back 7070"))+
		movingApp("stranger", "default", "", "x=ba; "+call("${x}ck 7070"))+movingApp("asker", "asker", "", call("kubernetes.default 443")), "apply", "-f", "-")
	defer kubectl(t, "", "delete", "namespace", "moving", "--wait=false")
	for _, a := range []string{"back", "front", "stranger", "asker"} {
		kubectl(t, "", "rollout", "status", "-n", "moving", "deployment/"+a, "--timeout=3m")
	}
	// heard counts what an app's pods said since a moment.
	heard := func(app string, since time.Time) (ok, lost int) {
		pods, err := c.kube.CoreV1().Pods("moving").List(ctx, metav1.ListOptions{LabelSelector: "app=" + app})
		if err != nil {
			t.Fatal(err)
		}
		from := metav1.NewTime(since)
		for _, p := range pods.Items {
			b, err := c.kube.CoreV1().Pods("moving").GetLogs(p.Name, &corev1.PodLogOptions{SinceTime: &from}).DoRaw(ctx)
			if err != nil { // its node is gone
				continue
			}
			ok += strings.Count(string(b), "ok\n")
			lost += strings.Count(string(b), "lost\n")
		}
		return ok, lost
	}

	ch := Choices{Profile: Production, Strictness: Enforce, Network: NetworkApp}
	turnOn := func() *Record {
		t.Helper()
		ws, err := c.Workloads(ctx)
		if err != nil {
			t.Fatal(err)
		}
		f, err := c.Facts(ctx, ws, ch)
		if err != nil {
			t.Fatal(err)
		}
		p, err := BuildPlan(ws, ch, f)
		if err != nil {
			t.Fatal(err)
		}
		_, rec, err := c.Apply(ctx, ch, p.Digest, func(e Event) {
			if e.Level != "info" {
				t.Log(e.Message)
			}
		})
		if err != nil {
			t.Fatal(err)
		}
		return rec
	}
	rec := turnOn()
	time.Sleep(5 * time.Second)
	closed := time.Now()

	moved := func(rec *Record) bool {
		v, err := c.review(ctx, rec, false)
		if err != nil {
			t.Fatal(err)
		}
		return slices.ContainsFunc(v.Notices, func(n Notice) bool { return n.id == "Kubernetes moved" })
	}
	if moved(rec) || ready("address").Kind != Gap {
		t.Errorf("nothing moved yet, but it can: %+v", ready("address"))
	}

	// 1. Kubernetes gets another address.
	run("docker", "start", third)
	until("the third control plane node", 3*time.Minute, func() bool { return at() == 3 })
	start := time.Now()
	time.Sleep(20 * time.Second)
	ok, lost := heard("asker", start)
	t.Logf("a control plane node joins: %d calls to Kubernetes work, %d are lost", ok, lost)
	if lost == 0 {
		t.Error("then there's no problem to solve, and the warning is wrong")
	}
	if !moved(rec) {
		t.Error("the check didn't notice that Kubernetes moved")
	}
	l, _ := c.kubernetesAt(ctx)
	for _, a := range l {
		if ip := netip.MustParseAddr(a.ip); a.port == 6443 {
			p, _ := ip.Prefix(16)
			ch.KubernetesRanges = []string{p.String()}
		}
	}
	rec = turnOn()
	if moved(rec) || ready("address").Kind != Good {
		t.Errorf("the range should settle it: %+v", ready("address"))
	}
	time.Sleep(3 * time.Second)

	during := func(name string, mostRefused int64, f func()) {
		t.Helper()
		x := &tries{}
		ctx, stop := context.WithCancel(ctx)
		start := time.Now()
		done := make(chan struct{})
		go func() { x.run(ctx, c); close(done) }()
		time.Sleep(3 * time.Second)
		f()
		time.Sleep(5 * time.Second)
		stop()
		<-done
		ok, lost := heard("front", start)
		asked, unasked := heard("asker", start)
		line := fmt.Sprintf("%s, for %s: %d of %d dangerous pods got in. %d of %d good ones were refused, for %.1f s at worst. Apps lost %d of %d calls, and %d of %d to Kubernetes",
			start.UTC().Format(time.TimeOnly)+", "+name, time.Since(start).Round(time.Second), x.badIn.Load(), x.bad.Load(), x.goodOut.Load(), x.good.Load(), float64(x.worst.Load())/1000, lost, ok+lost, unasked, asked+unasked)
		t.Log(line)
		if s := x.how.Load(); s != nil {
			t.Log("  such as: " + *s)
		}
		if x.badIn.Load() > 0 || x.bad.Load() < 10 {
			t.Errorf("%s: a dangerous pod got in, or nobody tried", name)
		}
		if x.goodOut.Load() > mostRefused {
			t.Errorf("%s: too many good pods were refused", name)
		}
		if ok == 0 {
			t.Errorf("%s: no app could call another one", name)
		}
	}

	// 2. An upgrade of a node, as every cloud does it: move its pods, replace it.
	during("a node is drained", 5, func() {
		run("kubectl", "drain", "diamondkube-worker", "--ignore-daemonsets", "--delete-emptydir-data", "--timeout=4m")
		run("docker", "restart", "diamondkube-worker")
		run("kubectl", "uncordon", "diamondkube-worker")
		run("kubectl", "wait", "--for=condition=Ready", "node/diamondkube-worker", "--timeout=2m")
	})
	// 3. A node dies without a word.
	during("a node dies", 1000, func() {
		run("docker", "kill", "diamondkube-worker2")
		time.Sleep(75 * time.Second)
		t.Log("the dead node starts at " + time.Now().UTC().Format(time.TimeOnly))
		run("docker", "start", "diamondkube-worker2")
		run("kubectl", "wait", "--for=condition=Ready", "node/diamondkube-worker2", "--timeout=2m")
	})
	// 4. An upgrade of Kyverno.
	space, _ := c.kyvernoNamespace(ctx)
	during("Kyverno restarts", 5, func() {
		run("kubectl", "rollout", "restart", "-n", space, "deployment/kyverno-admission-controller")
		run("kubectl", "rollout", "status", "-n", space, "deployment/kyverno-admission-controller", "--timeout=4m")
	})
	// 5. Kyverno crashes, and can't come back. Nothing may start then, and nothing dangerous either.
	const kyverno = "app.kubernetes.io/component=admission-controller"
	cordon := func(verb string) {
		for _, n := range strings.Fields(run("kubectl", "get", "nodes", "-o", "name")) {
			run("kubectl", verb, n)
		}
	}
	during("Kyverno crashes", 1000, func() {
		cordon("cordon")
		run("kubectl", "delete", "pods", "-n", space, "-l", kyverno, "--force", "--grace-period=0")
		time.Sleep(25 * time.Second)
		cordon("uncordon")
		run("kubectl", "rollout", "status", "-n", space, "deployment/kyverno-admission-controller", "--timeout=4m")
	})
	// 6. Someone switches Kyverno off. Then it takes away its own gate, so that the cluster stays usable.
	// Nobody can prevent that from here, but the check must say so at once.
	run("kubectl", "scale", "-n", space, "deployment/kyverno-admission-controller", "--replicas=0")
	run("kubectl", "wait", "--for=delete", "pod", "-n", space, "-l", kyverno, "--timeout=2m")
	if v, err := c.review(ctx, rec, false); err != nil || v.Count(Broken) == 0 {
		t.Errorf("Kyverno is off, and the check is happy: %v %+v", err, v)
	} else {
		t.Logf("Kyverno is switched off, and the check says: %s", v.Text("kind"))
	}
	run("kubectl", "scale", "-n", space, "deployment/kyverno-admission-controller", "--replicas=3")
	run("kubectl", "rollout", "status", "-n", space, "deployment/kyverno-admission-controller", "--timeout=4m")
	during("Kyverno is back", 5, func() { time.Sleep(10 * time.Second) })

	pods, err := c.kube.CoreV1().Pods("moving").List(ctx, metav1.ListOptions{LabelSelector: "app in (stranger, back)"})
	if err != nil {
		t.Fatal(err)
	}
	from := metav1.NewTime(closed)
	for _, p := range pods.Items {
		t.Logf("%s on %s, since %s", p.Name, p.Spec.NodeName, p.CreationTimestamp.UTC().Format(time.TimeOnly))
		for _, cs := range p.Status.ContainerStatuses {
			if cs.State.Running != nil {
				t.Logf("  runs since %s, restarted %d times", cs.State.Running.StartedAt.UTC().Format(time.TimeOnly), cs.RestartCount)
			}
		}
		b, _ := c.kube.CoreV1().Pods("moving").GetLogs(p.Name, &corev1.PodLogOptions{SinceTime: &from, Timestamps: true}).DoRaw(ctx)
		for _, l := range strings.Split(string(b), "\n") {
			if p.Labels["app"] == "stranger" && strings.HasSuffix(l, " ok") {
				t.Log("  got in at " + l)
			}
		}
	}
	if ok, lost := heard("stranger", closed); ok > 0 || lost < 20 {
		t.Errorf("the stranger got in %d times, and was kept out %d times", ok, lost)
	} else {
		t.Logf("the stranger was kept out %d times, and never got in", lost)
	}
	v, err := c.Review(ctx, rec)
	if err != nil || v.Count(Broken) > 0 {
		t.Errorf("after all that, the check says: %v\n%s", err, v.Text("kind"))
	}
}
