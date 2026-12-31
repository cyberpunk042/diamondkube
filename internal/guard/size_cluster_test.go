//go:build cluster

package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// TestSize measures a large cluster, such as demo/size.sh makes. It also closes all of it, and opens it again.
func TestSize(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_SIZE") == "" {
		t.Skip("set DIAMONDKUBE_TEST_SIZE to measure a large cluster")
	}
	c, ctx := testCluster(t)
	var ws []Workload
	ch := Choices{Profile: "Production", Strictness: AuditOnly, Runtime: "Block", Network: NetworkApp}
	var p *Plan
	var r *Record
	var kept []byte
	on := ch
	on.Strictness, on.Runtime = Enforce, RuntimeOff
	plan := func(ctx context.Context, ch Choices) (*Plan, error) {
		f, err := c.Facts(ctx, ws, ch)
		if err != nil {
			return nil, err
		}
		return BuildPlan(ws, ch, f)
	}
	turnOn := func(ctx context.Context) (_ any, err error) {
		if p, err = plan(ctx, on); err == nil {
			_, r, err = c.Apply(ctx, on, p.Digest, func(e Event) {
				if e.Level != "info" {
					t.Log(e.Message)
				}
			})
		}
		return nil, err
	}
	pods := func(ctx context.Context) (any, error) {
		var took []time.Duration
		for i := range 40 {
			start := time.Now()
			o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": fmt.Sprintf("size-%d", i), "namespace": ws[0].Namespace}, "spec": compliantPod()}}
			if _, err := c.dyn.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(ws[0].Namespace).Create(ctx, o, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}}); err != nil {
				return nil, err
			}
			took = append(took, time.Since(start))
		}
		slices.Sort(took)
		t.Logf("starting a pod takes %s, and %s at worst", took[len(took)/2].Round(time.Millisecond), took[len(took)-1].Round(time.Millisecond))
		if took[len(took)/2] > 500*time.Millisecond {
			t.Error("that's too slow")
		}
		return nil, nil
	}
	// A large cluster needs more than Kyverno's usual memory. Our own advice must be enough.
	if l, err := c.ready(ctx); err != nil {
		t.Fatal(err)
	} else if i := slices.IndexFunc(l, func(r Ready) bool { return r.ID == "memory" }); i >= 0 && l[i].Kind == Gap {
		t.Log(l[i].Next.Command)
		if b, err := exec.Command("sh", "-c", l[i].Next.Command).CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
	}
	// used shows how much memory the parts of Kyverno take.
	used := func() {
		nodes, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{LabelSelector: "type!=kwok"})
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range nodes.Items {
			b, err := c.kube.CoreV1().RESTClient().Get().AbsPath("/api/v1/nodes", n.Name, "proxy/stats/summary").DoRaw(ctx)
			if err != nil {
				t.Log(err)
				continue
			}
			var s struct {
				Pods []struct {
					PodRef struct{ Name, Namespace string }
					Memory struct{ WorkingSetBytes int }
				}
			}
			if err := json.Unmarshal(b, &s); err != nil {
				t.Fatal(err)
			}
			for _, p := range s.Pods {
				if p.PodRef.Namespace == "kyverno" {
					t.Logf("  %s uses %d MB", p.PodRef.Name, p.Memory.WorkingSetBytes>>20)
				}
			}
		}
	}
	dir := t.TempDir()
	if b, err := exec.Command("go", "build", "-o", dir+"/diamondkube", "../..").CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	for _, x := range []struct {
		name  string
		limit time.Duration
		mb    int
		run   func(context.Context) (any, error)
	}{
		{"read the apps", 5 * time.Second, 0, func(ctx context.Context) (v any, err error) { ws, err = c.Workloads(ctx); return nil, err }},
		{"home screen: overview", 10 * time.Second, 1, func(ctx context.Context) (any, error) { return c.Scan(ctx) }},
		{"home screen: diamond", 15 * time.Second, 1, func(ctx context.Context) (any, error) { return c.Diamond(ctx, false) }},
		{"who can reach what", 15 * time.Second, 8, func(ctx context.Context) (any, error) { return c.Reaches(ctx) }},
		{"how an attack would go on", 25 * time.Second, 1, func(ctx context.Context) (any, error) { return c.Paths(ctx, "") }},
		{"permissions", 15 * time.Second, 8, func(ctx context.Context) (any, error) { return c.Rights(ctx) }},
		{"preview, app by app", 20 * time.Second, 8, func(ctx context.Context) (any, error) { return plan(ctx, ch) }},
		{"a pod, before", time.Minute, 0, pods},
		{"close everything", 5 * time.Minute, 0, turnOn},
		{"a pod, after", time.Minute, 0, pods},
		{"close it again", 2 * time.Minute, 0, turnOn},
		{"keep the setup", 20 * time.Second, 1, func(context.Context) (any, error) {
			m, err := setupMap(r)
			if err != nil {
				return nil, err
			}
			kept, err = r.Bytes()
			return m.Object, err
		}},
		{"read the setup", 30 * time.Second, 0, func(context.Context) (_ any, err error) { r, err = ParseRecord(kept); return nil, err }},
		{"check it all", 30 * time.Second, 1, func(ctx context.Context) (any, error) {
			v, err := c.Review(ctx, r)
			if err == nil && v.Count(Broken) > 0 {
				t.Errorf("the check isn't happy: %+v", v.Notices[0])
			}
			return v, err
		}},
		{"the watcher's quick look", 10 * time.Second, 1, func(ctx context.Context) (any, error) { return c.review(ctx, r, false) }},
		{"the watcher's memory", time.Minute, 0, func(ctx context.Context) (any, error) {
			// The check does the same as the watcher, which gets 512 MB in the cluster.
			if err := os.WriteFile(dir+"/setup.yaml", kept, 0o600); err != nil {
				return nil, err
			}
			cmd := exec.CommandContext(ctx, dir+"/diamondkube", "check", "-kubeconfig", os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG"), "-file", dir+"/setup.yaml")
			cmd.Env = append(os.Environ(), "GOMEMLIMIT=400MiB") // like in watcher.yaml
			var out bytes.Buffer
			cmd.Stdout, cmd.Stderr = &out, &out
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			// Linux counts this test's own memory for a program that it starts, except here.
			most, done := 0, make(chan struct{})
			go func() {
				defer close(done)
				for {
					b, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", cmd.Process.Pid))
					_, x, ok := strings.Cut(string(b), "VmHWM:")
					if err != nil || !ok {
						return
					}
					kb, _ := strconv.Atoi(strings.Fields(x)[0])
					most = max(most, kb>>10)
					time.Sleep(20 * time.Millisecond)
				}
			}()
			err := cmd.Wait()
			<-done
			t.Logf("  %d MB at most, %v", most, err)
			if most < 50 || most > 420 || cmd.ProcessState.ExitCode() != 0 {
				t.Errorf("that's too close to the limit, or it failed: %.2000s", out.String())
			}
			return nil, nil
		}},
		{"open it again", 3 * time.Minute, 0, func(ctx context.Context) (any, error) { return nil, c.Restore(ctx, nil) }},
	} {
		start := time.Now()
		v, err := x.run(ctx)
		took := time.Since(start)
		if err != nil {
			t.Fatalf("%s: %v", x.name, err)
		}
		b, _ := json.Marshal(v)
		t.Logf("%-24s %6.1f s %8.2f MB", x.name, took.Seconds(), float64(len(b))/1e6)
		if x.name == "a pod, before" || strings.HasPrefix(x.name, "close") {
			used()
		}
		if took > x.limit || len(b) > x.mb*1e6+100 {
			t.Errorf("%s: more than %s or %d MB", x.name, x.limit, x.mb)
		}
	}
	t.Logf("%d apps, %d policies, %.1f MB of setup", len(ws), len(r.Policies), float64(len(kept))/1e6)
}
