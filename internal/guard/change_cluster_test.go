//go:build cluster

package guard

import (
	"os"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Changing the setup of a closed cluster must not open it, not even while the rules arrive. And who may
// connect before and after must stay connected.
func TestChangesStayClosed(t *testing.T) {
	t.Run("network", func(t *testing.T) {
		changesStayClosed(t, "", Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkApp}, func(ch *Choices) {
			// This changes the rule of the app that calls, and what may reach Kubernetes.
			ch.KubernetesRanges = []string{"198.51.100.0/24"}
			ch.Sites = map[string][]string{"moving/deployment/front": {"203.0.113.7"}}
		})
	})
	t.Run("calls", func(t *testing.T) {
		if os.Getenv("DIAMONDKUBE_TEST_ISTIO") != "ambient" {
			t.Skip("set DIAMONDKUBE_TEST_ISTIO=ambient on a cluster with Istio in that mode")
		}
		changesStayClosed(t, "istio.io/dataplane-mode=ambient", Choices{Profile: Production, Strictness: AuditOnly, Mesh: MeshLimit}, func(ch *Choices) {
			ch.Links = []Link{{From: "default", To: "moving/deployment/back", Port: 7070}}
		})
	})
}

func changesStayClosed(t *testing.T, label string, ch Choices, change func(*Choices)) {
	c, ctx := testCluster(t)
	call := func(to string) string {
		return `while true; do if echo hi | nc -w 1 ` + to + ` | grep -q hi; then echo ok; else echo lost; fi; sleep 0.1; done`
	}
	// Without rules for each app, those in the same namespace may call each other. Then the stranger lives elsewhere.
	strange := "moving"
	if ch.Network != NetworkApp {
		strange = "moving-too"
	}
	// Nobody can read from the stranger's settings where it goes, so nothing should allow it.
	yaml := strings.ReplaceAll(movingYAML+movingApp("back", "default", "", "trap exit TERM; nc -lk -p 7070 -e cat & wait")+
		movingApp("front", "asker", "back:7070", call("back 7070"))+strings.ReplaceAll(movingApp("stranger", "default", "", "x=ba; "+call("${x}ck.moving 7070")), "namespace: moving", "namespace: "+strange), "replicas: 3", "replicas: 1")
	if label != "" {
		key, value, _ := strings.Cut(label, "=")
		yaml = strings.Replace(yaml, "metadata: {name: moving}", "metadata: {name: moving, labels: {"+key+": "+value+"}}", 1)
		yaml = "apiVersion: v1\nkind: Namespace\nmetadata: {name: moving-too, labels: {" + key + ": " + value + "}}\n---\n" + strings.TrimPrefix(yaml, "\n")
		defer kubectl(t, "", "delete", "namespace", "moving-too", "--timeout=60s")
	}
	kubectl(t, yaml, "apply", "-f", "-")
	defer kubectl(t, "", "delete", "namespace", "moving", "--timeout=60s")
	home := map[string]string{"back": "moving", "front": "moving", "stranger": strange}
	for a, ns := range home {
		kubectl(t, "", "rollout", "status", "-n", ns, "deployment/"+a, "--timeout=3m")
	}
	heard := func(app string, since time.Time) (ok, lost int) {
		pods, err := c.kube.CoreV1().Pods(home[app]).List(ctx, metav1.ListOptions{LabelSelector: "app=" + app})
		if err != nil || len(pods.Items) != 1 {
			t.Fatalf("%d pods, %v", len(pods.Items), err)
		}
		from := metav1.NewTime(since)
		b, err := c.kube.CoreV1().Pods(home[app]).GetLogs(pods.Items[0].Name, &corev1.PodLogOptions{SinceTime: &from}).DoRaw(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Count(string(b), "ok\n"), strings.Count(string(b), "lost\n")
	}
	for start := time.Now(); ; time.Sleep(time.Second) {
		if ok, _ := heard("stranger", start); ok > 0 {
			break
		}
		if time.Since(start) > 30*time.Second {
			t.Fatal("the stranger must get in before we close anything, or this proves nothing")
		}
	}

	during := func(name string, f func()) {
		t.Helper()
		time.Sleep(3 * time.Second)
		start := time.Now()
		f()
		time.Sleep(3 * time.Second)
		in, out := heard("stranger", start)
		ok, lost := heard("front", start)
		t.Logf("%s: the stranger got in %d times and was kept out %d times. The app that may connect lost %d of %d calls", name, in, out, lost, ok+lost)
		if in > 0 || out == 0 {
			t.Errorf("%s: that opened the door", name)
		}
		if ok == 0 || lost > 0 {
			t.Errorf("%s: that cut an app off", name)
		}
	}
	apply(t, c, ctx, ch)
	var before Snapshot
	during("another setup", func() {
		change(&ch)
		_, _, before = apply(t, c, ctx, ch)
	})
	during("undo", func() {
		if err := c.Restore(ctx, before); err != nil {
			t.Fatal(err)
		}
	})
	l, err := c.managed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range l {
		if isTemporary(o.GetName()) {
			t.Errorf("%s was left behind", key(o))
		}
	}
}
