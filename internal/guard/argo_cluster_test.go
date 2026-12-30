//go:build cluster

package guard

import (
	"context"
	"net"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

const helloApp = `
apiVersion: v1
kind: Namespace
metadata: {name: hello}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: hello, namespace: hello, annotations: {edition: "EDITION"}}
spec:
  selector: {matchLabels: {app: hello}}
  template:
    metadata: {labels: {app: hello}}
    spec:
      terminationGracePeriodSeconds: 0
      containers: [{name: hello, image: "docker.io/rancher/mirrored-library-busybox:1.38.0", command: [sleep, "100000"]}]
`

// The real Argo CD, installed by demo/argo.sh, and a real Git server outside the cluster. Argo CD gets
// closed and must keep deploying. Then it keeps our own rules in the cluster, from an exported folder.
func TestArgoOnTheCluster(t *testing.T) {
	host := os.Getenv("DIAMONDKUBE_TEST_HOST") // this computer's address, as the cluster sees it
	if host == "" {
		t.Skip("needs demo/argo.sh")
	}
	c, ctx := testCluster(t)

	repo := t.TempDir()
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=test", "-c", "user.email=test@example.invalid"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	commit := func(message string) { t.Helper(); git("add", "-A"); git("commit", "-q", "-m", message) }
	edition := func(e string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(repo, "hello"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "hello", "app.yaml"), []byte(strings.Replace(helloApp, "EDITION", e, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		commit("edition " + e)
	}
	git("init", "-q", "-b", "main")
	edition("one")
	bin, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: &cgi.Handler{Path: bin, Args: []string{"http-backend"},
		Env: []string{"GIT_PROJECT_ROOT=" + repo, "GIT_HTTP_EXPORT_ALL=1", "HOME=" + os.Getenv("HOME")}}}
	go func() { _ = server.Serve(l) }()
	t.Cleanup(func() { _ = server.Close() })
	_, port, _ := net.SplitHostPort(l.Addr().String())
	address := "http://" + net.JoinHostPort(host, port) + "/.git"
	git("remote", "add", "origin", address)

	get := func(args ...string) string {
		out, err := exec.Command("kubectl", append([]string{"--kubeconfig", os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG")}, args...)...).CombinedOutput()
		if err != nil {
			return "failed: " + string(out)
		}
		return string(out)
	}
	wait := func(what, want string, args ...string) {
		t.Helper()
		got := ""
		for range 60 {
			if got = get(args...); got == want {
				t.Log("ok: " + what)
				return
			}
			time.Sleep(2 * time.Second)
		}
		t.Fatalf("%s: got %q, want %q\n%s", what, got, want, get("get", "applications", "-n", "argocd", "-o", "yaml"))
	}
	const state = "jsonpath={.status.sync.status} {.status.operationState.phase}"
	app := argoApplication("argocd", gitPlace{address, "hello"})
	app["metadata"].(map[string]any)["name"] = "hello"
	kubectl(t, asYAML(t, app), "apply", "-f", "-")
	t.Cleanup(func() {
		kubectl(t, "", "delete", "applications", "--all", "-n", "argocd")
		kubectl(t, "", "delete", "namespace", "hello", "--ignore-not-found")
	})
	wait("before, Argo CD deploys an app", "Synced Succeeded", "get", "application", "hello", "-n", "argocd", "-o", state)
	kubectl(t, "", "rollout", "status", "-n", "hello", "deployment/hello", "--timeout=90s")

	// A stranger next to Argo CD, whose own rules already keep it away from Redis. And one in a namespace
	// that stays open, to see who can get in.
	const image = "--image=docker.io/rancher/mirrored-library-busybox:1.38.0"
	kubectl(t, "", "run", "stranger", "-n", "argocd", image, "--restart=Never", "--command", "--", "nc", "-lk", "-p", "9000", "-e", "true")
	kubectl(t, "", "run", "outsider", "-n", "kyverno", image, "--restart=Never", "--command", "--", "sleep", "10000")
	t.Cleanup(func() {
		kubectl(t, "", "delete", "pod", "stranger", "-n", "argocd", "--now")
		kubectl(t, "", "delete", "pod", "outsider", "-n", "kyverno", "--now")
	})
	kubectl(t, "", "wait", "-n", "argocd", "pod/stranger", "--for=condition=Ready", "--timeout=60s")
	kubectl(t, "", "wait", "-n", "kyverno", "pod/outsider", "--for=condition=Ready", "--timeout=60s")
	stranger := get("get", "pod", "stranger", "-n", "argocd", "-o", "jsonpath={.status.podIP}")
	reaches := func(ns, pod, to, port string) bool {
		t.Helper()
		out := strings.TrimSpace(get("exec", "-n", ns, pod, "--", "sh", "-c", "nc -z -w 3 "+to+" "+port+" && echo yes || echo no"))
		if out != "yes" && out != "no" {
			t.Fatal(out)
		}
		return out == "yes"
	}
	eventually(t, "before, everyone gets in", func() (bool, string) { return reaches("kyverno", "outsider", stranger, "9000"), "no answer" })
	if reaches("argocd", "stranger", "argocd-redis", "6379") {
		t.Fatal("Argo CD's own rule should keep others away from Redis")
	}

	ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkDeny, Runtime: "Off"}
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
	for _, n := range p.Network {
		t.Logf("%s %v: deny %v %s, separate %v %s, exits %v, open %v", n.Namespace, n.Tools, n.Deny, n.DenyWhy, n.Separate, n.SeparateWhy, n.Exits, n.Open)
		if !n.Deny || !n.Separate {
			t.Errorf("%s stays open", n.Namespace)
		}
	}
	_, r, err := c.Apply(ctx, ch, p.Digest, func(e Event) { t.Log(e.Message) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Restore(context.Background(), nil); err != nil {
			t.Error(err)
		}
	})

	// Every part starts again behind the rules, and a new commit must still arrive.
	kubectl(t, "", "rollout", "restart", "-n", "argocd", "deployment,statefulset")
	for _, x := range strings.Fields(get("get", "deployments,statefulsets", "-n", "argocd", "-o", "name")) {
		kubectl(t, "", "rollout", "status", "-n", "argocd", x, "--timeout=3m")
	}
	edition("two")
	kubectl(t, "", "annotate", "application", "hello", "-n", "argocd", "argocd.argoproj.io/refresh=hard", "--overwrite")
	wait("closed, it still deploys a new commit", "two", "get", "deployment", "hello", "-n", "hello", "-o", "jsonpath={.metadata.annotations.edition}")

	if reaches("kyverno", "outsider", stranger, "9000") {
		t.Error("another namespace still gets in")
	}
	// Ours must not have loosened Argo CD's own rule for Redis.
	if !reaches("argocd", "stranger", "argocd-server", "80") {
		t.Error("the stranger can't reach its neighbours, so the next check proves nothing")
	}
	if reaches("argocd", "stranger", "argocd-redis", "6379") {
		t.Error("a stranger in Argo CD's namespace can use its Redis now")
	}

	// Now Argo CD keeps our rules too.
	healthy := func(when string) {
		t.Helper()
		v, err := c.Review(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		if v.Count(Broken) > 0 || v.Count(Unsure) > 0 {
			t.Errorf("%s: %s", when, v.Text("test"))
		}
	}
	healthy("before Argo CD has them")
	dir := filepath.Join(repo, "clusters", "test")
	if _, err := c.Export(ctx, r, dir, "none", true); err != nil {
		t.Fatal(err)
	}
	commit("protection")
	b, err := os.ReadFile(filepath.Join(dir, argoFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s", b)
	kubectl(t, string(b), "apply", "-f", "-")
	wait("Argo CD has our rules", "Synced Succeeded", "get", "application", "diamondkube", "-n", "argocd", "-o", state)
	healthy("with Argo CD")

	old, err := c.kube.NetworkingV1().NetworkPolicies("hello").Get(ctx, denyPolicy, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	kubectl(t, "", "delete", "networkpolicy", denyPolicy, "-n", "hello")
	kubectl(t, "", "patch", "validatingpolicies.policies.kyverno.io", policyPrefix+"no-root", "--type=merge", "-p", `{"spec":{"validations":[{"expression":"true"}]}}`)
	back := false
	for range 45 {
		x, err := c.kube.NetworkingV1().NetworkPolicies("hello").Get(ctx, denyPolicy, metav1.GetOptions{})
		if back = err == nil && x.UID != old.UID; back {
			break
		}
		time.Sleep(2 * time.Second)
	}
	if !back {
		t.Error("the rule that someone deleted didn't come back")
	}
	wait("it repaired both", "Synced Succeeded", "get", "application", "diamondkube", "-n", "argocd", "-o", state)
	time.Sleep(20 * time.Second) // it must also stay that way, or the two would be fighting
	if got := get("get", "application", "diamondkube", "-n", "argocd", "-o", state); got != "Synced Succeeded" {
		t.Errorf("Argo CD keeps finding differences: %s", got)
	}
	healthy("after the repair")
}

func asYAML(t *testing.T, o any) string {
	t.Helper()
	b, err := yaml.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
