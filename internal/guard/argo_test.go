package guard

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/yaml"
)

// As Argo CD publishes it.
const argoRedis = `
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  labels: {app.kubernetes.io/component: redis, app.kubernetes.io/name: argocd-redis, app.kubernetes.io/part-of: argocd}
  name: argocd-redis-network-policy
  namespace: argocd
spec:
  ingress:
  - from:
    - podSelector: {matchLabels: {app.kubernetes.io/name: argocd-server}}
    - podSelector: {matchLabels: {app.kubernetes.io/name: argocd-repo-server}}
    - podSelector: {matchLabels: {app.kubernetes.io/name: argocd-application-controller}}
    ports: [{port: 6379, protocol: TCP}]
  podSelector: {matchLabels: {app.kubernetes.io/name: argocd-redis}}
  policyTypes: [Ingress]
`

func TestArgoBringsItsOwnRules(t *testing.T) {
	if got := argoPart(object(t, argoRedis)); got != "argocd-redis" {
		t.Errorf("got %q", got)
	}
	for name, change := range map[string][2]string{
		"someone else's":        {"app.kubernetes.io/part-of: argocd", "app.kubernetes.io/part-of: shop"},
		"also about going out":  {"[Ingress]", "[Ingress, Egress]"},
		"about the whole space": {"podSelector: {matchLabels: {app.kubernetes.io/name: argocd-redis}}", "podSelector: {}"},
		"another name":          {"argocd-redis-network-policy", "loose"},
		"Cilium's":              {"networking.k8s.io/v1", "cilium.io/v2"},
	} {
		text := strings.Replace(argoRedis, change[0], change[1], 1)
		if text == argoRedis {
			t.Fatalf("%s: nothing changed", name)
		}
		if got := argoPart(object(t, text)); got != "" {
			t.Errorf("%s: it counts as Argo CD's own rule for %s", name, got)
		}
	}
}

// Its strict rules must stay the only ones that let anyone in to its parts. Rules add up, so one for
// the whole namespace would let every part of it use Redis.
func TestArgoIsClosedAroundItsOwnRules(t *testing.T) {
	ws := []Workload{toolApp("argocd", "argocd-server", "quay.io/argoproj/argocd:v3.6.7"), toolApp("argocd", "argocd-redis", "public.ecr.aws/docker/library/redis:8.10.1-alpine")}
	n := denyNetwork()
	n.services["argocd/argocd-redis"] = service("argocd", "argocd-redis", corev1.ServicePort{Port: 6379, Protocol: "TCP", TargetPort: intstr.FromInt32(6379)})
	n.spaces = nil
	n.findTools(ws)
	n.guarded["argocd"] = map[string][]string{partName: {"argocd-redis", "argocd-repo-server", "argocd-redis"}}
	spaces, ps := networkFor(ws, Choices{Network: NetworkDeny}, n)
	if len(spaces) != 1 || !spaces[0].Deny || !spaces[0].Separate {
		t.Fatalf("it stays open: %+v", spaces)
	}
	found := false
	for _, p := range ps {
		if p.GetName() == separatePolicy {
			found = true
			b, _ := yaml.Marshal(p.Object["spec"])
			if s := string(b); !strings.Contains(s, "operator: NotIn") || strings.Count(s, "- argocd-re") != 2 {
				t.Errorf("Redis is open to the whole namespace:\n%s", s)
			}
		}
	}
	if !found {
		t.Error("the rest has no rule")
	}
}

func TestRepositoryOf(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("needs git")
	}
	ctx, dir := context.Background(), t.TempDir()
	if r := repositoryOf(ctx, filepath.Join(dir, "infra")); r.address != noRepo || r.folder != "." {
		t.Errorf("without Git: %+v", r)
	}
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
	}
	git("init", "-q")
	if r := repositoryOf(ctx, dir); r.address != noRepo {
		t.Errorf("without an address: %+v", r)
	}
	git("remote", "add", "origin", "https://me:hunter2@git.example.com/me/infra.git")
	if r := repositoryOf(ctx, filepath.Join(dir, "clusters", "home")); r.address != "https://git.example.com/me/infra.git" || r.folder != "clusters/home" {
		t.Errorf("got %+v", r)
	}
	if err := os.MkdirAll(filepath.Join(dir, "clusters", "home"), 0o755); err != nil {
		t.Fatal(err)
	}
	if r := repositoryOf(ctx, filepath.Join(dir, "clusters", "home")); r.folder != "clusters/home" {
		t.Errorf("the folder exists: %+v", r)
	}
	if r := repositoryOf(ctx, dir); r.folder != "." {
		t.Errorf("the top: %+v", r)
	}
	git("remote", "set-url", "origin", "git@github.com:me/infra.git")
	if r := repositoryOf(ctx, dir); r.address != "git@github.com:me/infra.git" {
		t.Errorf("SSH: %+v", r)
	}
	git("remote", "set-url", "origin", "/home/me/secret-place") // Argo CD can't read a folder on your computer
	if r := repositoryOf(ctx, dir); r.address != noRepo {
		t.Errorf("a local folder: %+v", r)
	}
	git("remote", "set-url", "origin", "ssh://me:hunter2@git.example.com/me/infra.git")
	if r := repositoryOf(ctx, dir); r.address != "ssh://git.example.com/me/infra.git" {
		t.Errorf("SSH with a password: %+v", r)
	}
}

func TestExportForArgo(t *testing.T) {
	r := exportRecord()
	r.Policies[0]["metadata"].(map[string]any)["name"] = denyPolicy
	before, _ := yaml.Marshal(r.Policies)
	files, err := exportFiles(r, "", nil, nil, argoApplication("argocd", gitPlace{"https://git.example.com/me/infra.git", "home"}))
	if err != nil {
		t.Fatal(err)
	}
	if after, _ := yaml.Marshal(r.Policies); string(after) != string(before) {
		t.Error("the saved setup itself changed")
	}
	waves := 0
	for p, text := range files {
		if strings.Contains(text, argoWave) {
			waves++
			if !strings.Contains(p, denyPolicy) {
				t.Errorf("%s isn't a rule that closes", p)
			}
		}
	}
	if waves != 1 {
		t.Errorf("%d files come last", waves)
	}
	if strings.Contains(files["kustomization.yaml"], "argocd") {
		t.Error("Argo CD would manage its own application")
	}
	app := object(t, files[argoFile])
	if app.GetNamespace() != "argocd" || app.GetKind() != "Application" {
		t.Errorf("%s", files[argoFile])
	}
	if s := files["README.md"]; !strings.Contains(s, "kubectl apply -f "+argoFile) || strings.Contains(s, "First put your") {
		t.Errorf("%s", s)
	}
	files, _ = exportFiles(r, "", nil, nil, argoApplication("argocd", gitPlace{noRepo, "."}))
	if !strings.Contains(files["README.md"], "First put your repository's address") {
		t.Error("nobody says that the address is missing")
	}
	files, _ = exportFiles(r, "", nil, nil, nil)
	if _, there := files[argoFile]; there || strings.Contains(strings.Join([]string{files["README.md"], files["policies/network/shop/"+denyPolicy+".yaml"]}, ""), "argocd") {
		t.Error("there's no Argo CD in this cluster")
	}
}
