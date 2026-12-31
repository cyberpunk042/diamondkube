//go:build cluster

package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const publicLatest = "docker.io/library/busybox:latest"

// weakApps run as root, on a port below 1024, from "latest". Web stops if it can't write.
const weakApps = `{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "fix-me"}}
{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": "fix-me"}, "spec": {
  "selector": {"matchLabels": {"app": "web"}}, "template": {"metadata": {"labels": {"app": "web"}}, "spec": {"terminationGracePeriodSeconds": 0,
    "containers": [{"name": "web", "image": "docker.io/library/busybox:latest", "imagePullPolicy": "IfNotPresent",
      "command": ["sh", "-c", "set -e; mkdir -p /var/cache/web/pages; echo hello > /var/cache/web/pages/index.html; echo 1 > /tmp/web.pid; exec httpd -f -p 80 -h /var/cache/web/pages"],
      "readinessProbe": {"httpGet": {"path": "/", "port": 80}, "periodSeconds": 1}}]}}}}
{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "stuck", "namespace": "fix-me"}, "spec": {
  "selector": {"matchLabels": {"app": "stuck"}}, "template": {"metadata": {"labels": {"app": "stuck"}}, "spec": {"terminationGracePeriodSeconds": 0,
    "containers": [{"name": "stuck", "image": "docker.io/rancher/mirrored-library-busybox:1.38.0", "command": ["sh", "-c", "echo x > /etc/state; exec sleep 100000"],
      "securityContext": {"allowPrivilegeEscalation": false}}]}}}}`

// The fixed app must start and work while the rules are on.
func TestFixes(t *testing.T) {
	c, ctx := testCluster(t)
	apps, image := weakApps, os.Getenv("DIAMONDKUBE_TEST_LATEST") // for places that can't reach the public one
	if image != "" {
		apps = strings.ReplaceAll(apps, publicLatest, image)
	} else {
		image = publicLatest
	}
	kubectl(t, apps, "apply", "-f", "-")
	t.Cleanup(func() {
		if t.Failed() { // only the events say why a pod didn't start
			es, _ := c.kube.CoreV1().Events("fix-me").List(ctx, metav1.ListOptions{})
			for _, e := range es.Items {
				t.Logf("%s %s: %s", e.InvolvedObject.Name, e.Reason, e.Message)
			}
		}
		kubectl(t, "", "delete", "namespace", "fix-me")
	})
	kubectl(t, "", "rollout", "status", "-n", "fix-me", "deployment/web", "--timeout=45s")
	kubectl(t, "", "rollout", "status", "-n", "fix-me", "deployment/stuck", "--timeout=45s")

	ch := Choices{Profile: Production, Strictness: Enforce}
	fixes, err := c.Fixes(ctx, ch, nil)
	if err != nil {
		t.Fatal(err)
	}
	find := func(name string) Fix {
		for _, x := range fixes {
			if x.Namespace == "fix-me" && x.Name == name {
				return x
			}
		}
		t.Fatal("no fix for " + name)
		return Fix{}
	}
	web, stuck := find("web"), find("stuck")
	for _, ch := range append(web.Changes, stuck.Changes...) {
		t.Logf("%s %s: %s", ch.Level, ch.Rule, ch.Text)
	}
	t.Logf("\n%s\n%s", web.Patch, stuck.Patch)
	if len(web.Left) > 0 || web.Accepted != "yes" {
		t.Errorf("web isn't solved: %v %s %s", web.Left, web.Accepted, web.Problem)
	}
	for _, s := range []string{"mountPath: /var/cache/web", "mountPath: /tmp", strings.TrimSuffix(image, ":latest") + "@sha256:", "ip_unprivileged_port_start"} {
		if !strings.Contains(web.Patch, s) {
			t.Errorf("the patch for web has no %s", s)
		}
	}
	nodes, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	old := ownUsers(nodes.Items)
	if want := map[bool]string{true: "read-only-files", false: "no-root read-only-files"}[old == ""]; strings.Join(stuck.Left, " ") != want || (stuck.Patch == "") != (old != "") {
		t.Errorf("it writes in /etc, so it can't be an ordinary user: %v, want %s", stuck.Left, want)
	}

	dir := t.TempDir()
	files, err := SaveFixes(dir, fixes)
	if err != nil {
		t.Fatal(err)
	}
	apply(t, c, ctx, ch)
	kubectl(t, "", "patch", "-n", "fix-me", "deployment", "web", "--patch-file", filepath.Join(dir, files[web.File]))
	kubectl(t, "", "rollout", "status", "-n", "fix-me", "deployment/web", "--timeout=45s")
	if old != "" {
		t.Logf("not tried: users of its own, because %s", old)
	} else {
		// It writes in its image's folders, so that rule stays off here. Inside it's still root, and on the node it isn't.
		apply(t, c, ctx, Choices{Profile: Production, Strictness: Enforce, Exceptions: []Exception{{Namespace: "fix-me", Account: "default",
			Images: []string{"docker.io/rancher/mirrored-library-busybox"}, Rules: []string{"read-only-files"}, Why: "It writes in /etc"}}})
		kubectl(t, "", "patch", "-n", "fix-me", "deployment", "stuck", "--patch-file", filepath.Join(dir, files[stuck.File]))
		kubectl(t, "", "rollout", "status", "-n", "fix-me", "deployment/stuck", "--timeout=60s")
		pods, err := c.kube.CoreV1().Pods("fix-me").List(ctx, metav1.ListOptions{LabelSelector: "app=stuck"})
		if err != nil {
			t.Fatal(err)
		}
		for i, p := range pods.Items {
			if p.Spec.HostUsers == nil {
				continue // the old one, on its way out
			}
			id := c.execIn(ctx, &pods.Items[i], "stuck", time.Minute, "id", "-u")
			users := c.execIn(ctx, &pods.Items[i], "stuck", time.Minute, "cat", "/proc/self/uid_map")
			f := strings.Fields(users.out)
			if strings.TrimSpace(id.out) != "0" || len(f) != 3 || f[0] != "0" || f[1] == "0" {
				t.Fatalf("it should be root inside and nobody on the node: %+v %+v", id, users)
			}
			t.Logf("root inside is user %s on the node", f[1])
		}
	}
	if fixes, err = c.Fixes(ctx, ch, nil); err != nil {
		t.Fatal(err)
	}
	for _, x := range fixes {
		if x.Namespace == "fix-me" && x.Name == "web" {
			t.Errorf("there's still something to fix: %+v", x)
		}
	}
}
