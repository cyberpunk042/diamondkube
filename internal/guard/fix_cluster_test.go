//go:build cluster

package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const publicLatest = "public.ecr.aws/docker/library/busybox:latest"

// weakApps run as root, on a port below 1024, from "latest". Web stops if it can't write.
const weakApps = `{"apiVersion": "v1", "kind": "List", "items": [
{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "fix-me"}},
{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web", "namespace": "fix-me"}, "spec": {
  "selector": {"matchLabels": {"app": "web"}}, "template": {"metadata": {"labels": {"app": "web"}}, "spec": {"terminationGracePeriodSeconds": 0,
    "containers": [{"name": "web", "image": "public.ecr.aws/docker/library/busybox:latest", "imagePullPolicy": "IfNotPresent",
      "command": ["sh", "-c", "set -e; mkdir -p /var/cache/web/pages; echo hello > /var/cache/web/pages/index.html; echo 1 > /tmp/web.pid; exec httpd -f -p 80 -h /var/cache/web/pages"],
      "readinessProbe": {"httpGet": {"path": "/", "port": 80}, "periodSeconds": 1}}]}}}},
{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "stuck", "namespace": "fix-me"}, "spec": {
  "selector": {"matchLabels": {"app": "stuck"}}, "template": {"metadata": {"labels": {"app": "stuck"}}, "spec": {"terminationGracePeriodSeconds": 0,
    "containers": [{"name": "stuck", "image": "docker.io/rancher/mirrored-library-busybox:1.38.0", "command": ["sh", "-c", "echo x > /etc/state; exec sleep 100000"],
      "securityContext": {"allowPrivilegeEscalation": false}}]}}}}]}`

// The fixed app must start and work while the rules are on.
func TestFixes(t *testing.T) {
	c, ctx := testCluster(t)
	apps, image := weakApps, os.Getenv("IRONKUBE_TEST_LATEST") // for places that can't reach the public one
	if image != "" {
		apps = strings.ReplaceAll(apps, publicLatest, image)
	} else {
		image = publicLatest
	}
	kubectl(t, apps, "apply", "-f", "-")
	t.Cleanup(func() { kubectl(t, "", "delete", "namespace", "fix-me") })
	kubectl(t, "", "rollout", "status", "-n", "fix-me", "deployment/web", "--timeout=45s")
	kubectl(t, "", "rollout", "status", "-n", "fix-me", "deployment/stuck", "--timeout=45s")

	ch := Choices{Profile: Production, Strictness: Enforce}
	fixes, err := c.Fixes(ctx, ch)
	if err != nil {
		t.Fatal(err)
	}
	find := func(name string) Fix {
		for _, x := range fixes {
			if x.Name == name {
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
	if strings.Join(stuck.Left, " ") != "no-root read-only-files" || stuck.Patch != "" {
		t.Errorf("it writes in /etc, so this needs a person: %v", stuck.Left)
	}

	dir := t.TempDir()
	files, err := SaveFixes(dir, fixes)
	if err != nil {
		t.Fatal(err)
	}
	apply(t, c, ctx, ch)
	kubectl(t, "", "patch", "-n", "fix-me", "deployment", "web", "--patch-file", filepath.Join(dir, files[web.File]))
	kubectl(t, "", "rollout", "status", "-n", "fix-me", "deployment/web", "--timeout=45s")
	if fixes, err = c.Fixes(ctx, ch); err != nil {
		t.Fatal(err)
	}
	for _, x := range fixes {
		if x.Name == "web" {
			t.Errorf("there's still something to fix: %+v", x)
		}
	}
}
