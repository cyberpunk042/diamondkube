//go:build cluster

package guard

import (
	"cmp"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A cluster that was upgraded with old policies in it, see demo/old-policies.sh. Nothing runs them, until the
// new ones take their place. Then they refuse the same, also in Deployments and in running pods.
func TestRetiredOnTheCluster(t *testing.T) {
	c, ctx := testCluster(t)
	r, err := c.Retired(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if r.Policies == 0 {
		t.Skip("no old policies here, see demo/old-policies.sh")
	}
	if !r.Dead || r.Policies != 3 || r.Blocking != 2 || len(r.Rules) != 4 {
		t.Fatalf("%+v", r)
	}
	// Who says yes or no is the cluster. Nothing is kept, because these are dry runs.
	try := func(kind, ns, name, image, more string) string {
		t.Helper()
		pod := "{containers: [{name: c, image: \"" + image + "\"" + more + "}]}"
		y := "apiVersion: v1\nkind: Pod\nmetadata: {name: " + name + ", namespace: " + ns + "}\nspec: " + pod
		if kind == "Deployment" {
			y = "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: " + name + ", namespace: " + ns + "}\nspec: {selector: {matchLabels: {a: b}}, template: {metadata: {labels: {a: b}}, spec: " + pod + "}}"
		}
		cmd := exec.CommandContext(ctx, cmp.Or(os.Getenv("KUBECTL"), "kubectl"), "--kubeconfig", os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG"), "create", "--dry-run=server", "-f", "-")
		cmd.Stdin = strings.NewReader(y)
		out, err := cmd.CombinedOutput()
		if err == nil {
			return ""
		}
		return string(out)
	}
	const latest, fixed, user = "registry.k8s.io/pause:latest", "registry.k8s.io/pause:3.10", ", securityContext: {runAsNonRoot: true}"
	if said := try("Pod", "default", "a", latest, ""); said != "" {
		t.Fatalf("something still runs the old policies: %s", said)
	}
	var ids []string
	for _, x := range r.Rules {
		if len(x.New) > 0 {
			ids = append(ids, x.ID)
		}
	}
	if len(ids) != 3 {
		t.Fatalf("%d new ones: %+v", len(ids), r.Rules)
	}
	t.Cleanup(func() {
		r, err := c.Unreplace(ctx, ids)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range r.Rules {
			for _, n := range x.New {
				if n.State != "" {
					t.Errorf("%s is still here", n.Name)
				}
			}
		}
	})

	// First they only report.
	if r, err = c.Replace(ctx, ids, true); err != nil {
		t.Fatal(err)
	}
	for _, x := range r.Rules {
		for _, n := range x.New {
			if n.State != "here" || n.Acts {
				t.Errorf("%s: %s, acts %v", n.Name, n.State, n.Acts)
			}
		}
	}
	if said := try("Pod", "default", "a", latest, ""); said != "" {
		t.Errorf("it should only report: %s", said)
	}
	if _, err = c.Replace(ctx, ids, false); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(time.Minute); try("Pod", "default", "a", latest, "") == "" && time.Now().Before(end); {
		time.Sleep(time.Second)
	}
	letsIn := "" // as the exception wants, unless Kyverno runs without exceptions
	for _, x := range r.Rules {
		if x.Does == "exception" && len(x.Notes) > 0 {
			letsIn = "Use a fixed tag"
		}
	}
	for _, x := range []struct{ kind, ns, name, image, more, want string }{
		{"Pod", "default", "a", latest, "", "Use a fixed tag"},
		{"Deployment", "default", "a", latest, "", "Use a fixed tag"},
		{"Pod", "default", "a", fixed, "", ""},
		{"Pod", "old-shop", "a", fixed, "", "Don't run as root"},
		{"Deployment", "old-shop", "a", fixed, "", "Don't run as root"},
		{"Pod", "old-shop", "a", fixed, user, ""},
		{"Pod", "old-shop", "old-tool-1", latest, user, letsIn},
		{"Pod", "old-shop", "tool-1", latest, user, "Use a fixed tag"},
		{"Pod", "kube-system", "a", latest, "", ""},
	} {
		if said := try(x.kind, x.ns, x.name, x.image, x.more); (x.want == "") != (said == "") || !strings.Contains(said, x.want) {
			t.Errorf("%+v: %q", x, said)
		}
	}
	d, err := c.Diamond(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range d.Facets {
		for _, x := range f.Facts {
			if x.Kind == Gap && strings.Contains(x.Text, "doesn't run any more") && !strings.HasPrefix(x.Text, "1 policy is") {
				t.Errorf("only the one that changes objects is left: %s", x.Text)
			}
		}
	}
}
