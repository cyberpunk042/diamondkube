//go:build cluster

package guard

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const egressShop = `
apiVersion: v1
kind: Namespace
metadata: {name: egress-shop, labels: {istio.io/dataplane-mode: ambient}}
---
apiVersion: v1
kind: Namespace
metadata: {name: egress-open, labels: {istio.io/dataplane-mode: ambient}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: buyer, namespace: egress-shop}
`

func egressApp(ns, name, account string) string {
	return `
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ` + name + `, namespace: ` + ns + `}
spec:
  selector: {matchLabels: {app: ` + name + `}}
  template:
    metadata: {labels: {app: ` + name + `}}
    spec:
      serviceAccountName: ` + account + `
      terminationGracePeriodSeconds: 0
      containers: [{name: c, image: "docker.io/rancher/mirrored-library-busybox:1.38.0", command: [sleep, "100000"]}]
`
}

// Websites by name through the egress gateway, with a real Istio in ambient mode and no Cilium.
func TestEgressOnTheCluster(t *testing.T) {
	sites := strings.Fields(os.Getenv("DIAMONDKUBE_TEST_SITES")) // two that answer without encryption, such as example.com:80 example.org:80
	if len(sites) != 2 {
		t.Skip("needs Istio in ambient mode, and two websites")
	}
	c, ctx := testCluster(t)
	kubectl(t, egressShop+egressApp("egress-shop", "buyer", "buyer")+egressApp("egress-shop", "stranger", "default")+egressApp("egress-open", "free", "default"), "apply", "-f", "-")
	t.Cleanup(func() {
		if err := c.Restore(context.Background(), nil); err != nil {
			t.Error(err)
		}
		kubectl(t, "", "delete", "namespace", "egress-shop", "egress-open", "--wait=false")
	})
	for _, x := range [][2]string{{"egress-shop", "buyer"}, {"egress-shop", "stranger"}, {"egress-open", "free"}} {
		kubectl(t, "", "rollout", "status", "-n", x[0], "deployment/"+x[1], "--timeout=90s")
	}
	bin := os.Getenv("KUBECTL")
	if bin == "" {
		bin = "kubectl"
	}
	run := func(ns, app, command string) string {
		out, _ := exec.Command(bin, "--kubeconfig", os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG"), "exec", "-n", ns, "deployment/"+app, "--", "sh", "-c", command).CombinedOutput()
		return string(out)
	}
	last := ""
	ask := func(ns, app, site, at string) bool {
		host, port, _ := strings.Cut(site, ":")
		if at == "" {
			at = host
		}
		last = run(ns, app, "(printf 'GET / HTTP/1.1\\r\\nHost: "+host+"\\r\\nConnection: close\\r\\n\\r\\n'; sleep 2) | nc -w 5 "+at+" "+port)
		return strings.HasPrefix(last, "HTTP/")
	}
	host, _, _ := strings.Cut(sites[0], ":")
	real := "" // the website's own address, from before
	for _, x := range [][2]string{{"egress-shop", "buyer"}, {"egress-shop", "stranger"}, {"egress-open", "free"}} {
		for _, s := range sites {
			eventually(t, "before, everyone reaches "+s, func() (bool, string) { return ask(x[0], x[1], s, ""), last })
		}
	}
	for _, f := range strings.Fields(run("egress-shop", "buyer", "nslookup -type=a "+host+" | tail -n +4")) {
		if strings.Count(f, ".") == 3 && !strings.Contains(f, host) {
			real = f
		}
	}
	if real == "" || strings.HasPrefix(real, "240.") {
		t.Fatalf("no address for %s: %q", host, real)
	}

	ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkApp, Outside: []string{"egress-open"},
		Sites: map[string][]string{"egress-shop/Deployment/buyer": {sites[0]}}}
	p, _, _ := apply(t, c, ctx, ch)
	if !p.ByName || slices.ContainsFunc(p.Network, func(n NamespaceNetwork) bool { return len(n.Lost) > 0 }) {
		t.Fatalf("%q %+v", p.ByNameWhy, p.Network)
	}
	eventually(t, "the buyer reaches its website by name", func() (bool, string) { return ask("egress-shop", "buyer", sites[0], ""), last })
	if ask("egress-shop", "buyer", sites[1], "") {
		t.Error("the buyer reaches another website too")
	}
	if ask("egress-shop", "stranger", sites[0], "") {
		t.Error("another app of the same namespace got in")
	}
	if ask("egress-shop", "buyer", sites[0], real) || ask("egress-shop", "stranger", sites[0], real) {
		t.Error("the website's own address is open, so anything on it is")
	}
	for _, s := range sites {
		if !ask("egress-open", "free", s, "") {
			t.Errorf("a namespace that may connect anywhere can't reach %s: %q", s, last)
		}
	}
	v, err := readOnly(t, c).Review(ctx, saved(t, c, ctx, ch))
	if err != nil {
		t.Fatal(err)
	}
	if s := v.Text("test"); v.Count(Broken) > 0 || strings.Contains(s, "aren't in the file") {
		t.Error(s)
	}

	// Closing it closes it, and the gateway goes with its last website. Then everything starts again.
	ch.Sites = nil
	apply(t, c, ctx, ch)
	eventually(t, "it closes", func() (bool, string) { return !ask("egress-shop", "buyer", sites[0], ""), "still open" })
	eventually(t, "the gateway's namespace goes", func() (bool, string) {
		_, err := c.kube.CoreV1().Namespaces().Get(ctx, egressSpace, metav1.GetOptions{})
		return apierrors.IsNotFound(err), "still there"
	})
	ch.Sites = map[string][]string{"egress-shop": {sites[1]}}
	apply(t, c, ctx, ch)
	eventually(t, "the whole namespace reaches the other website", func() (bool, string) { return ask("egress-shop", "stranger", sites[1], ""), last })
	if ask("egress-shop", "buyer", sites[0], "") {
		t.Error("the first website is still open")
	}

	// Someone else's app in there must survive an undo.
	kubectl(t, "", "create", "deployment", "guest", "-n", egressSpace, "--image=docker.io/rancher/mirrored-library-busybox:1.38.0", "--replicas=0")
	if err := c.Restore(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if ns, err := c.kube.CoreV1().Namespaces().Get(ctx, egressSpace, metav1.GetOptions{}); err != nil || ns.DeletionTimestamp != nil || ours(ns) {
		t.Errorf("undo took someone's app along: %+v %v", ns, err)
	}
	kubectl(t, "", "delete", "namespace", egressSpace)
	eventually(t, "without our rules, everyone reaches it again", func() (bool, string) { return ask("egress-shop", "stranger", sites[0], ""), last })
}
