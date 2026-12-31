//go:build cluster

package guard

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The apps for this test. ledger uses a database that speaks first, like MySQL: a mesh that reads such a port
// the wrong way breaks it. The second port of ledger is one that no app or service mentions.
const linkerdShop = `
apiVersion: v1
kind: Namespace
metadata: {name: mesh-plain}
---
apiVersion: v1
kind: Namespace
metadata: {name: mesh-other, annotations: {linkerd.io/inject: enabled}}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: mesh-ledger, namespace: payments}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: mesh-db, namespace: payments}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: mesh-nosy, namespace: payments}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: mesh-ledger, namespace: payments}
spec:
  selector: {matchLabels: {app: mesh-ledger}}
  template:
    metadata: {labels: {app: mesh-ledger}}
    spec:
      serviceAccountName: mesh-ledger
      terminationGracePeriodSeconds: 0
      containers:
        - name: ledger
          image: docker.io/rancher/mirrored-library-busybox:1.38.0
          command: [sh, -c, "mkdir -p /tmp/www && httpd -p 9000 -h /tmp/www && httpd -p 9001 -h /tmp/www && sleep 100000"]
          env: [{name: DB, value: "mesh-db:3306"}]
          ports: [{name: http, containerPort: 9000}]
          readinessProbe: {tcpSocket: {port: 9000}, periodSeconds: 2, failureThreshold: 2}
---
apiVersion: v1
kind: Service
metadata: {name: mesh-ledger, namespace: payments}
spec: {selector: {app: mesh-ledger}, ports: [{name: http, port: 80, targetPort: http}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: mesh-db, namespace: payments}
spec:
  selector: {matchLabels: {app: mesh-db}}
  template:
    metadata: {labels: {app: mesh-db}}
    spec:
      serviceAccountName: mesh-db
      terminationGracePeriodSeconds: 0
      containers: [{name: db, image: "docker.io/rancher/mirrored-library-busybox:1.38.0", command: [nc, -lk, -p, "3306", -e, sh, -c, "echo welcome; sleep 1"]}]
---
apiVersion: v1
kind: Service
metadata: {name: mesh-db, namespace: payments}
spec: {selector: {app: mesh-db}, ports: [{name: mysql, port: 3306}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: mesh-nosy, namespace: payments}
spec:
  selector: {matchLabels: {app: mesh-nosy}}
  template:
    metadata: {labels: {app: mesh-nosy}}
    spec:
      serviceAccountName: mesh-nosy
      terminationGracePeriodSeconds: 0
      containers: [{name: nosy, image: "docker.io/rancher/mirrored-library-busybox:1.38.0", command: [sleep, "100000"]}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: old, namespace: mesh-plain}
spec:
  selector: {matchLabels: {app: old}}
  template:
    metadata: {labels: {app: old}}
    spec:
      terminationGracePeriodSeconds: 0
      containers: [{name: old, image: "docker.io/rancher/mirrored-library-busybox:1.38.0", command: [sleep, "100000"], env: [{name: LEDGER, value: "http://mesh-ledger.payments"}]}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: other, namespace: mesh-other}
spec:
  selector: {matchLabels: {app: other}}
  template:
    metadata: {labels: {app: other}}
    spec:
      terminationGracePeriodSeconds: 0
      containers: [{name: other, image: "docker.io/rancher/mirrored-library-busybox:1.38.0", command: [sleep, "100000"]}]
`

// A cluster with the real Linkerd, made by demo/linkerd.sh, with the shop in the mesh.
func TestLinkerdOnTheCluster(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_LINKERD") == "" {
		t.Skip("needs demo/linkerd.sh")
	}
	c, ctx := testCluster(t)
	t.Cleanup(func() {
		_ = c.removeTests(ctx)
		kubectl(t, "", "delete", "namespace", "mesh-plain", "mesh-other", "--wait=false")
		kubectl(t, "", "delete", "-n", "payments", "deployment/mesh-nosy", "deployment/mesh-ledger", "deployment/mesh-db", "service/mesh-ledger", "service/mesh-db",
			"serviceaccount/mesh-nosy", "serviceaccount/mesh-ledger", "serviceaccount/mesh-db")
		kubectl(t, "", "annotate", "namespace", "payments", defaultPolicy+"-", closedNote+"-")
	})
	kubectl(t, linkerdShop, "apply", "-f", "-")
	settled := func(restart bool) {
		t.Helper()
		all := [][2]string{{"payments", "deployment/mesh-ledger"}, {"payments", "deployment/mesh-db"}, {"payments", "deployment/mesh-nosy"}, {"payments", "deployment/checkout-api"}, {"frontend", "deployment/storefront"}, {"mesh-plain", "deployment/old"}, {"mesh-other", "deployment/other"}}
		for _, x := range all {
			if restart {
				kubectl(t, "", "rollout", "restart", "-n", x[0], x[1])
			}
		}
		for _, x := range all {
			kubectl(t, "", "rollout", "status", "-n", x[0], x[1], "--timeout=120s")
		}
	}
	settled(false)
	if o, err := c.Scan(ctx); err != nil || o.Mesh != "Linkerd" {
		t.Fatalf("the home screen doesn't know Linkerd: %v", err)
	}

	in := func(ns, app string) (string, string) {
		t.Helper()
		l, err := c.kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: "app=" + app, FieldSelector: "status.phase=Running"})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range l.Items {
			if ready(&p) {
				return p.Name, p.Status.PodIP
			}
		}
		t.Fatalf("no %s in %s", app, ns)
		return "", ""
	}
	// asks sends what an app would send, and returns the answer. The proxy itself answers 403 or 5xx.
	asks := func(ns, app, host, port string) bool {
		t.Helper()
		name, _ := in(ns, app)
		p, err := c.kube.CoreV1().Pods(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		own := ""
		for _, x := range p.Spec.Containers {
			if x.Name != "linkerd-proxy" {
				own = x.Name
			}
		}
		say := `printf 'GET /shop HTTP/1.1\r\nHost: shop\r\nConnection: close\r\n\r\n'`
		if port == "3306" {
			say = ":"
		}
		r := c.execIn(ctx, p, own, 15e9, "sh", "-c", `(`+say+`; sleep 2) | nc -w 4 "$0" "$1"`, host, port)
		t.Logf("%s/%s asks %s:%s: %.40q", ns, app, host, port, r.out)
		return strings.Contains(r.out, " 404 ") || strings.Contains(r.out, " 200 ") || strings.Contains(r.out, "welcome")
	}
	ip := func(app string) string { _, ip := in("payments", app); return ip }
	eventually(t, "before our rules, everyone can call everyone", func() (bool, string) {
		return asks("mesh-other", "other", "checkout-api.payments", "8080") && asks("mesh-plain", "old", ip("mesh-ledger"), "9001") && asks("payments", "mesh-ledger", "mesh-db", "3306"), "no answer"
	})
	calls := func() {
		t.Helper()
		for _, x := range [][4]string{{"frontend", "storefront", "checkout-api.payments", "8080"}, {"mesh-plain", "old", "mesh-ledger.payments", "80"}, {"payments", "mesh-ledger", "mesh-db", "3306"}} {
			eventually(t, x[1]+" calls "+x[2], func() (bool, string) { return asks(x[0], x[1], x[2], x[3]), "no answer" })
		}
	}
	refused := func(why, ns, app, host, port string) {
		t.Helper()
		eventually(t, why, func() (bool, string) { return !asks(ns, app, host, port), "it still gets an answer" })
	}
	proof := func() map[string]string {
		t.Helper()
		ps, err := c.ProveConnections(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, x := range ps {
			t.Logf("%s/%s: %s: %s: %s", x.Namespace, x.App, x.Rule, x.Outcome, x.Detail)
			if x.Outcome == "allowed" {
				t.Errorf("%s %s: %s", x.Namespace, x.Rule, x.Outcome)
			}
			out[x.Namespace+" "+x.Rule] = x.Outcome
		}
		return out
	}

	// Encryption alone: whoever is in the mesh may still call, and others only where one is needed.
	ch := Choices{Profile: Production, Strictness: AuditOnly, Mesh: MeshEncrypt}
	p, _, _ := apply(t, c, ctx, ch)
	for _, n := range p.Mesh {
		t.Logf("%+v", n)
		if n.Encrypt != slices.Contains([]string{"payments", "frontend", "batch", "mesh-other"}, n.Namespace) {
			t.Errorf("%s: %+v", n.Namespace, n)
		}
		if n.Namespace == "payments" && (len(n.Plain) != 1 || n.Plain[0].Service != "mesh-ledger" || n.Rest == "") {
			t.Errorf("payments: %+v", n)
		}
	}
	calls()
	refused("a caller without an identity", "mesh-plain", "old", "checkout-api.payments", "8080")
	if !asks("mesh-other", "other", "checkout-api.payments", "8080") {
		t.Error("whoever is in the mesh may still call")
	}

	// Only reporting refuses nobody.
	ch.AuditNamespaces = []string{"payments"}
	apply(t, c, ctx, ch)
	eventually(t, "a namespace that only reports lets everyone in", func() (bool, string) {
		return asks("mesh-plain", "old", "checkout-api.payments", "8080"), "no answer"
	})
	if got := proof(); got["payments mesh-plain"] != "not-tested" || got["frontend mesh-plain"] != "blocked" {
		t.Errorf("%v", got)
	}

	// Everything closed, together with the network. New pods must get their certificate through our rules.
	ch = Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkDeny, Mesh: MeshLimit}
	p, _, _ = apply(t, c, ctx, ch)
	for _, n := range p.Network {
		if !n.Deny || !n.Separate {
			t.Errorf("%s stays open: %s %s", n.Namespace, n.DenyWhy, n.SeparateWhy)
		}
	}
	settled(true)
	calls()
	if got := proof(); got["payments mesh-plain"] != "blocked" || got["payments mesh-calls"] != "blocked" || got["payments separate"] != "blocked" {
		t.Errorf("%v", got)
	}

	// A person opens a port that no setting mentions, for an app outside the mesh, and for one inside.
	ways := []struct {
		link    Link
		ns, app string
	}{
		{Link{From: "mesh-plain/Deployment/old", To: "payments/Deployment/mesh-ledger", Port: 9001}, "mesh-plain", "old"},
		{Link{From: "mesh-other", To: "payments/Deployment/mesh-ledger", Port: 9001}, "mesh-other", "other"},
	}
	for i, x := range ways {
		refused("closed: "+x.link.words(), x.ns, x.app, ip("mesh-ledger"), "9001")
		ch.Links = []Link{x.link}
		p, _, _ := apply(t, c, ctx, ch)
		if len(p.Links) != 1 || p.Links[0].Problem != "" {
			t.Errorf("%+v", p.Links)
		}
		eventually(t, "it opens "+x.link.words(), func() (bool, string) { return asks(x.ns, x.app, ip("mesh-ledger"), "9001"), "no answer" })
		if y := ways[1-i]; asks(y.ns, y.app, ip("mesh-ledger"), "9001") {
			t.Errorf("%s also opened %s", x.link.words(), y.link.words())
		}
	}
	ch.Links = nil

	// The rest is Linkerd's work alone, so take the network rules off.
	ch.Network = NetworkOff
	p, _, _ = apply(t, c, ctx, ch)
	calls()
	began := time.Now()
	refused("a stranger in the mesh", "mesh-other", "other", "checkout-api.payments", "8080")
	refusedBy(t, c, ctx, began, readOnly(t, c).linkerdRefused, "other in mesh-other", "checkout-api in payments") // Linkerd sends it all through one port
	if !asks("payments", "mesh-nosy", "mesh-db", "3306") {
		t.Error("an app of the same namespace may still use the database here")
	}
	// A port that nobody mentions: open, as the preview says, until the pods start with another setting.
	if !asks("mesh-plain", "old", ip("mesh-ledger"), "9001") {
		t.Error("the preview says that a port which nobody mentions stays open")
	}
	// So follow the preview to the letter. That must not cut off the database, whose own definition names no port.
	fix := ""
	for _, n := range p.Mesh {
		if n.Namespace == "payments" {
			t.Log(n.Rest, "\n", n.RestFix)
			fix = n.RestFix
		}
	}
	cmd := exec.Command("bash", "-ec", fix)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	settled(false)
	refused("a port that nobody mentions", "mesh-plain", "old", ip("mesh-ledger"), "9001")
	calls()

	// App by app, the same namespace isn't enough either.
	ch.Mesh = MeshApp
	p, _, _ = apply(t, c, ctx, ch)
	for _, n := range p.Mesh {
		if n.Limit && !n.Apps || n.Namespace == "payments" && n.Rest != "" {
			t.Errorf("%s: %s %s", n.Namespace, n.AppsWhy, n.Rest)
		}
	}
	calls()
	refused("a neighbour of the database", "payments", "mesh-nosy", "mesh-db", "3306")
	for k, x := range proof() {
		if strings.Contains(k, "mesh") && x != "blocked" {
			t.Errorf("%s: %s", k, x)
		}
	}
	d, err := c.Diamond(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range d.Facets {
		if f.ID == "identity" && (f.Unknown != "" || f.Level != LevelNone) { // mesh-plain isn't in the mesh
			t.Errorf("identity: %+v", f)
		}
	}

	// The check notices someone else's rule, and one of ours that's gone.
	r := saved(t, c, ctx, ch)
	kubectl(t, `
apiVersion: policy.linkerd.io/v1beta3
kind: Server
metadata: {name: hole, namespace: payments}
spec: {podSelector: {matchLabels: {app: mesh-db}}, port: 3306, accessPolicy: all-unauthenticated}
`, "apply", "-f", "-")
	defer kubectl(t, "", "delete", "servers.policy.linkerd.io", "-n", "payments", "hole", "--ignore-not-found")
	gone := appPolicyName(Workload{Kind: "Deployment", Name: "mesh-ledger"}) + "-9000"
	kubectl(t, "", "delete", "servers.policy.linkerd.io", "-n", "payments", gone)
	v, err := readOnly(t, c).Review(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if s := v.Text("x"); !strings.Contains(s, "a Server of its own, hole") || !strings.Contains(s, gone+" is missing") {
		t.Error(s)
	}
	kubectl(t, "", "delete", "servers.policy.linkerd.io", "-n", "payments", "hole")

	// Without our rules, payments would refuse every call now. So Undo has to say how to open it first.
	err = c.CanRestore(ctx, nil)
	if err == nil {
		t.Fatal("Undo would cut payments off")
	}
	_, open, _ := strings.Cut(err.Error(), "\n")
	t.Log(open)
	cmd = exec.Command("bash", "-ec", open)
	cmd.Env = append(os.Environ(), "KUBECONFIG="+os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	settled(false)
	eventually(t, "payments can be undone", func() (bool, string) { err := c.CanRestore(ctx, nil); return err == nil, fmt.Sprint(err) })
	if err := c.Restore(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if left, err := c.managed(ctx); err != nil || len(left) > 0 {
		t.Errorf("Undo left %d rules: %v", len(left), left)
	}
	eventually(t, "Undo opens everything again", func() (bool, string) {
		return asks("mesh-other", "other", "checkout-api.payments", "8080"), "no answer"
	})
}
