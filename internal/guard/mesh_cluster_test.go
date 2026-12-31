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

// The apps for this test: a gateway of Istio, a caller that isn't in the mesh, and one that is but
// has no business with the shop. ledger has a second port, which nobody is supposed to use.
const meshShop = `
apiVersion: v1
kind: Namespace
metadata: {name: mesh-door}
---
apiVersion: v1
kind: Namespace
metadata: {name: mesh-plain}
---
apiVersion: v1
kind: Namespace
metadata: {name: mesh-other, labels: {LABEL}}
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: door, namespace: mesh-door}
spec: {gatewayClassName: istio, listeners: [{name: http, port: 80, protocol: HTTP, allowedRoutes: {namespaces: {from: All}}}]}
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: mesh-shop, namespace: payments}
spec: {parentRefs: [{name: door, namespace: mesh-door}], rules: [{backendRefs: [{name: checkout-api, port: 8080}]}]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: mesh-ledger, namespace: payments}
spec:
  selector: {matchLabels: {app: mesh-ledger}}
  template:
    metadata: {labels: {app: mesh-ledger}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
        - name: ledger
          image: docker.io/rancher/mirrored-library-busybox:1.38.0
          command: [sh, -c, "mkdir -p /tmp/www && httpd -p 9000 -h /tmp/www && httpd -p 9001 -h /tmp/www && sleep 100000"]
          ports: [{name: http, containerPort: 9000}]
          readinessProbe: {tcpSocket: {port: 9000}, periodSeconds: 2, failureThreshold: 2}
---
apiVersion: v1
kind: Service
metadata: {name: mesh-ledger, namespace: payments}
spec: {selector: {app: mesh-ledger}, ports: [{name: http, port: 80, targetPort: http}]}
---
apiVersion: v1
kind: Service
metadata: {name: mesh-admin, namespace: payments}
spec: {selector: {app: mesh-ledger}, ports: [{name: admin, port: 9001}, {name: main, port: 9000}]}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: mesh-nosy, namespace: payments}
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
metadata: {name: site, namespace: mesh-plain}
spec:
  selector: {matchLabels: {app: site}}
  template:
    metadata: {labels: {app: site}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
        - name: site
          image: docker.io/rancher/mirrored-library-busybox:1.38.0
          command: [sh, -c, "mkdir -p /tmp/www && httpd -p 9100 -h /tmp/www && httpd -p 9101 -h /tmp/www && sleep 100000"]
          readinessProbe: {tcpSocket: {port: 9100}, periodSeconds: 2, failureThreshold: 2}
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

// A cluster with the real Istio, made by demo/istio.sh, with the shop in the mesh.
func TestIstioOnTheCluster(t *testing.T) {
	mode := os.Getenv("DIAMONDKUBE_TEST_ISTIO")
	if mode == "" {
		t.Skip("needs demo/istio.sh")
	}
	c, ctx := testCluster(t)
	t.Cleanup(func() {
		_ = c.removeTests(ctx)
		kubectl(t, "", "delete", "namespace", "mesh-door", "mesh-plain", "mesh-other", "--wait=false")
		kubectl(t, "", "delete", "-n", "payments", "deployment/mesh-nosy", "serviceaccount/mesh-nosy", "deployment/mesh-ledger", "service/mesh-ledger", "httproute/mesh-shop")
	})
	label := "istio.io/dataplane-mode: ambient"
	if mode == "sidecar" {
		label = "istio-injection: enabled"
	}
	kubectl(t, strings.ReplaceAll(meshShop, "LABEL", label), "apply", "-f", "-")
	for _, x := range [][2]string{{"mesh-door", "gateway/door"}, {"payments", "deployment/mesh-ledger"}, {"payments", "deployment/mesh-nosy"}, {"mesh-plain", "deployment/old"}, {"mesh-plain", "deployment/site"}, {"mesh-other", "deployment/other"}} {
		if strings.HasPrefix(x[1], "gateway") {
			eventually(t, "the gateway starts", func() (bool, string) {
				d, err := c.kube.AppsV1().Deployments(x[0]).Get(ctx, "door-istio", metav1.GetOptions{})
				return err == nil && d.Status.ReadyReplicas > 0, "not yet"
			})
			continue
		}
		kubectl(t, "", "rollout", "status", "-n", x[0], x[1], "--timeout=90s")
	}

	// asks sends a web request, because a connection alone says nothing here.
	asks := func(ns, app, host, port string) bool {
		t.Helper()
		l, err := c.kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: "app=" + app, FieldSelector: "status.phase=Running"})
		if err != nil {
			t.Fatal(err)
		}
		for i := range l.Items {
			if p := &l.Items[i]; p.DeletionTimestamp == nil {
				name := ""
				for _, x := range p.Spec.Containers {
					if x.Name != "istio-proxy" {
						name = x.Name
					}
				}
				r := c.execIn(ctx, p, name, 15e9, "sh", "-c", `(printf 'GET / HTTP/1.1\r\nHost: shop\r\nConnection: close\r\n\r\n'; sleep 2) | nc -w 4 "$0" "$1"`, host, port)
				t.Logf("%s/%s asks %s:%s: %.40q", ns, app, host, port, r.out)
				// Without mutual trust, a sidecar's proxy answers 503 by itself. A gateway or a rule says 403.
				return strings.Contains(r.out, " 404 ") || strings.Contains(r.out, " 200 ")
			}
		}
		t.Fatalf("no %s in %s", app, ns)
		return false
	}
	ledger := func() string {
		l, err := c.kube.CoreV1().Pods("payments").List(ctx, metav1.ListOptions{LabelSelector: "app=mesh-ledger", FieldSelector: "status.phase=Running"})
		if err != nil || len(l.Items) == 0 {
			t.Fatal("no ledger", err)
		}
		return l.Items[len(l.Items)-1].Status.PodIP
	}
	if !asks("mesh-other", "other", "checkout-api.payments", "8080") || !asks("mesh-plain", "old", ledger(), "9001") {
		t.Fatal("before our rules, everyone can call everyone")
	}

	ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkDeny, Mesh: MeshLimit}
	p, ws, _ := apply(t, c, ctx, ch)
	for _, n := range p.Network {
		if !n.Deny || !n.Separate {
			t.Errorf("%s stays open: %s %s", n.Namespace, n.DenyWhy, n.SeparateWhy)
		}
	}
	for _, n := range p.Mesh {
		t.Logf("%+v", n)
		in := n.Namespace != "mesh-plain" && n.Namespace != "data-eng"
		if n.Encrypt != in || n.Limit != in {
			t.Errorf("%s: %+v", n.Namespace, n)
		}
		if n.Namespace == "payments" && (len(n.Plain) != 1 || n.Plain[0].Service != "mesh-ledger" || len(n.Open) != 2) {
			t.Errorf("payments: %+v", n)
		}
	}
	if ps, err := c.ProveConnections(ctx); err != nil {
		t.Fatal(err)
	} else {
		seen := map[string]string{}
		for _, x := range ps {
			t.Logf("%s/%s: %s: %s: %s", x.Namespace, x.App, x.Rule, x.Outcome, x.Detail)
			if x.Outcome == "allowed" || (strings.HasPrefix(x.Rule, "mesh") && x.Namespace != "mesh-door" && x.Outcome != "blocked") {
				t.Errorf("%s %s: %s", x.Namespace, x.Rule, x.Outcome)
			}
			seen[x.Namespace+" "+x.Rule] = x.Outcome
		}
		if seen["payments mesh-plain"] != "blocked" || seen["payments mesh-calls"] != "blocked" || seen["payments separate"] != "blocked" {
			t.Errorf("%v", seen)
		}
	}

	// A new pod must get its certificate and pass its health checks, through all of our rules.
	for _, x := range [][2]string{{"payments", "deployment/mesh-ledger"}, {"payments", "deployment/checkout-api"}, {"frontend", "deployment/storefront"}} {
		kubectl(t, "", "rollout", "restart", "-n", x[0], x[1])
	}
	for _, x := range [][2]string{{"payments", "deployment/mesh-ledger"}, {"payments", "deployment/checkout-api"}, {"frontend", "deployment/storefront"}} {
		kubectl(t, "", "rollout", "status", "-n", x[0], x[1], "--timeout=90s")
	}
	calls := func() {
		t.Helper()
		eventually(t, "the storefront calls checkout-api", func() (bool, string) {
			return asks("frontend", "storefront", "checkout-api.payments", "8080"), "no answer"
		})
		eventually(t, "an old app outside the mesh calls the ledger", func() (bool, string) { return asks("mesh-plain", "old", "mesh-ledger.payments", "80"), "no answer" })
	}
	calls()

	// A person opens connections that no setting mentions, in and out of the mesh.
	plain := func() string {
		l, err := c.kube.CoreV1().Pods("mesh-plain").List(ctx, metav1.ListOptions{LabelSelector: "app=site", FieldSelector: "status.phase=Running"})
		if err != nil || len(l.Items) == 0 {
			t.Fatal("no site", err)
		}
		return l.Items[0].Status.PodIP
	}
	ways := []struct {
		link      Link
		ns, app   string
		ip        func() string
		port      string
		otherwise string // a port that stays closed
	}{
		{Link{From: "mesh-plain/Deployment/old", To: "payments/Deployment/mesh-ledger", Port: 9001}, "mesh-plain", "old", ledger, "9001", ""},
		{Link{From: "mesh-other/Deployment/other", To: "mesh-plain/Deployment/site", Port: 9100}, "mesh-other", "other", plain, "9100", "9101"},
		{Link{From: "mesh-other", To: "payments/Deployment/mesh-ledger", Port: 9001}, "mesh-other", "other", func() string { return "mesh-admin.payments" }, "9001", "9000"}, // with sidecars, only through a service
	}
	for _, x := range ways {
		if asks(x.ns, x.app, x.ip(), x.port) {
			t.Errorf("%s: it's open before anyone opened it", x.link.words())
		}
	}
	for _, x := range ways { // one at a time, so that none works because of another
		ch.Links = []Link{x.link}
		p, _, _ := apply(t, c, ctx, ch)
		t.Logf("%+v", p.Links)
		if len(p.Links) != 1 || p.Links[0].Problem != "" {
			t.Errorf("%+v", p.Links)
		}
		eventually(t, "it opens "+x.link.words(), func() (bool, string) { return asks(x.ns, x.app, x.ip(), x.port), "no answer" })
		if x.otherwise != "" && asks(x.ns, x.app, x.ip(), x.otherwise) {
			t.Errorf("%s: another port opened too", x.link.words())
		}
		for _, y := range ways {
			if y.link != x.link && asks(y.ns, y.app, y.ip(), y.port) {
				t.Errorf("%s also opened %s", x.link.words(), y.link.words())
			}
		}
	}
	ch.Links = nil
	apply(t, c, ctx, ch)
	for _, x := range ways {
		eventually(t, "it closes "+x.link.words(), func() (bool, string) { return !asks(x.ns, x.app, x.ip(), x.port), "still open" })
	}
	calls()

	// The rest is Istio's work alone, so take the network rules off.
	ch.Network = NetworkOff
	apply(t, c, ctx, ch)
	calls()
	if asks("mesh-plain", "old", ledger(), "9001") {
		t.Error("the door is open on a port that nobody needs")
	}
	began := time.Now()
	if asks("mesh-other", "other", "checkout-api.payments", "8080") {
		t.Error("a stranger in the mesh called checkout-api")
	}
	if mode != "sidecar" { // sidecars keep it to themselves
		refusedBy(t, c, ctx, began, readOnly(t, c).ztunnelRefused, "other in mesh-other", "checkout-api in payments, port 8080")
	}
	if !asks("payments", "mesh-nosy", "checkout-api.payments", "8080") {
		t.Error("an app of the same namespace may still call checkout-api here")
	}

	// App by app, the same namespace isn't enough either. Everything that worked still works.
	ch.Mesh = MeshApp
	p, _, _ = apply(t, c, ctx, ch)
	for _, n := range p.Mesh {
		if n.Limit && n.Namespace != "mesh-door" && !n.Apps {
			t.Errorf("%s: %s", n.Namespace, n.AppsWhy)
		}
	}
	calls()
	eventually(t, "a stranger in the same namespace is refused", func() (bool, string) {
		return !asks("payments", "mesh-nosy", "checkout-api.payments", "8080"), "it still gets an answer"
	})
	free, err := c.kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: testPrefix, Labels: map[string]string{managedByLabel: managedBy}}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	visitor, err := c.prober(ctx, free.Name)
	if err != nil {
		t.Fatal(err)
	}
	door, err := c.kube.CoreV1().Services("mesh-door").Get(ctx, "door-istio", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, "a visitor gets through the gateway", func() (bool, string) {
		r := c.exec(ctx, visitor, "sh", "-c", `(printf 'GET / HTTP/1.1\r\nHost: shop\r\nConnection: close\r\n\r\n'; sleep 2) | nc -w 4 "$0" 80`, door.Spec.ClusterIP)
		return strings.Contains(r.out, " 404 ") && strings.Contains(r.out, "envoy"), r.out + r.stderr
	})
	ps, err := c.ProveMesh(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range ps {
		if x.Outcome != "blocked" && x.Namespace != "mesh-door" { // the gateway's own namespace doesn't add pods to the mesh
			t.Errorf("%s %s: %s: %s", x.Namespace, x.Rule, x.Outcome, x.Detail)
		}
	}

	d, err := c.Diamond(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range d.Facets {
		if f.ID == "identity" {
			t.Logf("%+v", f)
			if f.Unknown != "" || f.Level != LevelNone { // mesh-plain isn't in the mesh
				t.Errorf("identity: %+v", f)
			}
		}
	}

	// The check notices a rule that lets others in, and one that's gone.
	r := saved(t, c, ctx, ch)
	kubectl(t, `
apiVersion: security.istio.io/v1
kind: AuthorizationPolicy
metadata: {name: hole, namespace: payments}
spec: {action: ALLOW, rules: [{}]}
`, "apply", "-f", "-")
	defer kubectl(t, "", "delete", "authorizationpolicies.security.istio.io", "-n", "payments", "hole", "--ignore-not-found")
	kubectl(t, "", "delete", "peerauthentications.security.istio.io", "-n", "frontend", strictPolicy)
	v, err := readOnly(t, c).Review(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if s := v.Text("x"); !strings.Contains(s, "The Istio rule hole lets more callers in") || !strings.Contains(s, strictPolicy+" is missing") {
		t.Error(s)
	}
	eventually(t, "the test sees the hole too", func() (bool, string) {
		ps, err := c.ProveMesh(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range ps {
			if x.Namespace == "payments" && x.Rule == "mesh-calls" {
				return x.Outcome == "allowed", x.Outcome
			}
		}
		return false, "not tested"
	})
	kubectl(t, "", "delete", "authorizationpolicies.security.istio.io", "-n", "payments", "hole")

	// What Istio adds to a pod counts, so the preview must be right about that too.
	ch = Choices{Profile: Production, Strictness: Enforce}
	p, ws, _ = apply(t, c, ctx, ch)
	for i, w := range ws {
		if w.Namespace != "frontend" && w.Namespace != "payments" {
			continue
		}
		err := c.tryPod(ctx, w.Namespace, w.Pod["spec"].(map[string]any))
		t.Logf("%s: blocked %v, cluster: %.120v", w.Name, p.Results[i].Blocked, err)
		if (err != nil) != p.Results[i].Blocked {
			t.Errorf("%s: the preview says blocked %v, but the cluster says %v", w.Name, p.Results[i].Blocked, err)
		}
	}

	if err := c.Restore(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if left, err := c.managed(ctx); err != nil || len(left) > 0 {
		t.Errorf("Undo left %d rules: %v", len(left), err)
	}
	if !asks("mesh-other", "other", "checkout-api.payments", "8080") {
		t.Error("Undo doesn't open everything again")
	}
}
