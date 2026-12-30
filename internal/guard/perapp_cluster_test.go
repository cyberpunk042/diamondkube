//go:build cluster

package guard

import (
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const appsYAML = `
apiVersion: v1
kind: Namespace
metadata: {name: by-app}
---
apiVersion: v1
kind: Secret
metadata: {name: where, namespace: by-app}
stringData: {host: store}
---
apiVersion: v1
kind: Service
metadata: {name: store, namespace: by-app}
spec: {selector: {app: store}, ports: [{port: 7000, targetPort: 7070}]}
---
apiVersion: v1
kind: Service
metadata: {name: books, namespace: by-app}
spec: {selector: {app: books}, ports: [{port: 7070}]}
`

func appYAML(name, command string) string {
	return `---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ` + name + `, namespace: by-app}
spec:
  selector: {matchLabels: {app: ` + name + `}}
  template:
    metadata: {labels: {app: ` + name + `, version: "1"}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
        - name: c
          image: docker.io/rancher/mirrored-library-busybox:1.38.0
          command: [sh, -c, "` + command + `"]
          env: [{name: HOST, valueFrom: {secretKeyRef: {name: where, key: host}}}, {name: BOOKS, value: "http://` + map[string]string{"reader": "books"}[name] + `:7070"}]
`
}

// Each app only gets the connections it needs, also inside a namespace. One of them can only be seen
// while it's open, because its address is in a Secret.
func TestAppByAppOnTheCluster(t *testing.T) {
	c, ctx := testCluster(t)
	withDNS(t, c)
	defer kubectl(t, "", "delete", "namespace", "by-app", "--wait=false")
	kubectl(t, appsYAML+appYAML("store", "nc -lk -p 7070 -e cat")+appYAML("books", "nc -lk -p 7070 -e cat")+
		appYAML("hidden", "while true; do sleep 1000 | nc $HOST 7000; sleep 1; done")+appYAML("reader", "sleep 100000")+appYAML("neighbour", "sleep 100000"), "apply", "-f", "-")
	for _, d := range []string{"store", "books", "hidden", "reader", "neighbour"} {
		kubectl(t, "", "rollout", "status", "-n", "by-app", "deployment/"+d, "--timeout=60s")
	}

	link := Link{From: "by-app/Deployment/hidden", To: "by-app/Deployment/store", Port: 7070, Seen: true}
	var live *Live
	for range 10 {
		var err error
		if live, err = c.LiveConnections(ctx); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(live.Links, link) {
			break
		}
		time.Sleep(2 * time.Second)
	}
	t.Logf("%+v", live)
	if !slices.Contains(live.Links, link) {
		t.Fatal("it didn't see the open connection")
	}

	ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkApp, Links: []Link{link}}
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
		t.Logf("%s: deny %v %s, apps %+v %s", n.Namespace, n.Deny, n.DenyWhy, n.Apps, n.AppsWhy)
	}
	_, r, err := c.Apply(ctx, ch, p.Digest, func(e Event) { t.Log(e.Message) })
	if err != nil {
		t.Fatal(err)
	}

	pod := func(ns, app string) *corev1.Pod {
		l, err := c.kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: "app=" + app})
		if err != nil {
			t.Fatal(err)
		}
		for i := range l.Items {
			if ready(&l.Items[i]) && l.Items[i].DeletionTimestamp == nil {
				return &l.Items[i]
			}
		}
		t.Fatal("no pod of", app)
		return nil
	}
	store, books, checkout := pod("by-app", "store"), pod("by-app", "books"), pod("payments", "checkout-api")
	for _, x := range []struct {
		name     string
		from, to *corev1.Pod
		port     int
		want     bool
	}{
		{"hidden to store, which we saw", pod("by-app", "hidden"), store, 7070, true},
		{"reader to books, which it mentions", pod("by-app", "reader"), books, 7070, true},
		{"reader to store", pod("by-app", "reader"), store, 7070, false},
		{"hidden to books", pod("by-app", "hidden"), books, 7070, false},
		{"neighbour to store", pod("by-app", "neighbour"), store, 7070, false},
		{"neighbour to checkout-api", pod("by-app", "neighbour"), checkout, 8080, false},
		{"storefront to checkout-api", pod("frontend", "storefront"), checkout, 8080, true},
		{"storefront to books", pod("frontend", "storefront"), books, 7070, false},
	} {
		if got := dials(ctx, c, x.from, x.to.Status.PodIP, x.port, x.want); got != x.want {
			t.Errorf("%s: %v", x.name, got)
		}
	}
	ps, err := c.ProveNetwork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	near := 0
	for _, x := range ps {
		t.Logf("%s/%s: %s: %s: %s", x.Namespace, x.App, x.Rule, x.Outcome, x.Detail)
		if x.Outcome == "allowed" || x.Outcome == "invalid" {
			t.Error("it isn't blocked")
		}
		if x.Rule == "app" && x.Outcome == "blocked" {
			near++
		}
	}
	if near < 3 { // store, books and checkout-api
		t.Errorf("only %d apps are closed to their neighbours", near)
	}

	check := func() string {
		v, err := c.Review(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, i := range v.Notices {
			if i.Level == Broken || i.Level == Warning {
				out = append(out, i.Title+" | "+i.Detail)
			}
		}
		return strings.Join(out, "\n")
	}
	if s := check(); strings.Contains(s, "by-app") {
		t.Error("right after, the check says:\n" + s)
	}
	kubectl(t, appYAML("new", "sleep 100000")+`---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: loose, namespace: by-app}
spec: {podSelector: {}, ingress: [{from: [{podSelector: {}}]}]}
`, "apply", "-f", "-")
	if s := check(); !strings.Contains(s, "new in by-app may be cut off") || !strings.Contains(s, "loose allows more of them") {
		t.Error("it doesn't notice a new app and a loose rule:\n" + s)
	}
	d, err := c.Diamond(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range d.Facets {
		if x.ID == "network" {
			t.Logf("%d %+v", x.Level, x.Facts)
		}
	}
}
