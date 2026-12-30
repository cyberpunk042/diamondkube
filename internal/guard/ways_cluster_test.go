//go:build cluster

package guard

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// An app that answers with a sentence of its own, and a neighbour.
const waysShop = `
apiVersion: v1
kind: Namespace
metadata: {name: ways-shop, labels: {LABELS}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: shop, namespace: ways-shop}
spec:
  selector: {matchLabels: {app: shop}}
  template:
    metadata: {labels: {app: shop}}
    spec:
      terminationGracePeriodSeconds: 0
      containers:
        - name: shop
          image: docker.io/rancher/mirrored-library-busybox:1.38.0
          command: [sh, -c, "mkdir -p /tmp/www && echo open-for-business > /tmp/www/index.html && httpd -p 8080 -h /tmp/www && httpd -p 8081 -h /tmp/www && sleep 100000"]
          ports: [{name: web, containerPort: 8080}, {name: admin, containerPort: 8081}]
          readinessProbe: {tcpSocket: {port: 8080}, periodSeconds: 2}
---
apiVersion: v1
kind: Service
metadata: {name: shop, namespace: ways-shop}
spec: {selector: {app: shop}, ports: [{name: http, port: 80, targetPort: web}, {name: admin, port: 81, targetPort: admin}]}
`

// Visitors come in through a real gateway and a real Ingress controller, one after the other. Nobody
// can go around them, and closing the way really closes it.
func TestWaysOnTheCluster(t *testing.T) {
	doors := strings.Fields(os.Getenv("DIAMONDKUBE_TEST_DOORS")) // such as ingress/traefik=traefik.traefik.svc.cluster.local
	if len(doors) == 0 {
		t.Skip("needs a gateway or an Ingress controller")
	}
	c, ctx := testCluster(t)
	label, mesh := os.Getenv("DIAMONDKUBE_TEST_WAYS_LABEL"), MeshOff // puts the shop into Istio's mesh
	if label != "" {
		mesh = MeshApp
	}
	kubectl(t, strings.Replace(waysShop, "LABELS", label, 1), "apply", "-f", "-")
	// The visitor is in a namespace that stays open, so that only the shop's side decides.
	kubectl(t, "", "run", "visitor", "-n", "kyverno", "--image=docker.io/rancher/mirrored-library-busybox:1.38.0", "--restart=Never", "--command", "--", "sleep", "100000")
	t.Cleanup(func() {
		if err := c.Restore(context.Background(), nil); err != nil {
			t.Error(err)
		}
		kubectl(t, "", "delete", "pod", "visitor", "-n", "kyverno", "--now")
		kubectl(t, "", "delete", "namespace", "ways-shop", "--wait=false")
	})
	kubectl(t, "", "rollout", "status", "-n", "ways-shop", "deployment/shop", "--timeout=90s")
	kubectl(t, "", "wait", "-n", "kyverno", "pod/visitor", "--for=condition=Ready", "--timeout=60s")
	bin := os.Getenv("KUBECTL")
	if bin == "" {
		bin = "kubectl"
	}
	visit := func(address, host string) string {
		out, _ := exec.Command(bin, "--kubeconfig", os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG"), "exec", "-n", "kyverno", "visitor", "--",
			"wget", "-q", "-T", "3", "-O", "-", "--header", "Host: "+host, "http://"+address+"/").CombinedOutput()
		return string(out)
	}
	open := func(address, host string) bool { return strings.Contains(visit(address, host), "open-for-business") }
	const direct, host = "shop.ways-shop.svc.cluster.local", "shop.example.com"
	eventually(t, "before, everyone reaches the shop", func() (bool, string) { return open(direct, host), visit(direct, host) })

	reader := readOnly(t, c)
	for _, d := range doors {
		door, address, _ := strings.Cut(d, "=")
		way := Way{Door: door, Host: host, To: "ways-shop/Deployment/shop", Port: 8080}
		ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkApp, Mesh: mesh}
		apply(t, c, ctx, ch)
		if open(address, host) {
			t.Errorf("%s: it's open before anyone opened it", door)
		}
		ch.Ways = []Way{way}
		p, _, _ := apply(t, c, ctx, ch)
		t.Logf("%+v %+v", p.Doors, p.Ways)
		if len(p.Ways) != 1 || p.Ways[0].Problem != "" {
			t.Fatalf("%+v", p.Ways)
		}
		eventually(t, "visitors get in through "+door, func() (bool, string) { return open(address, host), visit(address, host) })
		if open(address, "other.example.com") {
			t.Errorf("%s: another name works too", door)
		}
		if open(direct, host) {
			t.Errorf("%s: visitors can go around it", door)
		}
		if open(direct+":81", host) {
			t.Errorf("%s: another port is open", door)
		}
		v, err := reader.Review(ctx, saved(t, c, ctx, ch))
		if err != nil {
			t.Fatal(err)
		}
		if v.Count(Broken) > 0 {
			t.Error(v.Text("test"))
		}
		ch.Ways = nil
		apply(t, c, ctx, ch)
		eventually(t, "it closes again", func() (bool, string) { return !open(address, host), "still open" })
	}
}
