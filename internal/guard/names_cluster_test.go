//go:build cluster

package guard

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// A name server on a node, as companies have them, an app that asks only this one, and two others.
const nameApps = `
apiVersion: v1
kind: Namespace
metadata: {name: names-server}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: names, namespace: names-server}
data: {Corefile: ".:53 {\n  bind %[1]s\n  hosts {\n    203.0.113.9 intranet.test\n  }\n}\n"}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: names, namespace: names-server}
spec:
  selector: {matchLabels: {app: names}}
  template:
    metadata: {labels: {app: names}}
    spec:
      hostNetwork: true
      nodeName: %[2]s
      tolerations: [{operator: Exists}]
      terminationGracePeriodSeconds: 0
      volumes: [{name: settings, configMap: {name: names}}]
      containers:
        - name: names
          image: "%[3]s"
          args: [-conf, /settings/Corefile]
          securityContext: {runAsUser: 0, runAsNonRoot: false}
          volumeMounts: [{name: settings, mountPath: /settings}]
---
apiVersion: v1
kind: Namespace
metadata: {name: names-own}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: own, namespace: names-own}
spec:
  selector: {matchLabels: {app: own}}
  template:
    metadata: {labels: {app: own}}
    spec:
      dnsPolicy: None
      dnsConfig: {nameservers: ["%[1]s"]}
      terminationGracePeriodSeconds: 0
      containers: [{name: own, image: "%[4]s", command: [sleep, "100000"]}]
---
apiVersion: v1
kind: Namespace
metadata: {name: names-usual}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: usual, namespace: names-usual}
spec:
  selector: {matchLabels: {app: usual}}
  template:
    metadata: {labels: {app: usual}}
    spec:
      terminationGracePeriodSeconds: 0
      containers: [{name: usual, image: "%[4]s", command: [sleep, "100000"]}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: blind, namespace: names-usual}
spec:
  selector: {matchLabels: {app: blind}}
  template:
    metadata: {labels: {app: blind}}
    spec:
      dnsPolicy: Default
      terminationGracePeriodSeconds: 0
      containers: [{name: blind, image: "%[4]s", command: [sleep, "100000"]}]
`

// Closing everything must not take away an app's own name server, and must not open it to others.
func TestNameServersOnTheCluster(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_NAMES") == "" {
		t.Skip("DIAMONDKUBE_TEST_NAMES is not set")
	}
	c, ctx := testCluster(t)
	withDNS(t, c)
	coredns, err := c.kube.AppsV1().Deployments("kube-system").Get(ctx, "coredns", metav1.GetOptions{})
	if err != nil {
		t.Skip("this test takes the image of the cluster's own CoreDNS: ", err)
	}
	nodes, err := c.kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	node := nodes.Items[0]
	at := node.Status.Addresses[slices.IndexFunc(node.Status.Addresses, func(a corev1.NodeAddress) bool { return a.Type == corev1.NodeInternalIP })].Address
	t.Logf("the nodes tell pods to ask %v", c.kubelets(ctx, nodes.Items))

	t.Cleanup(func() {
		kubectl(t, "", "delete", "namespace", "names-server", "names-own", "names-usual", "--ignore-not-found", "--wait=false")
	})
	kubectl(t, fmt.Sprintf(nameApps, at, node.Name, coredns.Spec.Template.Spec.Containers[0].Image, proberImage), "apply", "-f", "-")
	for _, x := range []string{"names-server/names", "names-own/own", "names-usual/usual", "names-usual/blind"} {
		ns, name, _ := strings.Cut(x, "/")
		kubectl(t, "", "rollout", "status", "-n", ns, "deployment/"+name, "--timeout=120s")
	}
	finds := func(ns, app, name, server string) (bool, string) {
		t.Helper()
		l, err := c.kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: "app=" + app})
		if err != nil || len(l.Items) == 0 {
			t.Fatal("no pod of ", app, err)
		}
		args := []string{"timeout", "4", "nslookup", "-type=a", name}
		if server != "" {
			args = append(args, server)
		}
		r := c.exec(ctx, &l.Items[0], args...)
		return r.err == nil && strings.Contains(r.out, "Name:"), fmt.Sprint(r.out, r.err)
	}
	expect := func(what, ns, app, name, server string, want bool) {
		t.Helper()
		said := ""
		for range 8 {
			var got bool
			if got, said = finds(ns, app, name, server); got == want {
				return
			}
			time.Sleep(2 * time.Second)
		}
		t.Errorf("%s: want %v: %s", what, want, said)
	}
	const inside = "kubernetes.default.svc.cluster.local."
	expect("its own server, before", "names-own", "own", "intranet.test", "", true)
	expect("somebody else's server, before", "names-usual", "usual", "intranet.test", at, true)

	check := readOnly(t, c) // its namespace gets rules too
	for _, how := range []string{NetworkDeny, NetworkApp} {
		p, _, _ := apply(t, c, ctx, Choices{Profile: Production, Strictness: AuditOnly, Network: how})
		for _, x := range p.Network {
			if strings.HasPrefix(x.Namespace, "names-") {
				t.Logf("%s: %s: closed %v %s, %v, blind %v", how, x.Namespace, x.Deny, x.DenyWhy, x.Exits, x.Blind)
			}
			if blind := slices.Contains(x.Blind, "blind"); blind != (x.Namespace == "names-usual") {
				t.Errorf("%s: it says %v about apps that ask their node", x.Namespace, x.Blind)
			}
		}
		expect(how+": its own server", "names-own", "own", "intranet.test", "", true)
		expect(how+": the cluster's own names", "names-usual", "usual", inside, "", true)
		if c.serves(ciliumGVR) || c.serves(calicoGVR) { // other networks may always let a pod reach its node
			expect(how+": somebody else's server", "names-usual", "usual", "intranet.test", at, false)
		}
	}
	// The watcher may not ask the nodes, and must still come to the same rules.
	v, err := check.Review(ctx, saved(t, c, ctx, Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkApp}))
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range v.Notices {
		if strings.Contains(x.Title+x.Detail, "names-") || strings.Contains(x.Title, "whole cluster") {
			t.Errorf("nothing changed, but the check says: %+v", x)
		}
	}
}
