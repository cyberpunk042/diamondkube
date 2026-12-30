package play

import (
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// The network's rules, as Kubernetes defines them. Each line of a case is a connection that works.
func TestNetworkRules(t *testing.T) {
	try := func(t *testing.T, policies string) string {
		t.Helper()
		c, err := With([]byte(`
apiVersion: v1
kind: Namespace
metadata: {name: a, labels: {team: one}}
---
apiVersion: v1
kind: Namespace
metadata: {name: b}
---
apiVersion: v1
kind: Pod
metadata: {name: server, namespace: a, labels: {app: server}}
spec: {containers: [{name: c, image: x, ports: [{name: web, containerPort: 8080}, {containerPort: 9090}]}]}
---
apiVersion: v1
kind: Pod
metadata: {name: friend, namespace: a, labels: {app: friend}}
spec: {containers: [{name: c, image: x}]}
---
apiVersion: v1
kind: Pod
metadata: {name: stranger, namespace: b, labels: {app: friend}}
spec: {containers: [{name: c, image: x}]}
` + policies))
		if err != nil {
			t.Fatal(err)
		}
		pod := func(k string) object { return c.objects["/pods"][k] }
		ip := text(pod("a/server"), "status", "podIP")
		var works []string
		for _, x := range []struct {
			name, from, ip string
			port           int64
		}{{"friend", "a/friend", ip, 8080}, {"friend-9090", "a/friend", ip, 9090}, {"stranger", "b/stranger", ip, 8080}, {"out", "a/friend", "203.0.113.7", 443}, {"cloud", "a/friend", cloudAddress, 80}} {
			if c.connects(pod(x.from), x.ip, x.port) {
				works = append(works, x.name)
			}
		}
		return strings.Join(works, " ")
	}
	rule := func(spec string) string {
		return "---\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata: {name: r, namespace: a}\nspec: " + spec
	}
	for _, x := range []struct{ name, policies, want string }{
		{"nothing limits them", "", "friend friend-9090 stranger out cloud"},
		{"nothing comes in", rule(`{podSelector: {}, policyTypes: [Ingress]}`), "out cloud"},
		{"nothing goes out", rule(`{podSelector: {}, policyTypes: [Egress]}`), "stranger"},
		{"only the same namespace", rule(`{podSelector: {}, ingress: [{from: [{podSelector: {}}]}]}`), "friend friend-9090 out cloud"},
		{"a label alone means the same namespace", rule(`{podSelector: {matchLabels: {app: server}}, ingress: [{from: [{podSelector: {matchLabels: {app: friend}}}]}]}`), "friend friend-9090 out cloud"},
		{"another namespace", rule(`{podSelector: {matchLabels: {app: server}}, ingress: [{from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: b}}}]}]}`), "stranger out cloud"},
		{"a port by its name", rule(`{podSelector: {matchLabels: {app: server}}, ingress: [{ports: [{port: web}]}]}`), "friend stranger out cloud"},
		{"a range of ports", rule(`{podSelector: {matchLabels: {app: server}}, ingress: [{ports: [{port: 9000, endPort: 9100}]}]}`), "friend-9090 out cloud"},
		{"everywhere but the cloud's keys", rule(`{podSelector: {}, policyTypes: [Egress], egress: [{to: [{ipBlock: {cidr: 0.0.0.0/0, except: [169.254.169.254/32]}}]}]}`), "friend friend-9090 stranger out"},
		{"UDP isn't TCP", rule(`{podSelector: {}, policyTypes: [Egress], egress: [{ports: [{port: 443, protocol: UDP}]}]}`), "stranger"},
	} {
		if got := try(t, x.policies); got != x.want {
			t.Errorf("%s: these work: %q, want %q", x.name, got, x.want)
		}
	}
}

// Programs in a pod: what an image has, where an app may write, and what KubeArmor stops and notes.
func TestPrograms(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	store := c.objects["/pods"]["databases/shop-db-0"]
	run := func(cmd ...string) string {
		out, stderr, _ := c.run(store, "", cmd)
		return strings.TrimSpace(out + stderr)
	}
	for _, x := range []struct{ line, want string }{
		{"sh -c echo|hello", ""}, {"echo hello", "hello"}, {"wget x", `exec: "wget": no such file or directory`}, {"cp /bin/echo /tmp/e", ""}, {"/tmp/e", ""},
		{"head -c 1 /var/run/secrets/kubernetes.io/serviceaccount/token", "e"},
	} {
		if got := run(strings.Fields(x.line)...); got != x.want {
			t.Errorf("%s: %q, want %q", x.line, got, x.want)
		}
	}
	var stop object
	if err := yaml.Unmarshal([]byte(`{apiVersion: security.kubearmor.com/v1, kind: KubeArmorPolicy, metadata: {name: stop, namespace: databases},
  spec: {selector: {matchLabels: {app: shop-db}}, process: {matchDirectories: [{dir: /tmp/, recursive: true}]}, action: Block}}`), &stop); err != nil {
		t.Fatal(err)
	}
	k, _ := c.kindOf(stop)
	c.keep(k, stop)
	if got := run("/tmp/e"); got != `exec: "/tmp/e": permission denied` || len(c.alerts) != 1 || !strings.Contains(string(c.alerts[0].line), `"PolicyName":"stop"`) {
		t.Errorf("%q, %d alerts", got, len(c.alerts))
	}
}
