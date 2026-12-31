//go:build cluster

package guard

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Four apps in three namespaces. Two of them answer, on two ports each.
const verdictApps = `
{apiVersion: v1, kind: Namespace, metadata: {name: said-front, labels: {LABEL}, annotations: {NOTE}}}
---
{apiVersion: v1, kind: Namespace, metadata: {name: said-back, labels: {LABEL}, annotations: {NOTE}}}
---
{apiVersion: v1, kind: Namespace, metadata: {name: said-other}}
`

const verdictApp = `
---
{apiVersion: v1, kind: ServiceAccount, metadata: {name: %[2]s, namespace: %[1]s}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: %[2]s, namespace: %[1]s}
spec:
  selector: {matchLabels: {app: %[2]s}}
  template:
    metadata: {labels: {app: %[2]s}}
    spec:
      serviceAccountName: %[2]s
      terminationGracePeriodSeconds: 0
      containers:
      - name: app
        image: "%[3]s"
        command: [sh, -c, "mkdir /tmp/w; echo hello > /tmp/w/index.html; httpd -p 9000 -h /tmp/w; exec httpd -f -p 8080 -h /tmp/w"]
        ports: [{name: web, containerPort: 8080}, {name: more, containerPort: 9000}]
---
{apiVersion: v1, kind: Service, metadata: {name: %[2]s, namespace: %[1]s}, spec: {selector: {app: %[2]s}, ports: [{name: web, port: 8080}, {name: more, port: 9000}]}}
`

// verdictRules are tried one after the other. Each is one set of rules, for a cluster that knows the first kind in it.
var verdictRules = []struct {
	name  string
	needs schema.GroupVersionResource // none for Kubernetes' own rules
	rules string
}{
	{"nothing", schema.GroupVersionResource{}, ""},
	{"ordinary rules", schema.GroupVersionResource{}, `
{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: said-a, namespace: said-back}, spec: {podSelector: {matchLabels: {app: api}}, policyTypes: [Ingress], ingress: [{from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: said-front}}}], ports: [{port: web}, {port: 15008}, {port: 4143}]}]}}`},
	{"ordinary rules on the other side", schema.GroupVersionResource{}, `
{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: said-a, namespace: said-other}, spec: {podSelector: {}, policyTypes: [Egress], egress: [{to: [{namespaceSelector: {}, podSelector: {matchLabels: {app: db}}}], ports: [{port: 8080, endPort: 8090}]}]}}`},

	{"Cilium: a door, and a refusal that wins", ciliumGVR, `
{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: said-a, namespace: said-back}, spec: {endpointSelector: {}, ingress: [{fromEntities: [cluster], toPorts: [{ports: [{port: "8080", protocol: TCP}]}]}], ingressDeny: [{fromEndpoints: [{matchLabels: {'k8s:io.kubernetes.pod.namespace': said-other}}]}]}}`},
	{"Cilium: only its own namespace, next to an ordinary rule", ciliumGVR, `
{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: said-a, namespace: said-back}, spec: {endpointSelector: {}, ingress: [{fromEndpoints: [{}]}]}}
---
{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: said-a, namespace: said-back}, spec: {podSelector: {matchLabels: {app: db}}, policyTypes: [Ingress], ingress: [{from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: said-other}}}], ports: [{port: 9000}]}]}}`},
	{"Cilium: it leaves the rest open", ciliumGVR, `
{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: said-a, namespace: said-back}, spec: {endpointSelector: {matchLabels: {app: api}}, enableDefaultDeny: {ingress: false}, ingressDeny: [{fromEndpoints: [{matchLabels: {'k8s:io.cilium.k8s.namespace.labels.kubernetes.io/metadata.name': said-front, app: web}}], toPorts: [{ports: [{port: "9000", protocol: TCP}]}]}]}}`},
	{"Cilium: a range means the outside", ciliumGVR, `
{apiVersion: cilium.io/v2, kind: CiliumNetworkPolicy, metadata: {name: said-a, namespace: said-front}, spec: {endpointSelector: {}, egress: [{toCIDR: [0.0.0.0/0]}]}}
---
{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: said-a, namespace: said-other}, spec: {podSelector: {}, policyTypes: [Egress], egress: [{to: [{ipBlock: {cidr: 0.0.0.0/0}}]}]}}`},
	{"Cilium: an empty rule closes, and one by account opens", ciliumGVR, `
{apiVersion: cilium.io/v2, kind: CiliumClusterwideNetworkPolicy, metadata: {name: said-a}, spec: {endpointSelector: {matchLabels: {'k8s:io.kubernetes.pod.namespace': said-back}}, ingress: [{}]}}
---
{apiVersion: cilium.io/v2, kind: CiliumClusterwideNetworkPolicy, metadata: {name: said-b}, spec: {endpointSelector: {matchLabels: {app: api}}, ingress: [{fromEndpoints: [{matchLabels: {io.cilium.k8s.policy.serviceaccount: x}}]}]}}`},

	{"Calico: the first rule that fits decides", calicoGVR, `
{apiVersion: projectcalico.org/v3, kind: NetworkPolicy, metadata: {name: said-a, namespace: said-back}, spec: {order: 10, selector: app == 'api', types: [Ingress], ingress: [{action: Deny, protocol: TCP, source: {namespaceSelector: 'kubernetes.io/metadata.name == "said-front"'}, destination: {ports: [9000]}}, {action: Allow, source: {namespaceSelector: 'kubernetes.io/metadata.name in {"said-front", "said-back"}'}}]}}`},
	{"Calico: before and after ordinary rules", calicoGVR, `
{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: said-a, namespace: said-back}, spec: {podSelector: {}, policyTypes: [Ingress], ingress: [{from: [{podSelector: {}}]}]}}
---
{apiVersion: projectcalico.org/v3, kind: GlobalNetworkPolicy, metadata: {name: said-early}, spec: {order: 5, namespaceSelector: 'kubernetes.io/metadata.name == "said-back"', types: [Ingress], ingress: [{action: Allow, protocol: TCP, source: {serviceAccounts: {names: [web]}}, destination: {ports: ['8000:8100']}}]}}
---
{apiVersion: projectcalico.org/v3, kind: GlobalNetworkPolicy, metadata: {name: said-late}, spec: {order: 2000, namespaceSelector: 'kubernetes.io/metadata.name == "said-back"', selector: app == 'db', types: [Ingress], ingress: [{action: Allow, source: {selector: app == 'x', namespaceSelector: all()}}]}}`},
	{"Calico: in a namespace, a selector means that namespace", calicoGVR, `
{apiVersion: projectcalico.org/v3, kind: NetworkPolicy, metadata: {name: said-a, namespace: said-back}, spec: {types: [Ingress], ingress: [{action: Allow, source: {selector: '!(app == "nobody")'}}]}}`},
	{"Calico: tiers", calicoGVR, `
{apiVersion: projectcalico.org/v3, kind: Tier, metadata: {name: said-first}, spec: {order: 50}}
---
{apiVersion: projectcalico.org/v3, kind: GlobalNetworkPolicy, metadata: {name: said-first.a}, spec: {tier: said-first, order: 1, namespaceSelector: 'kubernetes.io/metadata.name == "said-back"', types: [Ingress], ingress: [{action: Pass, source: {namespaceSelector: 'kubernetes.io/metadata.name == "said-front"'}}, {action: Allow, source: {selector: app == 'db', namespaceSelector: all()}}]}}
---
{apiVersion: projectcalico.org/v3, kind: NetworkPolicy, metadata: {name: said-a, namespace: said-back}, spec: {selector: app == 'api', types: [Ingress], ingress: [{action: Allow, protocol: TCP, destination: {ports: [web]}}]}}`},
	{"Calico: a list of addresses, and what goes out", calicoGVR, `
{apiVersion: projectcalico.org/v3, kind: GlobalNetworkSet, metadata: {name: said-all, labels: {said: all}}, spec: {nets: [0.0.0.0/1, 128.0.0.0/1]}}
---
{apiVersion: projectcalico.org/v3, kind: GlobalNetworkPolicy, metadata: {name: said-a}, spec: {namespaceSelector: 'kubernetes.io/metadata.name starts with "said-front"', types: [Egress], egress: [{action: Allow, protocol: TCP, destination: {selector: said == 'all', notPorts: [9000]}}]}}`},

	{"Istio: by account and port", accessGVR, `
{apiVersion: security.istio.io/v1, kind: AuthorizationPolicy, metadata: {name: said-a, namespace: said-back}, spec: {selector: {matchLabels: {app: api}}, rules: [{from: [{source: {principals: ["*/ns/said-front/sa/web"]}}], to: [{operation: {ports: ["8080"]}}]}]}}`},
	{"Istio: only encrypted, except one port", accessGVR, `
{apiVersion: security.istio.io/v1, kind: PeerAuthentication, metadata: {name: said-a, namespace: said-back}, spec: {mtls: {mode: STRICT}}}
---
{apiVersion: security.istio.io/v1, kind: PeerAuthentication, metadata: {name: said-b, namespace: said-back}, spec: {selector: {matchLabels: {app: db}}, mtls: {mode: STRICT}, portLevelMtls: {"9000": {mode: PERMISSIVE}}}}`},
	{"Istio: nobody may call", accessGVR, `
{apiVersion: security.istio.io/v1, kind: AuthorizationPolicy, metadata: {name: said-a, namespace: said-back}, spec: {}}`},
	{"Istio: one that refuses wins", accessGVR, `
{apiVersion: security.istio.io/v1, kind: PeerAuthentication, metadata: {name: said-a, namespace: said-back}, spec: {mtls: {mode: STRICT}}}
---
{apiVersion: security.istio.io/v1, kind: AuthorizationPolicy, metadata: {name: said-a, namespace: said-back}, spec: {action: DENY, rules: [{from: [{source: {namespaces: [said-fr*]}}], to: [{operation: {ports: ["9000"]}}]}]}}`},

	{"Linkerd: one port closed, and one for a namespace", serverGVR, `
{apiVersion: policy.linkerd.io/v1beta3, kind: Server, metadata: {name: said-a, namespace: said-back}, spec: {podSelector: {}, port: 9000, proxyProtocol: opaque}}
---
{apiVersion: policy.linkerd.io/v1beta3, kind: Server, metadata: {name: said-b, namespace: said-back}, spec: {podSelector: {matchLabels: {app: api}}, port: web, proxyProtocol: opaque}}
---
{apiVersion: policy.linkerd.io/v1alpha1, kind: MeshTLSAuthentication, metadata: {name: said-front, namespace: said-back}, spec: {identityRefs: [{kind: Namespace, name: said-front}]}}
---
{apiVersion: policy.linkerd.io/v1alpha1, kind: AuthorizationPolicy, metadata: {name: said-b, namespace: said-back}, spec: {targetRef: {group: policy.linkerd.io, kind: Server, name: said-b}, requiredAuthenticationRefs: [{group: policy.linkerd.io, kind: MeshTLSAuthentication, name: said-front}]}}`},
	{"Linkerd: whoever is in the mesh", serverGVR, `
{apiVersion: policy.linkerd.io/v1beta3, kind: Server, metadata: {name: said-a, namespace: said-back}, spec: {podSelector: {}, port: web, proxyProtocol: opaque, accessPolicy: all-authenticated}}`},
}

// What we say about a connection must be what happens, with every kind of rule that this cluster knows.
func TestVerdictsOnTheCluster(t *testing.T) {
	c, ctx := testCluster(t)
	label, note := "", ""
	if m, err := c.istioNow(ctx); err != nil {
		t.Fatal(err)
	} else if m != nil && m.ambient {
		label = "istio.io/dataplane-mode: ambient"
	} else if m != nil {
		label = "istio-injection: enabled"
	}
	if m, err := c.linkerdNow(ctx); err != nil {
		t.Fatal(err)
	} else if m != nil {
		note = "linkerd.io/inject: enabled"
	}
	all := strings.NewReplacer("LABEL", label, "NOTE", note).Replace(verdictApps)
	apps := [][2]string{{"said-front", "web"}, {"said-other", "x"}, {"said-back", "db"}, {"said-back", "api"}}
	for _, a := range apps {
		all += fmt.Sprintf(verdictApp, a[0], a[1], proberImage)
	}
	t.Cleanup(func() { kubectl(t, "", "delete", "namespace", "said-front", "said-back", "said-other", "--wait=false") })
	kubectl(t, all, "apply", "-f", "-")
	pods, addresses := map[string]*corev1.Pod{}, map[string]string{}
	find := func(a [2]string) {
		t.Helper()
		kubectl(t, "", "rollout", "status", "-n", a[0], "deployment/"+a[1], "--timeout=120s")
		l, err := c.kube.CoreV1().Pods(a[0]).List(ctx, metav1.ListOptions{LabelSelector: "app=" + a[1], FieldSelector: "status.phase=Running"})
		if err != nil || len(l.Items) == 0 {
			t.Fatal(a, err)
		}
		pods[a[0]+"/Deployment/"+a[1]] = &l.Items[0]
	}
	for _, a := range apps {
		find(a)
		// Apps call each other through a Service. Istio's sidecar also only encrypts those calls.
		s, err := c.kube.CoreV1().Services(a[0]).Get(ctx, a[1], metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		addresses[a[0]+"/Deployment/"+a[1]] = s.Spec.ClusterIP
	}

	open, closed := 0, 0
	for _, x := range verdictRules {
		if x.needs.Resource != "" && !c.serves(x.needs) {
			continue
		}
		if x.rules != "" {
			kubectl(t, x.rules, "apply", "-f", "-")
		}
		if x.rules != "" && x.needs.Resource == "" && strings.Contains(label, "ambient") {
			// Without sidecars, Istio keeps its tunnel to a pod for five minutes, and a network rule only stops new ones.
			for _, a := range apps[2:] {
				kubectl(t, "", "rollout", "restart", "-n", a[0], "deployment/"+a[1])
				kubectl(t, "", "rollout", "status", "-n", a[0], "deployment/"+a[1], "--timeout=120s")
				kubectl(t, "", "wait", "-n", a[0], "--for=delete", "pod/"+pods[a[0]+"/Deployment/"+a[1]].Name, "--timeout=60s")
				find(a)
			}
		}
		rs, err := c.Reaches(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		for from, pod := range pods {
			i := slices.IndexFunc(rs, func(r Reach) bool { return r.Namespace+"/"+r.Kind+"/"+r.Name == from })
			if i < 0 {
				t.Fatal("we don't see ", from)
			}
			said, err := c.ReachOf(ctx, from)
			if err != nil {
				t.Fatal(err)
			}
			for _, to := range []string{"said-back/Deployment/api", "said-back/Deployment/db"} {
				if to == from {
					continue
				}
				for _, port := range []int{8080, 9000} {
					says := slices.ContainsFunc(said, func(a Target) bool {
						return a.Namespace+"/"+a.Kind+"/"+a.Name == to && opens(a.Ports, port)
					})
					wg.Go(func() {
						real := asksFor(ctx, c, pod, addresses[to], port, says)
						mu.Lock()
						defer mu.Unlock()
						if says {
							open++
						} else {
							closed++
						}
						if real != says {
							t.Errorf("%s: %s to %s on %d: we say %v, but it's %v", x.name, from, to, port, says, real)
						}
					})
				}
			}
		}
		wg.Wait()
		t.Logf("%s: compared", x.name)
		if x.rules != "" {
			kubectl(t, x.rules, "delete", "--ignore-not-found", "-f", "-")
		}
	}
	t.Logf("%d open and %d closed connections are as we say", open, closed)
	if open < 5 || closed < 5 {
		t.Error("that compares too little")
	}
}

// opens reads our own words about ports.
func opens(ports string, port int) bool {
	list, except := strings.CutPrefix(ports, "any port except ")
	return ports == "any port" || slices.Contains(strings.Split(list, ", "), strconv.Itoa(port)) != except
}

// asksFor sends a web request, because a proxy also takes connections that it then refuses. New rules take a moment,
// so it waits for the answer that we expect.
func asksFor(ctx context.Context, c *Cluster, from *corev1.Pod, ip string, port int, expect bool) (ok bool) {
	for range 10 {
		r := c.execIn(ctx, from, "app", 15*time.Second, "wget", "-q", "-O", "-", "-T", "3", fmt.Sprintf("http://%s:%d/", ip, port))
		if ok = strings.Contains(r.out, "hello"); ok == expect {
			return ok
		}
		if expect {
			time.Sleep(2 * time.Second)
		} else {
			// Linkerd keeps a connection for 5 seconds after its last use. Asking sooner would keep it open for ever.
			time.Sleep(8 * time.Second)
		}
	}
	return ok
}
