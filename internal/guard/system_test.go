package guard

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func TestSystemNamespaces(t *testing.T) {
	t.Parallel()
	pod := func(ns, name string, host bool, l ...string) corev1.Pod {
		p := corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: map[string]string{}}, Spec: corev1.PodSpec{HostNetwork: host}}
		for i := 0; i < len(l); i += 2 {
			p.Labels[l[i]] = l[i+1]
		}
		return p
	}
	dns := pod("kube-system", "coredns", false, "k8s-app", "kube-dns")
	metrics := pod("kube-system", "metrics-server", false, "k8s-app", "metrics-server")
	proxy := pod("kube-system", "kube-proxy", true, "k8s-app", "kube-proxy")
	kyverno := pod("kyverno", "admission", false, "app.kubernetes.io/part-of", "kyverno")
	done := pod("kube-system", "helm-install", false)
	done.Status.Phase = corev1.PodSucceeded

	n := denyNetwork()
	n.system = systemPods([]corev1.Pod{dns, metrics, proxy, kyverno, done, pod("shop", "web", false)})
	n.services["kyverno/hook"] = corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "kyverno", Name: "hook"},
		Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "k"}, Ports: []corev1.ServicePort{{Port: 443, Protocol: "TCP", TargetPort: intstr.FromInt32(9443)}}}}
	n.use("kyverno", "hook", "", byKubernetes)
	n.fetch("kyverno", "registry.example:5000/shop")
	n.fetch("kyverno", "hook.kyverno.svc/inside")

	if l, ps := n.systemFor(Choices{Network: NetworkSeparate, System: []string{"kyverno"}}); len(l)+len(ps) > 0 {
		t.Error("only for those who deny by default")
	}
	l, ps := n.systemFor(Choices{Network: NetworkDeny})
	if len(l) != 2 || len(ps) != 0 || l[0].On || l[0].Why != "" || !slices.Equal(l[0].OnNode, []string{"kube-proxy"}) || len(l[0].Parts) != 2 {
		t.Fatalf("nothing may happen without a choice: %+v, %d rules", l, len(ps))
	}
	_, ps = n.systemFor(Choices{Network: NetworkApp, System: []string{"kube-system", "kyverno"}})
	all := map[string]string{}
	for _, p := range ps {
		all[p.GetNamespace()+"/"+p.GetName()] = fmt.Sprint(p.Object["spec"])
	}
	for _, k := range []string{"kube-system/" + denyPolicy, "kube-system/" + openPrefix + "kube-dns", "kube-system/" + systemPrefix + "metrics-server", "kyverno/" + openPrefix + "hook", "kyverno/" + denyPolicy} {
		if all[k] == "" {
			t.Errorf("%s is missing from %v", k, all)
		}
	}
	if s := all["kube-system/"+systemPrefix+"coredns"]; !strings.Contains(s, "port:53") || !strings.Contains(s, "kube-dns") || strings.Contains(s, "except") {
		t.Error("CoreDNS must reach other name servers, on some clouds at the credentials address:", s)
	}
	if s := all["kyverno/"+systemPrefix+"kyverno"]; !strings.Contains(s, "port:5000") || !strings.Contains(s, "port:443") {
		t.Error("Kyverno can't read signatures:", s)
	}
	if ps[len(ps)-1].GetName() != denyPolicy {
		t.Error("what closes must come last")
	}

	n.system = systemPods([]corev1.Pod{dns, pod("kube-system", "mystery", false)})
	if l, ps = n.systemFor(Choices{Network: NetworkDeny, System: []string{"kube-system"}}); l[0].On || len(ps) > 0 || !strings.Contains(l[0].Why, "mystery") {
		t.Errorf("a part that we don't know: %+v, %d rules", l, len(ps))
	}
	if (Choices{Profile: Dev, Strictness: Enforce, System: []string{"shop"}}).Validate() == nil {
		t.Error("an app namespace isn't the cluster's own")
	}
	if got := nameServerPorts(".:53 {\n  forward . tls://1.1.1.1 10.0.0.2:5353 /etc/resolv.conf {\n    max 1\n  }\n}"); !slices.Equal(got, []int32{53, 853, 5353}) {
		t.Error(got)
	}
}
