package guard

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestCalico(t *testing.T) {
	ws := []Workload{toolApp("shop", "web", "shop/web:1"), toolApp("wide", "agent", "x/agent:1"), toolApp("cert-manager", "cert-manager", "quay.io/jetstack/cert-manager-controller:v1")}
	n := newNetwork()
	n.dns, n.future = []string{"kube-system/kube-dns"}, true
	n.spaces = []string{"kube-system", "shop", "wide", "cert-manager"}
	n.wide["wide"] = "It works with the whole cluster."
	n.findTools(ws)
	c := Choices{Profile: Production, Strictness: Enforce, Network: NetworkDeny}
	plan := func() *Plan {
		t.Helper()
		p, err := BuildPlan(ws, c, Facts{Network: n})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if plan().Global != "" {
		t.Error("there's no Calico here")
	}
	n.calico, n.calicoTrial = true, true
	p := plan()
	if p.Global != "Calico" || !p.CanTry {
		t.Fatal("Calico wasn't used")
	}
	for _, name := range []string{refuseIn, refuseOut} {
		i := slices.IndexFunc(p.policies, func(o *unstructured.Unstructured) bool { return o.GetName() == name })
		if i < 0 {
			t.Fatalf("%s is missing", name)
		}
		s := str(p.policies[i].Object, "spec", "namespaceSelector")
		list, _, _ := strings.Cut(s, "}")
		for ns, open := range map[string]bool{"kube-system": true, "longhorn-system": true, "vault": true, "shop": false, "cert-manager": false, "wide": name == refuseOut} {
			if strings.Contains(list, `"`+ns+`"`) != open {
				t.Errorf("%s: %s open should be %v: %s", name, ns, open, list)
			}
		}
	}
	c.Trial = true
	if plan().Whisker != "" {
		t.Error("the page is off")
	}
	for at, want := range map[int32]string{8081: "http://localhost:8081", 8443: "https://localhost:8443"} {
		n.services["calico-system/whisker"] = corev1.Service{Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Port: at}}}}
		if p := plan(); p.WhiskerAt != want || !strings.HasSuffix(p.Whisker, fmt.Sprintf(" %d:%d", at, at)) {
			t.Errorf("%s: %s", p.WhiskerAt, p.Whisker)
		}
	}
	for _, o := range plan().policies {
		if k := o.GetKind(); k == "NetworkPolicy" || k == "GlobalNetworkPolicy" || k == "GeneratingPolicy" {
			t.Errorf("a trial must not refuse anything: %s %s", k, o.GetName())
		}
	}
	n.active = true
	if _, err := BuildPlan(ws, c, Facts{Network: n}); err == nil || !strings.Contains(err.Error(), "already on") {
		t.Errorf("a trial would take the real rules off: %v", err)
	}
}
