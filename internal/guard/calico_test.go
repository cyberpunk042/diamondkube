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
	t.Parallel()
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
		list += str(p.policies[i].Object, "spec", "selector") // the names that don't fit in the first
		for ns, open := range map[string]bool{"longhorn-system": true, "vault": true, "shop": false, "cert-manager": false, "wide": name == refuseOut} {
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

// Calico refuses a selector of more than 1024 bytes. No open namespace may get lost because of that.
func TestCalicoFitsItsSelectors(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		open int
		fits bool
	}{{0, true}, {5, true}, {25, true}, {80, false}} {
		var spaces []NamespaceNetwork
		for i := range x.open {
			spaces = append(spaces, NamespaceNetwork{Namespace: fmt.Sprintf("a-team-with-a-name-%02d", i)})
		}
		ps, why := refuseRest(spaces)
		if (why == "") != x.fits || (len(ps) == 2) != x.fits {
			t.Errorf("%d open: %d rules, %q", x.open, len(ps), why)
		}
		for _, o := range ps {
			by, pods := str(o.Object, "spec", "namespaceSelector"), str(o.Object, "spec", "selector")
			if len(by) > 1024 || len(pods) > 1024 {
				t.Errorf("%d open: %d and %d bytes", x.open, len(by), len(pods))
			}
			for _, n := range append(spaces, NamespaceNetwork{Namespace: "vault"}, NamespaceNetwork{Namespace: egressSpace}) {
				if strings.Count(by+pods, `"`+n.Namespace+`"`) != 1 {
					t.Errorf("%d open: %s isn't in there once: %s %s", x.open, n.Namespace, by, pods)
				}
			}
			if !strings.Contains(by, `starts with "kube-"`) {
				t.Errorf("the cluster's own namespaces would close: %s", by)
			}
		}
	}
}
