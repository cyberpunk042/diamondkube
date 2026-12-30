package guard

import (
	"slices"
	"testing"

	corev1 "k8s.io/api/core/v1"
)

func TestOnlyYourOwnAppsNeedYourSignature(t *testing.T) {
	t.Parallel()
	ws := []Workload{toolApp("shop", "web", "mine.example/shop/web:1.0"), toolApp("shop", "cache", "docker.io/library/redis:8"),
		toolApp("trivy-system", "trivy-operator", "mirror.gcr.io/aquasec/trivy-operator:0.37.0")}
	mine, tools := unsigned(ws, []string{"mine.example/shop/"})
	if len(mine) != 1 || mine[0].Name != "cache" || !slices.Equal(tools, []string{"Trivy Operator"}) {
		t.Error(mine, tools)
	}
}

func TestOwnAccountWithoutCredentials(t *testing.T) {
	t.Parallel()
	i := slices.IndexFunc(Guards, func(g Guard) bool { return g.ID == "no-credentials" })
	pod := map[string]any{"spec": map[string]any{"serviceAccountName": "web"}}
	if Guards[i].conflict(pod) == "" {
		t.Error("it may need its credentials")
	}
	pod["spec"].(map[string]any)["automountServiceAccountToken"] = false
	if why := Guards[i].conflict(pod); why != "" {
		t.Error("it has none:", why)
	}
}

func TestAGatewayOfItsOwn(t *testing.T) {
	t.Parallel()
	door := toolApp("door", "door-istio", "docker.io/istio/proxyv2:1.32.2-distroless")
	door.Labels = map[string]string{"gateway.networking.k8s.io/gateway-name": "door"}
	if !onlyGateway("door", []Workload{door, toolApp("shop", "web", "a.example/web:1")}) || makerOf(door) != "Istio's gateway" {
		t.Error("it has the namespace to itself")
	}
	if onlyGateway("door", []Workload{door, toolApp("door", "web", "a.example/web:1")}) {
		t.Error("another app lives there too")
	}
}

// KubeArmor works on the nodes, so the standard policies would keep it from restarting.
func TestStandardPoliciesLeaveOutKubeArmor(t *testing.T) {
	t.Parallel()
	leave := nodeSystem(map[string]corev1.Namespace{"kubearmor": {}, "kube-system": {}, "kyverno": {}, "shop": {}})
	if got := leaveOut(leave, map[string]bool{"istio-system": true}); got != " --set 'vpolExclude.excludeNamespaces={istio-system,kubearmor}'" {
		t.Error(got)
	}
}

// Only the Prometheus Operator is known to leave what it runs alone.
func TestQuietOperator(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		image, operator string
		want            bool
	}{
		{"quay.io/prometheus/prometheus:v3.17.0-distroless", "Prometheus", true},
		{"quay.io/prometheus/alertmanager:v0.35.1-distroless", "Alertmanager", true},
		{"quay.io/prometheus/prometheus:v3.17.0", "Monitoring", false}, // someone else's operator
		{"a.example/stranger:1", "Prometheus", false},
		{"quay.io/prometheus/prometheus:v3.17.0", "", false},
	} {
		w := toolApp("monitoring", "x", x.image)
		if w.Operator = x.operator; quietOperator(w) != x.want {
			t.Error(x)
		}
	}
}
