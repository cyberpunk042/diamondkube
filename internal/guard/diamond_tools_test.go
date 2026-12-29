package guard

import (
	"slices"
	"testing"
)

func TestOnlyYourOwnAppsNeedYourSignature(t *testing.T) {
	ws := []Workload{toolApp("shop", "web", "mine.example/shop/web:1.0"), toolApp("shop", "cache", "docker.io/library/redis:8"),
		toolApp("trivy-system", "trivy-operator", "mirror.gcr.io/aquasec/trivy-operator:0.37.0")}
	mine, tools := unsigned(ws, []string{"mine.example/shop/"})
	if len(mine) != 1 || mine[0].Name != "cache" || !slices.Equal(tools, []string{"Trivy Operator"}) {
		t.Error(mine, tools)
	}
}

func TestOwnAccountWithoutCredentials(t *testing.T) {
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
