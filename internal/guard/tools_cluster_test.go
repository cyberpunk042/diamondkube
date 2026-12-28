//go:build cluster

package guard

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The real cert-manager and Vault, installed by demo/tools.sh. Both get closed, and both must keep
// doing their work: for new pods and new certificates, not only for what already runs.
func TestToolsKeepWorking(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_TOOLS") == "" {
		t.Skip("needs demo/tools.sh")
	}
	c, ctx := testCluster(t)
	ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkDeny}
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
		t.Logf("%s %v: deny %v %s, separate %v %s, exits %v, open %v", n.Namespace, n.Tools, n.Deny, n.DenyWhy, n.Separate, n.SeparateWhy, n.Exits, n.Open)
		if !n.Deny || !n.Separate {
			t.Errorf("%s stays open", n.Namespace)
		}
	}
	_, r, err := c.Apply(ctx, ch, p.Digest, func(e Event) { t.Log(e.Message) })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := c.Restore(context.Background(), nil); err != nil {
			t.Error(err)
		}
	})

	kubectl(t, "", "rollout", "restart", "-n", "wallet", "deployment/wallet")
	kubectl(t, "", "rollout", "status", "-n", "wallet", "deployment/wallet", "--timeout=90s")
	out, err := exec.Command("kubectl", "--kubeconfig", os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG"), "exec", "-n", "wallet", "deployment/wallet", "-c", "wallet", "--", "cat", "/vault/secrets/pin").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "opened-by-vault") {
		t.Errorf("a new pod didn't get its secret from Vault: %v %s", err, out)
	}

	// Kubernetes asks cert-manager's webhook, cert-manager signs in to Vault, and Vault asks Kubernetes.
	kubectl(t, `{apiVersion: cert-manager.io/v1, kind: Certificate, metadata: {name: closed, namespace: wallet}, spec: {secretName: closed, duration: 1h, renewBefore: 30m, commonName: pay.shop.test, dnsNames: [pay.shop.test], issuerRef: {name: vault}}}`, "apply", "-f", "-")
	kubectl(t, "", "wait", "-n", "wallet", "certificate/closed", "--for=condition=Ready", "--timeout=60s")

	got := map[string]string{}
	ps, err := c.ProveNetwork(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range ps {
		t.Logf("%s/%s: %s: %s: %s", x.Namespace, x.App, x.Rule, x.Outcome, x.Detail)
		if x.Outcome != "not-tested" {
			got[x.Namespace+" "+x.Rule] = x.Outcome
		}
	}
	for _, k := range []string{"vault separate", "vault out", "wallet out"} {
		if got[k] != "blocked" {
			t.Errorf("%s: %q", k, got[k])
		}
	}

	v, err := readOnly(t, c).Review(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if s := v.Text("test"); !strings.Contains(s, "Still protected") || strings.Contains(s, "cut off") || strings.Contains(s, "used differently") {
		t.Error(s)
	}
	l, err := c.kube.NetworkingV1().NetworkPolicies("wallet").List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, x := range l.Items {
		found = found || x.Name == solverPolicy
	}
	if !found {
		t.Error("a certificate service couldn't check a site here")
	}
}
