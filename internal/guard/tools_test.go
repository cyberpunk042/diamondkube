package guard

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/intstr"
	"sigs.k8s.io/yaml"
)

func toolApp(ns, name, image string, env ...any) Workload {
	return Workload{Namespace: ns, Name: name, Pod: map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"image": image, "env": env}}}}}
}

func object(t *testing.T, text string) unstructured.Unstructured {
	t.Helper()
	var o unstructured.Unstructured
	if err := yaml.Unmarshal([]byte(text), &o.Object); err != nil {
		t.Fatal(err)
	}
	return o
}

func TestRecognisesTools(t *testing.T) {
	t.Parallel()
	for image, want := range map[string]string{
		"quay.io/jetstack/cert-manager-controller:v1.20.0": certManager,
		"hashicorp/vault:2.2.2":                            vault,
		"mirror.local:5000/hashicorp/vault-k8s@sha256:abc": vault,
		"traefik:v3": "Traefik",
		"registry.k8s.io/ingress-nginx/controller:v1@sha256:abc": "ingress-nginx",
		"shop/not-traefik:1": "",
		"shop/vault":         "",
	} {
		got := ""
		if x := toolOf(toolApp("a", "a", image)); x != nil {
			got = x.name
		}
		if got != want {
			t.Errorf("%s: %q, want %q", image, got, want)
		}
	}
}

func toolNetwork(ws ...Workload) *Network {
	n := denyNetwork()
	n.services["vault/vault"] = service("vault", "vault", corev1.ServicePort{Port: 8200, Protocol: "TCP", TargetPort: intstr.FromInt32(8200)})
	n.spaces = nil
	n.findTools(ws)
	return n
}

func exitsOf(n *Network, ns string) string {
	l, _ := n.exits(ns, false, false)
	b, _ := json.Marshal(l)
	return string(b)
}

func TestCertManagerNeeds(t *testing.T) {
	t.Parallel()
	cm := toolApp("certs", "cert-manager", "quay.io/jetstack/cert-manager-controller:v1")
	at := []string{"spec"}

	n := toolNetwork(cm)
	n.configured(certManager, at, object(t, `{kind: Issuer, metadata: {name: own}, spec: {selfSigned: {}}}`))
	n.configured(certManager, at, object(t, `{kind: Issuer, metadata: {name: pki}, spec: {vault: {server: "http://vault.vault.svc:8200", path: pki/sign/shop}}}`))
	if s := exitsOf(n, "certs"); strings.Contains(s, "outside") || !strings.Contains(s, "vault in vault") || n.solver {
		t.Errorf("it needs Vault and nothing outside: %s", s)
	}
	if len(n.uses["vault/vault"]) != 1 || n.uses["vault/vault"][0].from != "certs" {
		t.Errorf("Vault must accept cert-manager: %+v", n.uses)
	}

	front := service("web", "front", corev1.ServicePort{Port: 80, Protocol: "TCP"})
	front.Spec.Type = corev1.ServiceTypeLoadBalancer
	n.services["web/front"] = front
	n.configured(certManager, at, object(t, `{kind: ClusterIssuer, metadata: {name: le}, spec: {acme: {server: "https://acme-v02.api.letsencrypt.org/directory", solvers: [{http01: {ingress: {}}}]}}}`))
	if s := exitsOf(n, "certs"); !strings.Contains(s, "acme-v02.api.letsencrypt.org") || !strings.Contains(s, "front in web") || !n.solver || n.cloud["certs"] != "" {
		t.Errorf("solver %v, cloud %q: %s", n.solver, n.cloud["certs"], s)
	}
	_, ps := networkFor([]Workload{toolApp("web", "web", "shop/web")}, Choices{Network: NetworkSeparate}, n)
	if !slices.ContainsFunc(ps, func(o *unstructured.Unstructured) bool { return o.GetName() == solverPolicy }) {
		t.Error("the check of a certificate service can't get in, so the certificate would run out")
	}

	route53 := `{kind: Issuer, metadata: {name: dns}, spec: {acme: {server: "https://acme.example.com", solvers: [{dns01: {route53: {region: x%s}}}]}}}`
	n.configured(certManager, at, object(t, strings.Replace(route53, "%s", ", accessKeyID: a", 1)))
	if n.cloud["certs"] != "" {
		t.Error("it has a key of its own")
	}
	n.configured(certManager, at, object(t, strings.Replace(route53, "%s", "", 1)))
	if n.cloud["certs"] == "" {
		t.Error("it needs the cloud's credentials")
	}
}

func TestVaultNeeds(t *testing.T) {
	t.Parallel()
	injector := toolApp("vault", "vault-agent-injector", "hashicorp/vault-k8s:1", map[string]any{"name": "AGENT_INJECT_VAULT_ADDR", "value": "http://vault.vault.svc:8200"})
	wallet := toolApp("pay", "wallet", "shop/wallet")
	wallet.Annotations = map[string]string{"vault.hashicorp.com/agent-inject": "true"}
	ws := []Workload{injector, wallet, toolApp("web", "web", "shop/web")}
	n := toolNetwork(ws...)
	n.injected(ws)
	if u := n.uses["vault/vault"]; len(u) != 1 || u[0].from != "pay" || u[0].why != "wallet gets its secrets from Vault." {
		t.Errorf("only the wallet asked for secrets: %+v", u)
	}
	if n.tools["vault"].ask == "" || len(n.tools["vault"].needs) != 0 {
		t.Errorf("%+v", n.tools["vault"])
	}
	n.unseals("vault", "#seal \"awskms\" {}\nstorage \"raft\" {}")
	if len(n.tools["vault"].needs) != 0 {
		t.Error("that line is a comment")
	}
	n.unseals("vault", "seal \"awskms\" {}")
	if len(n.tools["vault"].needs) != 1 || n.cloud["vault"] == "" {
		t.Error("after a restart, Vault would stay closed")
	}
}

func TestSecretStoreNeeds(t *testing.T) {
	t.Parallel()
	at := []string{"spec", "provider"}
	n := toolNetwork(toolApp("eso", "eso", "ghcr.io/external-secrets/external-secrets:v1"))
	n.configured(externalStore, at, object(t, `{kind: SecretStore, metadata: {name: v}, spec: {provider: {vault: {server: "http://vault.vault.svc:8200"}}}}`))
	if s := exitsOf(n, "eso"); strings.Contains(s, "outside") || !strings.Contains(s, "vault in vault") {
		t.Error(s)
	}
	n.configured(externalStore, at, object(t, `{kind: SecretStore, metadata: {name: a}, spec: {provider: {aws: {service: SecretsManager}}}}`))
	if s := exitsOf(n, "eso"); !strings.Contains(s, "outside") || n.cloud["eso"] == "" {
		t.Error(s)
	}
}

func TestMetrics(t *testing.T) {
	t.Parallel()
	web := toolApp("web", "web", "shop/web")
	for name, x := range map[string]struct {
		collectors []string
		sure       bool
		want       string // who may collect, or "closed", or "left open"
	}{
		"nothing reads the mark":        {nil, false, "closed"},
		"a collector we can't find":     {nil, true, "left open"},
		"Prometheus in a namespace":     {[]string{"monitoring"}, false, "monitoring"},
		"Prometheus on the node itself": {[]string{""}, false, "left open"},
	} {
		n := toolNetwork()
		n.collectors = x.collectors
		n.metricsFrom("web", "It's marked.", x.sure)
		n.collected()
		rs, _ := networkFor([]Workload{web}, Choices{Network: NetworkSeparate}, n)
		got := "left open"
		if rs[0].Separate {
			got = "closed"
			if len(rs[0].Open) > 0 {
				got = strings.Join(rs[0].Open[0].From, ",")
			}
		}
		if got != x.want {
			t.Errorf("%s: %s, want %s", name, got, x.want)
		}
	}
}
