package guard

import (
	kubefake "k8s.io/client-go/kubernetes/fake"
	"slices"
	"strings"
	"testing"
)

func TestCompileIntentFullCapabilities(t *testing.T) {
	t.Parallel()
	intent, err := ParseSecurityIntent([]byte(`
apiVersion: diamondkube.io/v1alpha1
kind: SecurityIntent
metadata:
  name: production
spec:
  scope:
    namespaces: [payments, orders]
  protection:
    admission: strict
    network: default-deny
    identity: required
    runtime: restricted
    supplyChain: verified
  exceptions:
    policy: explicit
  remediation:
    mode: approval-required
`))
	if err != nil {
		t.Fatal(err)
	}
	facts := Facts{
		Keeper:  &keeper{name: "Tetragon"},
		Network: &Network{cilium: &cilium{}, istio: &istio{}},
	}
	caps := CapabilitiesFromFacts(facts, trivyOperator)
	if caps.Network != "cilium" || caps.Mesh != "istio" || caps.Runtime != "Tetragon" || caps.Scanner != trivyOperator {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}
	base := Choices{SignKey: "test-pub-key", Name: "acme"}
	compiled, err := CompileIntent(intent, caps, []string{"payments", "orders", "sandbox", "default"}, base)
	if err != nil {
		t.Fatal(err)
	}
	if !compiled.Convergable || len(compiled.Gaps) != 0 {
		t.Fatalf("expected convergable plan with no gaps, got %+v", compiled)
	}
	c := compiled.Choices
	if c.Profile != Production || c.Strictness != Enforce || c.Lock != LockOn ||
		c.Network != NetworkDeny || c.Mesh != MeshApp || c.Runtime != RuntimeBlock ||
		c.Images != "Signed" || c.Exploited != ExploitedNow || c.ScanFirst != ScanFirstOn ||
		c.Name != "acme" {
		t.Fatalf("unexpected compiled choices: %+v", c)
	}
	if !slices.Equal(c.AuditNamespaces, []string{"default", "sandbox"}) {
		t.Fatalf("unexpected audit namespaces: %v", c.AuditNamespaces)
	}
	if compiled.CompilerVersion != intentCompilerVersion || compiled.IntentDigest == "" {
		t.Fatalf("missing compiler metadata: %+v", compiled)
	}
}

func TestCompileIntentReportsCapabilityGaps(t *testing.T) {
	t.Parallel()
	intent, err := ParseSecurityIntent([]byte(`
apiVersion: diamondkube.io/v1alpha1
kind: SecurityIntent
metadata:
  name: strict-on-bare
spec:
  scope:
    excludeNamespaces: [legacy]
  protection:
    admission: strict
    network: per-app
    identity: required
    runtime: restricted
    supplyChain: verified
`))
	if err != nil {
		t.Fatal(err)
	}
	caps := CapabilitiesFromFacts(Facts{}, "")
	if caps.Network != "kubernetes" || caps.Mesh != "" || caps.Runtime != "" || caps.Scanner != "" {
		t.Fatalf("unexpected bare capabilities: %+v", caps)
	}
	compiled, err := CompileIntent(intent, caps, []string{"shop", "legacy"})
	if err != nil {
		t.Fatal(err)
	}
	if compiled.Convergable {
		t.Fatal("expected gaps on bare cluster")
	}
	if compiled.Choices.Network != NetworkApp {
		t.Fatalf("expected NetworkApp, got %s", compiled.Choices.Network)
	}
	if !slices.Equal(compiled.Choices.AuditNamespaces, []string{"legacy"}) {
		t.Fatalf("expected legacy excluded into audit namespaces, got %v", compiled.Choices.AuditNamespaces)
	}
	var domains []string
	for _, g := range compiled.Gaps {
		domains = append(domains, g.Domain)
	}
	joined := strings.Join(domains, ",")
	for _, want := range []string{"identity", "runtime", "supplyChain"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing gap for %s in %+v", want, compiled.Gaps)
		}
	}
	if _, err := CompileIntent(nil, caps, nil); err == nil {
		t.Fatal("expected nil intent rejection")
	}
}

func TestCompileLiveIntentWithoutBaseline(t *testing.T) {
	c := &Cluster{kube: kubefake.NewClientset()}
	intent, err := ParseSecurityIntent([]byte(`apiVersion: diamondkube.io/v1alpha1
kind: SecurityIntent
metadata: {name: bare}
spec:
  protection:
    admission: "off"
    network: "off"
    identity: "off"
    runtime: audit
    supplyChain: "off"
`))
	if err != nil {
		t.Fatal(err)
	}
	compiled, facts, err := c.CompileLiveIntent(t.Context(), intent, nil, nil, Choices{})
	if err != nil {
		t.Fatal(err)
	}
	if compiled.Convergable || compiled.Capabilities.Runtime != "" || compiled.Choices.Runtime != RuntimeOff || facts.Keeper != nil {
		t.Fatalf("missing runtime provider must be a gap: %+v", compiled)
	}
}
