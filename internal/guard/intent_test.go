package guard

import (
	"slices"
	"strings"
	"testing"
)

func TestParseAndNormalizeSecurityIntent(t *testing.T) {
	t.Parallel()
	const sample = `
apiVersion: diamondkube.io/v1alpha1
kind: SecurityIntent
metadata:
  name: production
  labels:
    env: prod
spec:
  scope:
    namespaces:
      - payments
      - orders
      - payments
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
`
	intent, err := ParseSecurityIntent([]byte(sample))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(intent.Spec.Scope.Namespaces, []string{"orders", "payments"}) {
		t.Fatalf("namespaces not sorted/deduped: %v", intent.Spec.Scope.Namespaces)
	}
	if intent.Spec.Protection.Admission != IntentAdmissionStrict || intent.Spec.Remediation.Mode != IntentRemediationApprovalRequired {
		t.Fatalf("unexpected intent: %+v", intent)
	}

	// Normalization must be idempotent and produce identical canonical digests across equivalent inputs.
	reordered := `
kind: SecurityIntent
apiVersion: diamondkube.io/v1alpha1
spec:
  remediation: {mode: approval-required}
  exceptions: {policy: explicit}
  protection:
    supplyChain: verified
    runtime: restricted
    identity: required
    network: default-deny
    admission: strict
  scope:
    namespaces: [orders, payments]
metadata:
  labels: {env: prod}
  name: production
`
	other, err := ParseSecurityIntent([]byte(reordered))
	if err != nil {
		t.Fatal(err)
	}
	d1, err := intent.Digest()
	if err != nil {
		t.Fatal(err)
	}
	d2, err := other.Digest()
	if err != nil {
		t.Fatal(err)
	}
	if d1 != d2 {
		t.Fatalf("equivalent intents produced different digests: %s vs %s", d1, d2)
	}

	out, err := intent.YAML()
	if err != nil {
		t.Fatal(err)
	}
	roundTrip, err := ParseSecurityIntent(out)
	if err != nil {
		t.Fatal(err)
	}
	d3, err := roundTrip.Digest()
	if err != nil || d3 != d1 {
		t.Fatalf("YAML round-trip changed digest: %s vs %s (err=%v)", d3, d1, err)
	}
}

func TestSecurityIntentDefaultsAndDigestEquality(t *testing.T) {
	t.Parallel()
	minimal, err := ParseSecurityIntent([]byte(`
apiVersion: diamondkube.io/v1alpha1
kind: SecurityIntent
metadata:
  name: dev
spec: {}
`))
	if err != nil {
		t.Fatal(err)
	}
	if minimal.Spec.Protection.Admission != IntentAdmissionBaseline ||
		minimal.Spec.Protection.Network != IntentNetworkOff ||
		minimal.Spec.Protection.Identity != IntentIdentityOff ||
		minimal.Spec.Protection.Runtime != IntentRuntimeOff ||
		minimal.Spec.Protection.SupplyChain != IntentSupplyChainOff ||
		minimal.Spec.Exceptions.Policy != IntentExceptionsExplicit ||
		minimal.Spec.Remediation.Mode != IntentRemediationObserve {
		t.Fatalf("unexpected defaults: %+v", minimal.Spec)
	}

	explicit := *minimal
	d1, err := minimal.Digest()
	if err != nil {
		t.Fatal(err)
	}
	d2, err := explicit.Digest()
	if err != nil || d1 != d2 {
		t.Fatalf("explicit defaults changed digest: %s vs %s (err=%v)", d1, d2, err)
	}
}

func TestSecurityIntentRejectsInvalidInputs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "unknown field",
			yaml: "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityIntent\nmetadata: {name: prod}\nspec:\n  protection: {admisison: strict}\n",
			want: "invalid",
		},
		{
			name: "wrong apiVersion",
			yaml: "apiVersion: example.io/v1\nkind: SecurityIntent\nmetadata: {name: prod}\nspec: {}\n",
			want: "apiVersion",
		},
		{
			name: "wrong kind",
			yaml: "apiVersion: diamondkube.io/v1alpha1\nkind: Policy\nmetadata: {name: prod}\nspec: {}\n",
			want: "kind",
		},
		{
			name: "bad name",
			yaml: "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityIntent\nmetadata: {name: Prod_1}\nspec: {}\n",
			want: "metadata.name",
		},
		{
			name: "overlapping namespaces",
			yaml: "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityIntent\nmetadata: {name: prod}\nspec:\n  scope: {namespaces: [payments], excludeNamespaces: [payments]}\n",
			want: "both included and excluded",
		},
		{
			name: "invalid namespace",
			yaml: "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityIntent\nmetadata: {name: prod}\nspec:\n  scope: {namespaces: [PAYMENTS]}\n",
			want: "invalid namespace",
		},
		{
			name: "invalid admission",
			yaml: "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityIntent\nmetadata: {name: prod}\nspec:\n  protection: {admission: extreme}\n",
			want: "admission",
		},
		{
			name: "invalid remediation mode",
			yaml: "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityIntent\nmetadata: {name: prod}\nspec:\n  remediation: {mode: yolo}\n",
			want: "remediation.mode",
		},
		{
			name: "invalid label control char",
			yaml: "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityIntent\nmetadata:\n  name: prod\n  labels: {env: \"prod\\nbad\"}\nspec: {}\n",
			want: "control characters",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseSecurityIntent([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
	var nilIntent *SecurityIntent
	if err := nilIntent.Validate(); err == nil {
		t.Fatal("expected nil intent validation error")
	}
}
