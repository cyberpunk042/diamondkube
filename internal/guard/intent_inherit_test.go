package guard

import (
	"slices"
	"strings"
	"testing"
)

func TestInheritIntentMonotonicAndStrict(t *testing.T) {
	t.Parallel()
	org := &SecurityIntent{
		APIVersion: IntentAPIVersion,
		Kind:       IntentKind,
		Metadata:   IntentMetadata{Name: "org", Labels: map[string]string{"tier": "org", "owner": "sec"}},
		Spec: IntentSpec{
			Scope: IntentScope{Namespaces: []string{"payments", "orders", "billing"}},
			Protection: IntentProtection{
				Admission:   IntentAdmissionBaseline,
				Network:     IntentNetworkDefaultDeny,
				Identity:    IntentIdentityOptional,
				Runtime:     IntentRuntimeAudit,
				SupplyChain: IntentSupplyChainScanned,
			},
			Exceptions:  IntentExceptions{Policy: IntentExceptionsExplicit},
			Remediation: IntentRemediation{Mode: IntentRemediationApprovalRequired},
		},
	}
	env := &SecurityIntent{
		APIVersion: IntentAPIVersion,
		Kind:       IntentKind,
		Metadata:   IntentMetadata{Name: "prod", Labels: map[string]string{"tier": "prod"}},
		Spec: IntentSpec{
			Scope: IntentScope{Namespaces: []string{"payments", "orders"}},
			Protection: IntentProtection{
				Admission: IntentAdmissionStrict,   // strengthened
				Network:   "",                      // inherited default-deny
				Runtime:   IntentRuntimeRestricted, // strengthened
			},
			Exceptions:  IntentExceptions{Policy: IntentExceptionsNone},      // tightened
			Remediation: IntentRemediation{Mode: IntentRemediationRecommend}, // more conservative
		},
	}
	cluster := &SecurityIntent{
		APIVersion: IntentAPIVersion,
		Kind:       IntentKind,
		Metadata:   IntentMetadata{Name: "eu-prod-1"},
		Spec: IntentSpec{
			Protection: IntentProtection{
				Identity:    IntentIdentityRequired,
				SupplyChain: IntentSupplyChainVerified,
			},
		},
	}

	got, err := InheritIntent(org, env, cluster)
	if err != nil {
		t.Fatal(err)
	}
	if got.Metadata.Name != "eu-prod-1" || got.Metadata.Labels["owner"] != "sec" || got.Metadata.Labels["tier"] != "prod" {
		t.Fatalf("unexpected metadata: %+v", got.Metadata)
	}
	if !slices.Equal(got.Spec.Scope.Namespaces, []string{"orders", "payments"}) {
		t.Fatalf("unexpected namespaces: %v", got.Spec.Scope.Namespaces)
	}
	p := got.Spec.Protection
	if p.Admission != IntentAdmissionStrict || p.Network != IntentNetworkDefaultDeny ||
		p.Identity != IntentIdentityRequired || p.Runtime != IntentRuntimeRestricted ||
		p.SupplyChain != IntentSupplyChainVerified || got.Spec.Exceptions.Policy != IntentExceptionsNone ||
		got.Spec.Remediation.Mode != IntentRemediationRecommend {
		t.Fatalf("unexpected merged spec: %+v", got.Spec)
	}

	// Reject weakening, autonomy escalation, excluding mandatory namespaces, and widening scope.
	for _, tc := range []struct {
		name  string
		child *SecurityIntent
		want  string
	}{
		{
			name: "explicitly weaken network to off",
			child: &SecurityIntent{
				APIVersion: IntentAPIVersion, Kind: IntentKind, Metadata: IntentMetadata{Name: "c"},
				Spec: IntentSpec{Protection: IntentProtection{Network: IntentNetworkOff}},
			},
			want: "weakens spec.protection.network",
		},
		{
			name: "weaken exceptions policy",
			child: &SecurityIntent{
				APIVersion: IntentAPIVersion, Kind: IntentKind, Metadata: IntentMetadata{Name: "c"},
				Spec: IntentSpec{Exceptions: IntentExceptions{Policy: IntentExceptionsExplicit}},
			},
			want: "weakens spec.exceptions.policy",
		},
		{
			name: "escalate autonomy",
			child: &SecurityIntent{
				APIVersion: IntentAPIVersion, Kind: IntentKind, Metadata: IntentMetadata{Name: "c"},
				Spec: IntentSpec{Remediation: IntentRemediation{Mode: IntentRemediationControlled}},
			},
			want: "escalates spec.remediation.mode",
		},
		{
			name: "exclude mandatory namespace",
			child: &SecurityIntent{
				APIVersion: IntentAPIVersion, Kind: IntentKind, Metadata: IntentMetadata{Name: "c"},
				Spec: IntentSpec{Scope: IntentScope{ExcludeNamespaces: []string{"payments"}}},
			},
			want: "excludes mandatory namespace",
		},
		{
			name: "widen namespace scope",
			child: &SecurityIntent{
				APIVersion: IntentAPIVersion, Kind: IntentKind, Metadata: IntentMetadata{Name: "c"},
				Spec: IntentSpec{Scope: IntentScope{Namespaces: []string{"sandbox"}}},
			},
			want: "outside parent scope",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := InheritIntent(org, env, tc.child); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
	if _, err := InheritIntent(); err == nil {
		t.Fatal("expected error for empty layers")
	}
	if _, err := InheritIntent(org, nil); err == nil {
		t.Fatal("expected error for nil child layer")
	}
}
