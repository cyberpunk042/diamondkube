package guard

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"

	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

// Schema identifiers for declarative, provider-independent security intent declarations.
const (
	IntentAPIVersion = "diamondkube.io/v1alpha1"
	IntentKind       = "SecurityIntent"
)

// Valid enum values for SecurityIntent specification fields.
const (
	IntentAdmissionOff      = "off"
	IntentAdmissionBaseline = "baseline"
	IntentAdmissionStrict   = "strict"

	IntentNetworkOff         = "off"
	IntentNetworkNamespace   = "namespace"
	IntentNetworkDefaultDeny = "default-deny"
	IntentNetworkPerApp      = "per-app"

	IntentIdentityOff      = "off"
	IntentIdentityOptional = "optional"
	IntentIdentityRequired = "required"

	IntentRuntimeOff        = "off"
	IntentRuntimeAudit      = "audit"
	IntentRuntimeRestricted = "restricted"

	IntentSupplyChainOff      = "off"
	IntentSupplyChainScanned  = "scanned"
	IntentSupplyChainVerified = "verified"

	IntentExceptionsNone     = "none"
	IntentExceptionsExplicit = "explicit"

	IntentRemediationObserve          = "observe"
	IntentRemediationRecommend        = "recommend"
	IntentRemediationApprovalRequired = "approval-required"
	IntentRemediationControlled       = "controlled"
)

// dnsLabel matches a valid Kubernetes DNS-1123 label (name or namespace).
var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?$`)

// SecurityIntent declares what an organization wants to protect independently of which
// enforcement tools (Kyverno, Cilium/Calico, Istio/Linkerd, KubeArmor/Tetragon) run in a cluster.
type SecurityIntent struct {
	APIVersion string         `json:"apiVersion"`
	Kind       string         `json:"kind"`
	Metadata   IntentMetadata `json:"metadata"`
	Spec       IntentSpec     `json:"spec"`
}

// IntentMetadata identifies a SecurityIntent declaration.
type IntentMetadata struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels,omitempty"`
}

// IntentSpec defines scope, desired protection posture, exception policy and remediation mode.
type IntentSpec struct {
	Scope       IntentScope       `json:"scope,omitempty"`
	Protection  IntentProtection  `json:"protection,omitempty"`
	Exceptions  IntentExceptions  `json:"exceptions,omitempty"`
	Remediation IntentRemediation `json:"remediation,omitempty"`
}

// IntentScope limits which namespaces an intent applies to. An empty Namespaces slice means
// cluster-wide scope minus ExcludeNamespaces.
type IntentScope struct {
	Namespaces        []string `json:"namespaces,omitempty"`
	ExcludeNamespaces []string `json:"excludeNamespaces,omitempty"`
}

// IntentProtection captures provider-independent protection levels across five domains.
type IntentProtection struct {
	Admission   string `json:"admission,omitempty"`
	Network     string `json:"network,omitempty"`
	Identity    string `json:"identity,omitempty"`
	Runtime     string `json:"runtime,omitempty"`
	SupplyChain string `json:"supplyChain,omitempty"`
}

// IntentExceptions controls whether workload exceptions are disallowed or explicitly managed.
type IntentExceptions struct {
	Policy string `json:"policy,omitempty"`
}

// IntentRemediation selects the default execution mode for reconciliation proposals.
type IntentRemediation struct {
	Mode string `json:"mode,omitempty"`
}

// validateEnum verifies value is either empty (defaulted later) or one of allowed.
func validateEnum(field, value string, allowed ...string) error {
	if value == "" || slices.Contains(allowed, value) {
		return nil
	}
	return fmt.Errorf("invalid %s %q", field, value)
}

// validateLabelMap rejects empty keys and control characters in metadata labels.
func validateLabelMap(labels map[string]string) error {
	for k, v := range labels {
		if k == "" {
			return errors.New("metadata.labels cannot contain an empty key")
		}
		for _, r := range k + v {
			if r < 0x20 || r == 0x7f {
				return fmt.Errorf("metadata.labels[%q] cannot contain control characters", k)
			}
		}
	}
	return nil
}

// canonicalNamespaces validates, deduplicates and sorts a list of namespace names.
func canonicalNamespaces(field string, list []string) ([]string, error) {
	if len(list) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(list))
	for _, ns := range list {
		if !dnsLabel.MatchString(ns) {
			return nil, fmt.Errorf("invalid namespace %q in %s", ns, field)
		}
		out = append(out, ns)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// Validate checks schema identifiers, metadata, namespace scopes and all enum values.
func (i *SecurityIntent) Validate() error {
	if i == nil {
		return errors.New("security intent is required")
	}
	if i.APIVersion != IntentAPIVersion {
		return fmt.Errorf("unsupported apiVersion %q (expected %q)", i.APIVersion, IntentAPIVersion)
	}
	if i.Kind != IntentKind {
		return fmt.Errorf("unsupported kind %q (expected %q)", i.Kind, IntentKind)
	}
	if !dnsLabel.MatchString(i.Metadata.Name) {
		return fmt.Errorf("invalid metadata.name %q", i.Metadata.Name)
	}
	if err := validateLabelMap(i.Metadata.Labels); err != nil {
		return err
	}
	inc, err := canonicalNamespaces("spec.scope.namespaces", i.Spec.Scope.Namespaces)
	if err != nil {
		return err
	}
	exc, err := canonicalNamespaces("spec.scope.excludeNamespaces", i.Spec.Scope.ExcludeNamespaces)
	if err != nil {
		return err
	}
	for _, ns := range inc {
		if slices.Contains(exc, ns) {
			return fmt.Errorf("namespace %q cannot be both included and excluded", ns)
		}
	}
	for _, check := range []struct {
		field   string
		value   string
		allowed []string
	}{
		{"spec.protection.admission", i.Spec.Protection.Admission, []string{IntentAdmissionOff, IntentAdmissionBaseline, IntentAdmissionStrict}},
		{"spec.protection.network", i.Spec.Protection.Network, []string{IntentNetworkOff, IntentNetworkNamespace, IntentNetworkDefaultDeny, IntentNetworkPerApp}},
		{"spec.protection.identity", i.Spec.Protection.Identity, []string{IntentIdentityOff, IntentIdentityOptional, IntentIdentityRequired}},
		{"spec.protection.runtime", i.Spec.Protection.Runtime, []string{IntentRuntimeOff, IntentRuntimeAudit, IntentRuntimeRestricted}},
		{"spec.protection.supplyChain", i.Spec.Protection.SupplyChain, []string{IntentSupplyChainOff, IntentSupplyChainScanned, IntentSupplyChainVerified}},
		{"spec.exceptions.policy", i.Spec.Exceptions.Policy, []string{IntentExceptionsNone, IntentExceptionsExplicit}},
		{"spec.remediation.mode", i.Spec.Remediation.Mode, []string{IntentRemediationObserve, IntentRemediationRecommend, IntentRemediationApprovalRequired, IntentRemediationControlled}},
	} {
		if err := validateEnum(check.field, check.value, check.allowed...); err != nil {
			return err
		}
	}
	return nil
}

// Normalize validates the intent and returns a deep copy with defaults filled and
// namespace lists sorted and deduplicated. Normalization is idempotent.
func (i *SecurityIntent) Normalize() (*SecurityIntent, error) {
	if err := i.Validate(); err != nil {
		return nil, err
	}
	inc, err := canonicalNamespaces("spec.scope.namespaces", i.Spec.Scope.Namespaces)
	if err != nil {
		return nil, err
	}
	exc, err := canonicalNamespaces("spec.scope.excludeNamespaces", i.Spec.Scope.ExcludeNamespaces)
	if err != nil {
		return nil, err
	}
	var labels map[string]string
	if len(i.Metadata.Labels) > 0 {
		labels = maps.Clone(i.Metadata.Labels)
	}
	return &SecurityIntent{
		APIVersion: i.APIVersion,
		Kind:       i.Kind,
		Metadata: IntentMetadata{
			Name:   i.Metadata.Name,
			Labels: labels,
		},
		Spec: IntentSpec{
			Scope: IntentScope{
				Namespaces:        inc,
				ExcludeNamespaces: exc,
			},
			Protection: IntentProtection{
				Admission:   cmp.Or(i.Spec.Protection.Admission, IntentAdmissionBaseline),
				Network:     cmp.Or(i.Spec.Protection.Network, IntentNetworkOff),
				Identity:    cmp.Or(i.Spec.Protection.Identity, IntentIdentityOff),
				Runtime:     cmp.Or(i.Spec.Protection.Runtime, IntentRuntimeOff),
				SupplyChain: cmp.Or(i.Spec.Protection.SupplyChain, IntentSupplyChainOff),
			},
			Exceptions: IntentExceptions{
				Policy: cmp.Or(i.Spec.Exceptions.Policy, IntentExceptionsExplicit),
			},
			Remediation: IntentRemediation{
				Mode: cmp.Or(i.Spec.Remediation.Mode, IntentRemediationObserve),
			},
		},
	}, nil
}

// Digest returns the hex SHA-256 of the normalized intent's canonical JSON encoding.
// Semantically equivalent intents produce identical digests regardless of input ordering.
func (i *SecurityIntent) Digest() (string, error) {
	norm, err := i.Normalize()
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(norm)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum), nil
}

// YAML returns the normalized intent marshaled as deterministic YAML.
func (i *SecurityIntent) YAML() ([]byte, error) {
	norm, err := i.Normalize()
	if err != nil {
		return nil, err
	}
	return yaml.Marshal(norm)
}

// ParseRawSecurityIntent strictly decodes YAML or JSON into a validated SecurityIntent without
// filling defaults. Use it for child layers passed to InheritIntent so omitted fields inherit.
func ParseRawSecurityIntent(b []byte) (*SecurityIntent, error) {
	j, err := yaml.YAMLToJSONStrict(b)
	if err != nil {
		return nil, fmt.Errorf("security intent is not valid YAML: %w", err)
	}
	intent := &SecurityIntent{}
	unknown, err := kjson.UnmarshalStrict(j, intent)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return nil, fmt.Errorf("security intent is invalid: %w", err)
	}
	if err := intent.Validate(); err != nil {
		return nil, err
	}
	return intent, nil
}

// ParseSecurityIntent strictly decodes YAML or JSON into a validated, normalized SecurityIntent.
// Unknown fields are rejected so typos can never silently fall back to weaker defaults.
func ParseSecurityIntent(b []byte) (*SecurityIntent, error) {
	intent, err := ParseRawSecurityIntent(b)
	if err != nil {
		return nil, err
	}
	return intent.Normalize()
}
