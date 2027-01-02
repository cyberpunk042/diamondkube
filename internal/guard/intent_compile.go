package guard

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
)

// intentCompilerVersion identifies the deterministic rules that compile SecurityIntent into Choices.
const intentCompilerVersion = 1

// IntentCapabilities captures the detected enforcement tools that affect intent compilation.
type IntentCapabilities struct {
	Network string `json:"network"`           // kubernetes, calico, or cilium
	Mesh    string `json:"mesh,omitempty"`    // istio, linkerd, or empty
	Runtime string `json:"runtime,omitempty"` // KubeArmor, Tetragon, or empty
	Scanner string `json:"scanner,omitempty"` // vulnerability scanner name, or empty
}

// IntentGap reports a desired SecurityIntent control that the cluster cannot satisfy as configured.
// Gaps are never downgraded silently into converged state.
type IntentGap struct {
	Domain  string `json:"domain"`
	Desired string `json:"desired"`
	Reason  string `json:"reason"`
}

// CompiledIntent is the deterministic output of compiling a SecurityIntent against cluster capabilities.
type CompiledIntent struct {
	IntentDigest    string             `json:"intentDigest"`
	CompilerVersion int                `json:"compilerVersion"`
	Capabilities    IntentCapabilities `json:"capabilities"`
	Choices         Choices            `json:"choices"`
	Gaps            []IntentGap        `json:"gaps"`
	Convergable     bool               `json:"convergable"`
}

// CapabilitiesFromFacts derives provider-independent capability names from cluster Facts and scanner name.
func CapabilitiesFromFacts(f Facts, scanner string) IntentCapabilities {
	caps := IntentCapabilities{
		Network: "kubernetes",
		Scanner: scanner,
	}
	if f.Network != nil {
		switch {
		case f.Network.cilium != nil:
			caps.Network = "cilium"
		case f.Network.calico || f.Network.calicoTrial:
			caps.Network = "calico"
		}
		switch {
		case f.Network.istio != nil:
			caps.Mesh = "istio"
		case f.Network.linkerd != nil:
			caps.Mesh = "linkerd"
		}
	}
	if f.Keeper != nil {
		caps.Runtime = f.Keeper.name
	}
	return caps
}

// Capabilities derives IntentCapabilities from pre-read Facts and this cluster's installed scanner.
func (c *Cluster) Capabilities(f Facts) IntentCapabilities {
	return CapabilitiesFromFacts(f, c.scanner())
}

// hasSigningConfig reports whether Choices supplies a complete signature-verification configuration.
func hasSigningConfig(c Choices) bool {
	return c.SignKey != "" || c.SignGitHub != "" || c.SignCert != ""
}

// CompileIntent deterministically maps a provider-independent SecurityIntent to concrete Choices
// for a cluster's detected capabilities. Optional base Choices carry non-intent settings such as
// branding, links, exceptions, or image-signing trust material.
func CompileIntent(intent *SecurityIntent, caps IntentCapabilities, namespaces []string, base ...Choices) (*CompiledIntent, error) {
	if intent == nil {
		return nil, errors.New("security intent is required")
	}
	norm, err := intent.Normalize()
	if err != nil {
		return nil, err
	}
	digest, err := norm.Digest()
	if err != nil {
		return nil, err
	}
	var out Choices
	if len(base) > 0 {
		out = base[0]
	}
	var gaps []IntentGap
	addGap := func(domain, desired, reason string) {
		gaps = append(gaps, IntentGap{Domain: domain, Desired: desired, Reason: reason})
	}

	switch norm.Spec.Protection.Admission {
	case IntentAdmissionOff:
		out.Profile, out.Strictness, out.Lock = Dev, AuditOnly, LockOff
	case IntentAdmissionBaseline:
		out.Profile, out.Strictness, out.Lock = Staging, Progressive, LockOn
	case IntentAdmissionStrict:
		out.Profile, out.Strictness, out.Lock = Production, Enforce, LockOn
	default:
		return nil, fmt.Errorf("unsupported admission intent %q", norm.Spec.Protection.Admission)
	}

	switch norm.Spec.Protection.Network {
	case IntentNetworkOff:
		out.Network = NetworkOff
	case IntentNetworkNamespace:
		out.Network = NetworkSeparate
	case IntentNetworkDefaultDeny:
		out.Network = NetworkDeny
	case IntentNetworkPerApp:
		out.Network = NetworkApp
	default:
		return nil, fmt.Errorf("unsupported network intent %q", norm.Spec.Protection.Network)
	}

	switch norm.Spec.Protection.Identity {
	case IntentIdentityOff:
		out.Mesh = MeshOff
	case IntentIdentityOptional:
		if caps.Mesh == "" {
			out.Mesh = MeshOff
			addGap("identity", IntentIdentityOptional, "no supported service mesh (Istio or Linkerd) is installed")
		} else {
			out.Mesh = MeshEncrypt
		}
	case IntentIdentityRequired:
		if caps.Mesh == "" {
			out.Mesh = MeshOff
			addGap("identity", IntentIdentityRequired, "no supported service mesh (Istio or Linkerd) is installed")
		} else {
			out.Mesh = MeshApp
		}
	default:
		return nil, fmt.Errorf("unsupported identity intent %q", norm.Spec.Protection.Identity)
	}

	switch norm.Spec.Protection.Runtime {
	case IntentRuntimeOff:
		out.Runtime = RuntimeOff
	case IntentRuntimeAudit:
		if caps.Runtime == "" {
			out.Runtime = RuntimeOff
			addGap("runtime", IntentRuntimeAudit, "no supported runtime guard (KubeArmor or Tetragon) is installed")
		} else {
			out.Runtime = RuntimeWatch
		}
	case IntentRuntimeRestricted:
		if caps.Runtime == "" {
			out.Runtime = RuntimeOff
			addGap("runtime", IntentRuntimeRestricted, "no supported runtime guard (KubeArmor or Tetragon) is installed")
		} else {
			out.Runtime = RuntimeBlock
		}
	default:
		return nil, fmt.Errorf("unsupported runtime intent %q", norm.Spec.Protection.Runtime)
	}

	switch norm.Spec.Protection.SupplyChain {
	case IntentSupplyChainOff:
		out.Images, out.Exploited, out.ScanFirst = "Off", ExploitedOff, ScanFirstOff
	case IntentSupplyChainScanned:
		if out.Images == "" {
			out.Images = "Off"
		}
		if caps.Scanner == "" {
			out.Exploited, out.ScanFirst = ExploitedOff, ScanFirstOff
			addGap("supplyChain", IntentSupplyChainScanned, "no vulnerability scanner is installed")
		} else {
			out.Exploited, out.ScanFirst = ExploitedLater, ScanFirstOn
		}
	case IntentSupplyChainVerified:
		if caps.Scanner == "" {
			out.Exploited, out.ScanFirst = ExploitedOff, ScanFirstOff
			addGap("supplyChain", IntentSupplyChainVerified, "no vulnerability scanner is installed")
		} else {
			out.Exploited, out.ScanFirst = ExploitedNow, ScanFirstOn
		}
		if hasSigningConfig(out) {
			out.Images = "Signed"
		} else {
			out.Images = "Off"
			addGap("supplyChain", IntentSupplyChainVerified, "no image-signing trust material (key, GitHub issuer, or certificate) was provided")
		}
	default:
		return nil, fmt.Errorf("unsupported supplyChain intent %q", norm.Spec.Protection.SupplyChain)
	}

	// Scope applies via AuditNamespaces: namespaces outside the declared scope are only observed.
	auditSet := map[string]bool{}
	for _, ns := range out.AuditNamespaces {
		auditSet[ns] = true
	}
	if len(norm.Spec.Scope.Namespaces) > 0 {
		for _, ns := range namespaces {
			if !slices.Contains(norm.Spec.Scope.Namespaces, ns) {
				auditSet[ns] = true
			}
		}
	}
	for _, ns := range norm.Spec.Scope.ExcludeNamespaces {
		auditSet[ns] = true
	}
	out.AuditNamespaces = make([]string, 0, len(auditSet))
	for ns := range auditSet {
		out.AuditNamespaces = append(out.AuditNamespaces, ns)
	}
	slices.Sort(out.AuditNamespaces)

	if gaps == nil {
		gaps = []IntentGap{}
	}
	return &CompiledIntent{
		IntentDigest:    digest,
		CompilerVersion: intentCompilerVersion,
		Capabilities:    caps,
		Choices:         out,
		Gaps:            gaps,
		Convergable:     len(gaps) == 0,
	}, nil
}

// CompileLiveIntent reads the facts required by the desired intent, even when
// no applied record exists or the desired protection differs from the baseline.
// The provisional compilation only selects read paths and is never executed.
func (c *Cluster) CompileLiveIntent(ctx context.Context, intent *SecurityIntent, ws []Workload, namespaces []string, base Choices) (*CompiledIntent, Facts, error) {
	probe, err := CompileIntent(intent, IntentCapabilities{Network: "kubernetes", Mesh: "istio", Runtime: "KubeArmor", Scanner: c.scanner()}, namespaces, base)
	if err != nil {
		return nil, Facts{}, err
	}
	facts, err := c.Facts(ctx, ws, probe.Choices)
	if err != nil {
		return nil, Facts{}, err
	}
	caps := c.Capabilities(facts)
	// keeper() supplies a suggested implementation even if none is installed.
	if facts.Keeper != nil && !c.serves(facts.Keeper.gvr) {
		caps.Runtime = ""
	}
	compiled, err := CompileIntent(intent, caps, namespaces, base)
	if err != nil {
		return nil, Facts{}, err
	}
	if !reflect.DeepEqual(probe.Choices, compiled.Choices) {
		facts, err = c.Facts(ctx, ws, compiled.Choices)
		if err != nil {
			return nil, Facts{}, err
		}
	}
	return compiled, facts, nil
}
