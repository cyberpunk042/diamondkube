package guard

import (
	"errors"
	"fmt"
	"maps"
	"slices"
)

// controlRank orders protection levels from weakest to strongest.
func controlRank(field, value string) int {
	switch field {
	case "spec.protection.admission":
		return slices.Index([]string{IntentAdmissionOff, IntentAdmissionBaseline, IntentAdmissionStrict}, value)
	case "spec.protection.network":
		return slices.Index([]string{IntentNetworkOff, IntentNetworkNamespace, IntentNetworkDefaultDeny, IntentNetworkPerApp}, value)
	case "spec.protection.identity":
		return slices.Index([]string{IntentIdentityOff, IntentIdentityOptional, IntentIdentityRequired}, value)
	case "spec.protection.runtime":
		return slices.Index([]string{IntentRuntimeOff, IntentRuntimeAudit, IntentRuntimeRestricted}, value)
	case "spec.protection.supplyChain":
		return slices.Index([]string{IntentSupplyChainOff, IntentSupplyChainScanned, IntentSupplyChainVerified}, value)
	case "spec.exceptions.policy":
		return slices.Index([]string{IntentExceptionsExplicit, IntentExceptionsNone}, value)
	default:
		return -1
	}
}

// autonomyRank orders remediation modes from least autonomous to most autonomous.
// Child layers may reduce autonomy, never escalate it above their parent baseline.
func autonomyRank(mode string) int {
	return slices.Index([]string{IntentRemediationObserve, IntentRemediationRecommend, IntentRemediationApprovalRequired, IntentRemediationControlled}, mode)
}

// mergeControl enforces monotonic strengthening: empty inherits parent, stronger upgrades,
// and an explicit weaker value is rejected rather than silently ignored.
func mergeControl(layer int, field, parent, child string) (string, error) {
	if child == "" {
		return parent, nil
	}
	if controlRank(field, child) < controlRank(field, parent) {
		return "", fmt.Errorf("layer %d weakens %s from %q to %q", layer, field, parent, child)
	}
	return child, nil
}

// InheritIntent composes ordered SecurityIntent layers (e.g. organization -> environment -> cluster).
// Lower layers may strengthen controls, tighten exception policy, and reduce remediation autonomy,
// but they can never silently weaken mandatory controls or widen autonomy above their parent.
// Layers are inspected before default-filling so an omitted field inherits while an explicit "off" fails.
func InheritIntent(layers ...*SecurityIntent) (*SecurityIntent, error) {
	if len(layers) == 0 || layers[0] == nil {
		return nil, errors.New("intent inheritance requires a base layer")
	}
	merged, err := layers[0].Normalize()
	if err != nil {
		return nil, fmt.Errorf("layer 0: %w", err)
	}
	for idx := 1; idx < len(layers); idx++ {
		child := layers[idx]
		if child == nil {
			return nil, fmt.Errorf("layer %d is nil", idx)
		}
		if err := child.Validate(); err != nil {
			return nil, fmt.Errorf("layer %d: %w", idx, err)
		}

		// Protection and exception controls may only stay equal or strengthen.
		if merged.Spec.Protection.Admission, err = mergeControl(idx, "spec.protection.admission", merged.Spec.Protection.Admission, child.Spec.Protection.Admission); err != nil {
			return nil, err
		}
		if merged.Spec.Protection.Network, err = mergeControl(idx, "spec.protection.network", merged.Spec.Protection.Network, child.Spec.Protection.Network); err != nil {
			return nil, err
		}
		if merged.Spec.Protection.Identity, err = mergeControl(idx, "spec.protection.identity", merged.Spec.Protection.Identity, child.Spec.Protection.Identity); err != nil {
			return nil, err
		}
		if merged.Spec.Protection.Runtime, err = mergeControl(idx, "spec.protection.runtime", merged.Spec.Protection.Runtime, child.Spec.Protection.Runtime); err != nil {
			return nil, err
		}
		if merged.Spec.Protection.SupplyChain, err = mergeControl(idx, "spec.protection.supplyChain", merged.Spec.Protection.SupplyChain, child.Spec.Protection.SupplyChain); err != nil {
			return nil, err
		}
		if merged.Spec.Exceptions.Policy, err = mergeControl(idx, "spec.exceptions.policy", merged.Spec.Exceptions.Policy, child.Spec.Exceptions.Policy); err != nil {
			return nil, err
		}

		// Remediation autonomy may only stay equal or become more conservative.
		if child.Spec.Remediation.Mode != "" {
			if autonomyRank(child.Spec.Remediation.Mode) > autonomyRank(merged.Spec.Remediation.Mode) {
				return nil, fmt.Errorf("layer %d escalates spec.remediation.mode from %q to %q", idx, merged.Spec.Remediation.Mode, child.Spec.Remediation.Mode)
			}
			merged.Spec.Remediation.Mode = child.Spec.Remediation.Mode
		}

		// Scope: child cannot exclude a namespace required by a parent layer, and cannot expand
		// an already-bounded namespace list.
		childExc, err := canonicalNamespaces("spec.scope.excludeNamespaces", child.Spec.Scope.ExcludeNamespaces)
		if err != nil {
			return nil, err
		}
		for _, ns := range childExc {
			if slices.Contains(merged.Spec.Scope.Namespaces, ns) {
				return nil, fmt.Errorf("layer %d excludes mandatory namespace %q", idx, ns)
			}
		}
		if len(childExc) > 0 {
			allExc := append(slices.Clone(merged.Spec.Scope.ExcludeNamespaces), childExc...)
			slices.Sort(allExc)
			merged.Spec.Scope.ExcludeNamespaces = slices.Compact(allExc)
		}
		childInc, err := canonicalNamespaces("spec.scope.namespaces", child.Spec.Scope.Namespaces)
		if err != nil {
			return nil, err
		}
		if len(childInc) > 0 {
			for _, ns := range childInc {
				if slices.Contains(merged.Spec.Scope.ExcludeNamespaces, ns) {
					return nil, fmt.Errorf("layer %d includes excluded namespace %q", idx, ns)
				}
			}
			if len(merged.Spec.Scope.Namespaces) > 0 {
				for _, ns := range childInc {
					if !slices.Contains(merged.Spec.Scope.Namespaces, ns) {
						return nil, fmt.Errorf("layer %d adds namespace %q outside parent scope", idx, ns)
					}
				}
			}
			merged.Spec.Scope.Namespaces = childInc
		}

		merged.Metadata.Name = child.Metadata.Name
		if len(child.Metadata.Labels) > 0 {
			if merged.Metadata.Labels == nil {
				merged.Metadata.Labels = map[string]string{}
			}
			maps.Copy(merged.Metadata.Labels, child.Metadata.Labels)
		}
	}
	return merged.Normalize()
}
