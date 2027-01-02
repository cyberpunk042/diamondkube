package guard

import (
	"fmt"
	"slices"
	"strings"
)

// PlanImpact summarizes blast radius, GitOps handoffs, exposed workloads, and unknown effects
// for a RemediationPlan before human approval. It provides decision support, not proof.
type PlanImpact struct {
	AffectedNamespaces []string `json:"affectedNamespaces"`
	ClusterScopedSteps int      `json:"clusterScopedSteps"`
	DirectWriteSteps   int      `json:"directWriteSteps"`
	GitOpsSteps        int      `json:"gitOpsSteps"`
	ReviewOnlySteps    int      `json:"reviewOnlySteps"`
	ExposedApps        []string `json:"exposedApps"`
	AffectedPaths      int      `json:"affectedPaths"`
	UnknownEffects     []string `json:"unknownEffects"`
}

// Text formats the blast-radius summary for terminal review.
func (p *PlanImpact) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Impact: %d direct, %d gitops, %d review, %d cluster-scoped, %d namespaces.\n",
		p.DirectWriteSteps, p.GitOpsSteps, p.ReviewOnlySteps, p.ClusterScopedSteps, len(p.AffectedNamespaces))
	if len(p.ExposedApps) > 0 {
		fmt.Fprintf(&b, "  Exposed apps in scope: %s\n", strings.Join(p.ExposedApps, ", "))
	}
	if p.AffectedPaths > 0 {
		fmt.Fprintf(&b, "  Attack paths touching scope: %d\n", p.AffectedPaths)
	}
	for _, u := range p.UnknownEffects {
		fmt.Fprintf(&b, "  Unknown: %s\n", u)
	}
	return b.String()
}

// appNamespace extracts the namespace prefix from a "namespace/kind/name" or "namespace/name" identifier.
func appNamespace(id string) string {
	ns, _, ok := strings.Cut(id, "/")
	if !ok {
		return ""
	}
	return ns
}

// AnalyzePlanImpact computes deterministic blast-radius indicators for plan, optionally
// correlating affected namespaces against discovered internet exposure and attack paths.
func AnalyzePlanImpact(plan *RemediationPlan, paths *Paths) *PlanImpact {
	out := &PlanImpact{
		AffectedNamespaces: []string{},
		ExposedApps:        []string{},
		UnknownEffects:     []string{},
	}
	if plan == nil {
		out.UnknownEffects = append(out.UnknownEffects, "no remediation plan supplied")
		return out
	}
	nsSet := map[string]bool{}
	for _, step := range plan.Steps {
		ns := namespaceOfKey(step.Key)
		if ns == "" {
			out.ClusterScopedSteps++
		} else {
			nsSet[ns] = true
		}
		switch step.Action {
		case "create", "update", "delete":
			out.DirectWriteSteps++
		case "propose-git":
			out.GitOpsSteps++
		default:
			out.ReviewOnlySteps++
		}
		if step.Risk == RiskUnknown {
			out.UnknownEffects = append(out.UnknownEffects, fmt.Sprintf("%s has unknown risk (%s)", step.Key, step.Status))
		}
	}
	for ns := range nsSet {
		out.AffectedNamespaces = append(out.AffectedNamespaces, ns)
	}
	slices.Sort(out.AffectedNamespaces)

	if paths == nil {
		if len(plan.Steps) > 0 {
			out.UnknownEffects = append(out.UnknownEffects, "attack-path exposure data not supplied; workload reachability impact is unknown")
		}
		return out
	}
	inScope := func(app string) bool {
		if out.ClusterScopedSteps > 0 {
			return true
		}
		return nsSet[appNamespace(app)]
	}
	expSet := map[string]bool{}
	for _, app := range paths.Outside {
		if inScope(app) {
			expSet[app] = true
		}
	}
	for app := range expSet {
		out.ExposedApps = append(out.ExposedApps, app)
	}
	slices.Sort(out.ExposedApps)
	for _, p := range paths.Found {
		for _, st := range p.Steps {
			if inScope(st.App) {
				out.AffectedPaths++
				break
			}
		}
	}
	for _, u := range paths.Unsure {
		out.UnknownEffects = append(out.UnknownEffects, u)
	}
	return out
}
