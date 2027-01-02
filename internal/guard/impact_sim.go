package guard

import (
	"fmt"
	"slices"
	"strings"
)

const simulationDisclaimer = "Simulation provides decision support only; verify effective enforcement on the cluster."

// SimulatedStepEffect describes the graph-backed impact prediction for one remediation step.
type SimulatedStepEffect struct {
	Key                 string   `json:"key"`
	Action              string   `json:"action"`
	Namespace           string   `json:"namespace,omitempty"`
	AffectedWorkloads   []string `json:"affectedWorkloads"`
	ExposedWorkloads    []string `json:"exposedWorkloads"`
	VulnerableWorkloads []string `json:"vulnerableWorkloads"`
	CloudIdentities     []string `json:"cloudIdentities"`
	AILethalWorkloads   []string `json:"aiLethalWorkloads"`
	RiskNotes           []string `json:"riskNotes,omitempty"`
}

// PlanSimulation summarizes graph-derived predicted effects across a RemediationPlan
// before approval. Effects that cannot be evaluated are reported in UnknownEffects.
type PlanSimulation struct {
	Effects             []SimulatedStepEffect `json:"effects"`
	TotalWorkloads      int                   `json:"totalWorkloads"`
	ExposedWorkloads    int                   `json:"exposedWorkloads"`
	VulnerableWorkloads int                   `json:"vulnerableWorkloads"`
	CloudIdentities     int                   `json:"cloudIdentities"`
	AILethalWorkloads   int                   `json:"aiLethalWorkloads"`
	UnknownEffects      []string              `json:"unknownEffects"`
	Disclaimer          string                `json:"disclaimer"`
}

// Text formats the simulated plan impact for operator review.
func (s *PlanSimulation) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Simulated impact: %d workloads (%d exposed, %d vulnerable, %d AI-trifecta), %d cloud roles across %d step(s).\n",
		s.TotalWorkloads, s.ExposedWorkloads, s.VulnerableWorkloads, s.AILethalWorkloads, s.CloudIdentities, len(s.Effects))
	for _, ef := range s.Effects {
		fmt.Fprintf(&b, "  %-8s %s (workloads=%d exposed=%d vuln=%d cloud=%d)\n",
			ef.Action, ef.Key, len(ef.AffectedWorkloads), len(ef.ExposedWorkloads), len(ef.VulnerableWorkloads), len(ef.CloudIdentities))
		for _, note := range ef.RiskNotes {
			fmt.Fprintf(&b, "           note: %s\n", note)
		}
	}
	for _, u := range s.UnknownEffects {
		fmt.Fprintf(&b, "  Unknown: %s\n", u)
	}
	fmt.Fprintf(&b, "Note: %s\n", s.Disclaimer)
	return b.String()
}

// SimulatePlanImpact traces every proposed remediation step through graph relationships
// (exposure, exploited vulnerabilities, cloud IAM reach, and AI lethal trifecta) without
// claiming proof of runtime behavior.
func SimulatePlanImpact(plan *RemediationPlan, graph *SecurityGraph) *PlanSimulation {
	out := &PlanSimulation{
		Effects:        []SimulatedStepEffect{},
		UnknownEffects: []string{},
		Disclaimer:     simulationDisclaimer,
	}
	if plan == nil {
		out.UnknownEffects = append(out.UnknownEffects, "no remediation plan supplied")
		return out
	}
	if graph == nil {
		if len(plan.Steps) > 0 {
			out.UnknownEffects = append(out.UnknownEffects, "security graph not supplied; workload, identity and vulnerability impact cannot be simulated")
		}
		return out
	}

	byID := map[string]GraphNode{}
	for _, n := range graph.Nodes {
		byID[n.ID] = n
	}
	exposed := map[string]bool{}
	vuln := map[string]bool{}
	aiLethal := map[string]bool{}
	for _, e := range graph.Edges {
		switch e.Relation {
		case EdgeExposes:
			if byID[e.To].Kind == NodeWorkload {
				exposed[e.To] = true
			}
		case EdgeVulnerableTo:
			if byID[e.From].Kind == NodeWorkload {
				vuln[e.From] = true
			}
		case EdgeAIExposure:
			if byID[e.From].Kind == NodeWorkload {
				aiLethal[e.From] = true
			}
		}
	}

	allWorkloads := map[string]bool{}
	allExposed := map[string]bool{}
	allVuln := map[string]bool{}
	allCloud := map[string]bool{}
	allAI := map[string]bool{}

	for _, step := range plan.Steps {
		ns := namespaceOfKey(step.Key)
		ef := SimulatedStepEffect{
			Key:                 step.Key,
			Action:              step.Action,
			Namespace:           ns,
			AffectedWorkloads:   []string{},
			ExposedWorkloads:    []string{},
			VulnerableWorkloads: []string{},
			CloudIdentities:     []string{},
			AILethalWorkloads:   []string{},
		}
		for _, n := range graph.Nodes {
			if n.Kind != NodeWorkload || (ns != "" && n.Namespace != ns) {
				continue
			}
			ef.AffectedWorkloads = append(ef.AffectedWorkloads, n.ID)
			allWorkloads[n.ID] = true
			if exposed[n.ID] {
				ef.ExposedWorkloads = append(ef.ExposedWorkloads, n.ID)
				allExposed[n.ID] = true
			}
			if vuln[n.ID] {
				ef.VulnerableWorkloads = append(ef.VulnerableWorkloads, n.ID)
				allVuln[n.ID] = true
			}
			if aiLethal[n.ID] {
				ef.AILethalWorkloads = append(ef.AILethalWorkloads, n.ID)
				allAI[n.ID] = true
			}
			for _, reach := range graph.BlastRadius(n.ID) {
				if byID[reach].Kind == NodeCloudRole {
					ef.CloudIdentities = append(ef.CloudIdentities, reach)
					allCloud[reach] = true
				}
			}
		}
		slices.Sort(ef.AffectedWorkloads)
		slices.Sort(ef.ExposedWorkloads)
		slices.Sort(ef.VulnerableWorkloads)
		ef.CloudIdentities = slices.Compact(sortedCopy(ef.CloudIdentities))
		slices.Sort(ef.AILethalWorkloads)

		if step.Action == "delete" && len(ef.ExposedWorkloads) > 0 {
			ef.RiskNotes = append(ef.RiskNotes, "deleting policy may expose internet-reachable workloads")
		}
		if step.Action == "propose-git" {
			ef.RiskNotes = append(ef.RiskNotes, "change must go through the authoritative GitOps repository")
		}
		if ns == "" {
			ef.RiskNotes = append(ef.RiskNotes, "cluster-wide policy change affects all namespaces")
		}
		if len(ef.CloudIdentities) > 0 {
			ef.RiskNotes = append(ef.RiskNotes, "workloads in scope reach cloud IAM roles")
		}
		if len(ef.AILethalWorkloads) > 0 {
			ef.RiskNotes = append(ef.RiskNotes, "workloads in scope exhibit the AI lethal trifecta")
		}
		out.Effects = append(out.Effects, ef)
	}
	out.TotalWorkloads = len(allWorkloads)
	out.ExposedWorkloads = len(allExposed)
	out.VulnerableWorkloads = len(allVuln)
	out.CloudIdentities = len(allCloud)
	out.AILethalWorkloads = len(allAI)
	return out
}

// sortedCopy returns a sorted copy of s without mutating the caller's slice.
func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}
