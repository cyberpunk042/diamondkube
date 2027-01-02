package guard

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// FleetClusterSnapshot captures one cluster's read-only security posture, reconciliation
// state, effective assurance tier, and compliance-supporting evidence.
type FleetClusterSnapshot struct {
	Context        string            `json:"context"`
	Reconciliation string            `json:"reconciliation,omitempty"`
	DriftCount     int               `json:"driftCount,omitempty"`
	LowestLevel    string            `json:"lowestLevel,omitempty"`
	Gaps           int               `json:"gaps,omitempty"`
	Posture        *EffectivePosture `json:"posture,omitempty"`
	Compliance     *ComplianceReport `json:"compliance,omitempty"`
	Problem        string            `json:"problem,omitempty"`
}

// FleetComplianceControl aggregates one compliance control's status counts across the fleet.
type FleetComplianceControl struct {
	ID     string         `json:"id"`
	Title  string         `json:"title"`
	Domain string         `json:"domain,omitempty"`
	Counts map[string]int `json:"counts"`
}

// FleetPostureReport summarizes security posture, drift, weakest clusters, and
// cross-cluster compliance evidence across a fleet.
type FleetPostureReport struct {
	At           time.Time                `json:"at"`
	IntentDigest string                   `json:"intentDigest,omitempty"`
	Clusters     []FleetClusterSnapshot   `json:"clusters"`
	Total        int                      `json:"total"`
	Reachable    int                      `json:"reachable"`
	Unreachable  int                      `json:"unreachable"`
	Converged    int                      `json:"converged"`
	Drifted      int                      `json:"drifted"`
	LowestLevel  string                   `json:"lowestLevel"`
	Weakest      []string                 `json:"weakest,omitempty"`
	Controls     []FleetComplianceControl `json:"controls,omitempty"`
	Disclaimer   string                   `json:"disclaimer"`
}

// Text formats the fleet posture report for terminal output.
func (r *FleetPostureReport) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Fleet posture: %d/%d reachable, %d converged, %d drifted, lowest=%s\n",
		r.Reachable, r.Total, r.Converged, r.Drifted, r.LowestLevel)
	if len(r.Weakest) > 0 {
		fmt.Fprintf(&b, "Weakest cluster(s): %s\n", strings.Join(r.Weakest, ", "))
	}
	for _, c := range r.Clusters {
		if c.Problem != "" {
			fmt.Fprintf(&b, "  %-20s unreachable (%s)\n", c.Context, c.Problem)
			continue
		}
		fmt.Fprintf(&b, "  %-20s %-18s level=%-12s drift=%d gaps=%d\n",
			c.Context, c.Reconciliation, c.LowestLevel, c.DriftCount, c.Gaps)
	}
	if len(r.Controls) > 0 {
		b.WriteString("Cross-cluster compliance evidence:\n")
		for _, ctrl := range r.Controls {
			fmt.Fprintf(&b, "  %-10s verified=%d partial=%d not-eval=%d admin=%d (%s)\n",
				ctrl.ID,
				ctrl.Counts[ComplianceVerified],
				ctrl.Counts[CompliancePartial],
				ctrl.Counts[ComplianceNotEvaluated],
				ctrl.Counts[ComplianceAdministrative],
				ctrl.Title)
		}
	}
	fmt.Fprintf(&b, "Note: %s\n", r.Disclaimer)
	return b.String()
}

// AggregateFleetPosture deterministically combines per-cluster snapshots into a fleet-wide
// posture and compliance evidence summary. Unreachable clusters force LowestLevel to unknown
// if no cluster is reachable, and are always counted explicitly.
func AggregateFleetPosture(snapshots []FleetClusterSnapshot, intentDigest string, now time.Time) (*FleetPostureReport, error) {
	if intentDigest != "" && !validFingerprint(intentDigest) {
		return nil, errors.New("fleet posture intentDigest must be a valid SHA-256 digest")
	}
	at := now.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	cloned := make([]FleetClusterSnapshot, len(snapshots))
	copy(cloned, snapshots)
	slices.SortFunc(cloned, func(a, b FleetClusterSnapshot) int {
		if (a.Problem == "") != (b.Problem == "") {
			if a.Problem == "" {
				return -1
			}
			return 1
		}
		if ar, br := assuranceRank(a.LowestLevel), assuranceRank(b.LowestLevel); ar != br {
			return ar - br
		}
		return strings.Compare(a.Context, b.Context)
	})

	rep := &FleetPostureReport{
		At:           at,
		IntentDigest: intentDigest,
		Clusters:     cloned,
		Total:        len(cloned),
		LowestLevel:  AssuranceUnknown,
		Disclaimer:   complianceDisclaimer,
	}
	ctrlMap := map[string]*FleetComplianceControl{}
	bestRank := -1

	for _, s := range cloned {
		if s.Problem != "" {
			rep.Unreachable++
			continue
		}
		rep.Reachable++
		if s.Reconciliation == ThreeWayConverged && s.DriftCount == 0 && s.Gaps == 0 {
			rep.Converged++
		} else if s.DriftCount > 0 || (s.Reconciliation != "" && s.Reconciliation != ThreeWayConverged) {
			rep.Drifted++
		}
		lvl := s.LowestLevel
		if lvl == "" {
			lvl = AssuranceUnknown
		}
		rank := assuranceRank(lvl)
		if bestRank < 0 || rank < bestRank {
			bestRank = rank
			rep.LowestLevel = lvl
			rep.Weakest = []string{s.Context}
		} else if rank == bestRank {
			rep.Weakest = append(rep.Weakest, s.Context)
		}
		if s.Compliance != nil {
			for _, res := range s.Compliance.Results {
				entry, ok := ctrlMap[res.ID]
				if !ok {
					entry = &FleetComplianceControl{
						ID:     res.ID,
						Title:  res.Title,
						Domain: res.Domain,
						Counts: map[string]int{},
					}
					ctrlMap[res.ID] = entry
				}
				entry.Counts[res.Status]++
			}
		}
	}
	if rep.Unreachable > 0 && rep.Reachable == 0 {
		rep.LowestLevel = AssuranceUnknown
	}
	for _, entry := range ctrlMap {
		rep.Controls = append(rep.Controls, *entry)
	}
	slices.SortFunc(rep.Controls, func(a, b FleetComplianceControl) int {
		return strings.Compare(a.ID, b.ID)
	})
	return rep, nil
}

// CollectFleetPosture inspects each cluster context strictly read-only with bounded
// concurrency (reusing atOnce and the orphans semaphore), evaluates three-way reconciliation,
// effective assurance, and optional compliance evidence, and returns an aggregated report.
func CollectFleetPosture(ctx context.Context, kubeconfig string, contexts []string, intent *SecurityIntent, saved *Record, pack *CompliancePack, now time.Time) (*FleetPostureReport, error) {
	var intentDigest string
	if intent != nil {
		var err error
		if intentDigest, err = intent.Digest(); err != nil {
			return nil, err
		}
	}
	snaps := make([]FleetClusterSnapshot, len(contexts))
	var wg sync.WaitGroup
	turn := make(chan struct{}, atOnce)
	for i, name := range contexts {
		wg.Go(func() {
			turn <- struct{}{}
			defer func() { <-turn }()
			cctx, cancel := context.WithTimeout(ctx, patience)
			defer cancel()
			select {
			case orphans <- struct{}{}:
			default:
				snaps[i] = FleetClusterSnapshot{
					Context: name,
					Problem: fmt.Sprintf("Its sign-in helper is stuck, and %d are already stuck: skipped.", maxOrphans),
				}
				return
			}
			type result struct {
				snap FleetClusterSnapshot
				err  error
			}
			done := make(chan result, 1)
			go func() {
				defer func() { <-orphans }()
				s, err := observeFleetCluster(cctx, kubeconfig, name, intent, saved, pack, now)
				done <- result{s, err}
			}()
			res := result{err: context.DeadlineExceeded}
			select {
			case res = <-done:
			case <-cctx.Done():
			}
			if res.err != nil {
				snaps[i] = FleetClusterSnapshot{Context: name, Problem: whyNot(res.err)}
				return
			}
			snaps[i] = res.snap
		})
	}
	wg.Wait()
	return AggregateFleetPosture(snaps, intentDigest, now)
}

// observeFleetCluster performs a single read-only posture and compliance check against name.
func observeFleetCluster(ctx context.Context, kubeconfig, name string, intent *SecurityIntent, saved *Record, pack *CompliancePack, now time.Time) (FleetClusterSnapshot, error) {
	c, err := Connect(kubeconfig, name)
	if err != nil {
		return FleetClusterSnapshot{}, err
	}
	var (
		report *ThreeWayReport
		gaps   int
	)
	if intent != nil {
		ws, err := c.Workloads(ctx)
		if err != nil {
			return FleetClusterSnapshot{}, err
		}
		var base Choices
		if saved != nil {
			base = saved.Answers
		}
		facts, err := c.Facts(ctx, ws, base)
		if err != nil {
			return FleetClusterSnapshot{}, err
		}
		nsSet := map[string]bool{}
		for _, w := range ws {
			nsSet[w.Namespace] = true
		}
		namespaces := make([]string, 0, len(nsSet))
		for ns := range nsSet {
			namespaces = append(namespaces, ns)
		}
		slices.Sort(namespaces)
		compiled, err := CompileIntent(intent, c.Capabilities(facts), namespaces, base)
		if err != nil {
			return FleetClusterSnapshot{}, err
		}
		gaps = len(compiled.Gaps)
		desired, err := BuildPlan(ws, compiled.Choices, facts)
		if err != nil {
			return FleetClusterSnapshot{}, err
		}
		observed, err := c.ObserveThreeWay(ctx, desired, saved)
		if err != nil {
			return FleetClusterSnapshot{}, err
		}
		report, err = ReconcileThreeWay(desired, saved, observed)
		if err != nil {
			return FleetClusterSnapshot{}, err
		}
	} else if saved != nil {
		report, err = c.ReconcileRecord(ctx, saved)
		if err != nil {
			return FleetClusterSnapshot{}, err
		}
	} else {
		return FleetClusterSnapshot{Context: name, Reconciliation: ThreeWayUnknownState, LowestLevel: AssuranceUnknown}, nil
	}

	at := now.UTC()
	if at.IsZero() {
		at = report.At
	}
	posture := EvaluateEffectiveSecurity(CollectControlEvidence(EvidenceSnapshot{Report: report}), at)
	drift := 0
	for _, item := range report.Items {
		if item.Status != ThreeWayConverged {
			drift++
		}
	}
	var comp *ComplianceReport
	if pack != nil {
		if comp, err = EvaluateCompliancePack(pack, posture); err != nil {
			return FleetClusterSnapshot{}, err
		}
	}
	return FleetClusterSnapshot{
		Context:        name,
		Reconciliation: report.Status,
		DriftCount:     drift,
		LowestLevel:    posture.LowestLevel,
		Gaps:           gaps,
		Posture:        posture,
		Compliance:     comp,
	}, nil
}
