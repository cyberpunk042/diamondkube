package guard

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	defaultControllerInterval = 5 * time.Minute
	defaultControllerBackoff  = 30 * time.Minute
)

// ControllerConfig configures the optional persistent reconciliation loop.
// Observe-only is the default execution mode.
type ControllerConfig struct {
	Cluster    string
	Mode       string
	Policy     AuthorizationPolicy
	Interval   time.Duration
	MaxBackoff time.Duration
}

// ControllerHooks supplies the observation, approval, execution, verification and recording
// callbacks for one control-loop iteration.
type ControllerHooks struct {
	Observe  func(context.Context) (*Plan, *Record, map[string]ObservedPolicy, error)
	Gaps     func() []IntentGap
	Approval func(*RemediationPlan) *PlanApproval
	Execute  func(context.Context, *RemediationPlan, *AuthorizationResult) error
	Verify   func(context.Context) (*ThreeWayReport, error)
	Record   func(CycleStatus)
	Now      func() time.Time
}

// CycleStatus captures the deterministic outcome of one control-loop cycle.
type CycleStatus struct {
	Cycle          int         `json:"cycle"`
	At             time.Time   `json:"at"`
	Stage          string      `json:"stage"`
	Mode           string      `json:"mode"`
	Reconciliation string      `json:"reconciliation,omitempty"`
	PlanDigest     string      `json:"planDigest,omitempty"`
	OverallRisk    string      `json:"overallRisk,omitempty"`
	Decision       string      `json:"decision,omitempty"`
	Gaps           []IntentGap `json:"gaps,omitempty"`
	Authorized     bool        `json:"authorized"`
	Executed       bool        `json:"executed"`
	Verified       bool        `json:"verified"`
	Converged      bool        `json:"converged"`
	Reason         string      `json:"reason,omitempty"`
	Err            string      `json:"err,omitempty"`
}

// Controller runs bounded Observe -> Evaluate -> Plan -> Authorize -> Execute -> Verify -> Record cycles.
type Controller struct {
	cfg     ControllerConfig
	hooks   ControllerHooks
	trigger chan struct{}

	mu      sync.Mutex
	cycles  int
	last    CycleStatus
	history []CycleStatus
	ran     bool
}

// NewController validates config and hooks and returns a Controller with a coalesced trigger queue.
func NewController(cfg ControllerConfig, hooks ControllerHooks) (*Controller, error) {
	cfg.Mode = cmp.Or(cfg.Mode, IntentRemediationObserve)
	if !slices.Contains([]string{IntentRemediationObserve, IntentRemediationRecommend, IntentRemediationApprovalRequired, IntentRemediationControlled}, cfg.Mode) {
		return nil, fmt.Errorf("invalid controller mode %q", cfg.Mode)
	}
	if hooks.Observe == nil {
		return nil, errors.New("controller requires an Observe hook")
	}
	if cfg.Interval <= 0 {
		cfg.Interval = defaultControllerInterval
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = defaultControllerBackoff
	}
	if cfg.MaxBackoff < cfg.Interval {
		cfg.MaxBackoff = cfg.Interval
	}
	if hooks.Now == nil {
		hooks.Now = time.Now
	}
	return &Controller{
		cfg:     cfg,
		hooks:   hooks,
		trigger: make(chan struct{}, 1),
	}, nil
}

// Trigger requests an immediate reconciliation cycle. Repeated triggers coalesce into one queued run.
func (c *Controller) Trigger() {
	select {
	case c.trigger <- struct{}{}:
	default:
	}
}

// Status returns the outcome of the most recent cycle.
func (c *Controller) Status() CycleStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.last
}

// Healthy reports whether the controller has completed at least one cycle without error.
func (c *Controller) Healthy() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ran && c.last.Err == ""
}

// Metrics formats the controller's latest cycle status in Prometheus exposition format.
func (c *Controller) Metrics() string {
	c.mu.Lock()
	s, ran := c.last, c.ran
	c.mu.Unlock()
	boolNum := func(v bool) int {
		if v {
			return 1
		}
		return 0
	}
	var b strings.Builder
	b.WriteString("# HELP diamondkube_reconcile_cycle Total reconciliation cycles started.\n# TYPE diamondkube_reconcile_cycle gauge\n")
	fmt.Fprintf(&b, "diamondkube_reconcile_cycle %d\n", s.Cycle)
	b.WriteString("# HELP diamondkube_reconcile_healthy Whether the last reconciliation cycle succeeded without error.\n# TYPE diamondkube_reconcile_healthy gauge\n")
	fmt.Fprintf(&b, "diamondkube_reconcile_healthy %d\n", boolNum(ran && s.Err == ""))
	b.WriteString("# HELP diamondkube_reconcile_converged Whether the last reconciliation cycle reported converged.\n# TYPE diamondkube_reconcile_converged gauge\n")
	fmt.Fprintf(&b, "diamondkube_reconcile_converged{mode=%s,reconciliation=%s} %d\n", label(s.Mode), label(s.Reconciliation), boolNum(s.Converged))
	b.WriteString("# HELP diamondkube_reconcile_executed Whether the last reconciliation cycle ran an approved mutation.\n# TYPE diamondkube_reconcile_executed gauge\n")
	fmt.Fprintf(&b, "diamondkube_reconcile_executed %d\n", boolNum(s.Executed))
	b.WriteString("# HELP diamondkube_reconcile_verified Whether the last reconciliation cycle completed post-execution verification.\n# TYPE diamondkube_reconcile_verified gauge\n")
	fmt.Fprintf(&b, "diamondkube_reconcile_verified %d\n", boolNum(s.Verified))
	return b.String()
}

// finish saves and optionally records the outcome of a cycle.
func (c *Controller) finish(s CycleStatus) CycleStatus {
	c.mu.Lock()
	c.last = s
	c.ran = true
	c.history = append(c.history, s)
	if len(c.history) > maxControllerHistory {
		c.history = c.history[len(c.history)-maxControllerHistory:]
	}
	c.mu.Unlock()
	if c.hooks.Record != nil {
		c.hooks.Record(s)
	}
	return s
}

// RunOnce executes exactly one deterministic control-loop cycle.
// It never calls Execute in observe or recommend mode, or when authorization fails.
func (c *Controller) RunOnce(ctx context.Context) CycleStatus {
	c.mu.Lock()
	c.cycles++
	cycle := c.cycles
	c.mu.Unlock()

	s := CycleStatus{
		Cycle: cycle,
		At:    c.hooks.Now().UTC(),
		Stage: "observe",
		Mode:  c.cfg.Mode,
	}
	desired, applied, observed, err := c.hooks.Observe(ctx)
	if err != nil {
		s.Err = err.Error()
		return c.finish(s)
	}

	s.Stage = "evaluate"
	report, err := ReconcileThreeWay(desired, applied, observed)
	if err != nil {
		s.Err = err.Error()
		return c.finish(s)
	}
	s.Reconciliation = report.Status
	if c.hooks.Gaps != nil {
		s.Gaps = slices.Clone(c.hooks.Gaps())
	}
	s.Converged = report.Status == ThreeWayConverged && len(s.Gaps) == 0

	s.Stage = "plan"
	plan, err := BuildRemediationPlan(report, c.cfg.Mode)
	if err != nil {
		s.Err = err.Error()
		return c.finish(s)
	}
	s.PlanDigest = plan.Digest
	s.OverallRisk = plan.OverallRisk
	s.Decision = plan.Decision
	if len(s.Gaps) > 0 {
		s.Decision = DecisionStop
		s.Reason = "security intent has unresolved capability gaps"
		s.Stage = "done"
		return c.finish(s)
	}

	s.Stage = "authorize"
	var approval *PlanApproval
	if c.hooks.Approval != nil {
		approval = c.hooks.Approval(plan)
	}
	auth, err := AuthorizeRemediation(plan, c.cfg.Cluster, approval, s.At, c.cfg.Policy)
	if err != nil {
		s.Err = err.Error()
		return c.finish(s)
	}
	s.Authorized = auth.Allowed
	s.Reason = auth.Reason

	canExecute := c.hooks.Execute != nil &&
		(c.cfg.Mode == IntentRemediationApprovalRequired || c.cfg.Mode == IntentRemediationControlled) &&
		auth.Allowed && len(plan.Steps) > 0 && len(s.Gaps) == 0
	if !canExecute {
		s.Stage = "done"
		return c.finish(s)
	}

	s.Stage = "execute"
	if err := c.hooks.Execute(ctx, plan, auth); err != nil {
		s.Err = err.Error()
		return c.finish(s)
	}
	s.Executed = true

	if c.hooks.Verify != nil {
		s.Stage = "verify"
		post, err := c.hooks.Verify(ctx)
		if err != nil {
			s.Err = err.Error()
			return c.finish(s)
		}
		s.Verified = true
		if post != nil {
			s.Reconciliation = post.Status
			s.Converged = post.Status == ThreeWayConverged && len(s.Gaps) == 0
		}
	}
	s.Stage = "done"
	return c.finish(s)
}

// Run loops until ctx is cancelled, reconciling on Interval, on coalesced Trigger() calls,
// and backing off exponentially on consecutive cycle errors.
func (c *Controller) Run(ctx context.Context) error {
	backoff := c.cfg.Interval
	for {
		status := c.RunOnce(ctx)
		wait := c.cfg.Interval
		if status.Err != "" {
			wait = backoff
			backoff = min(backoff*2, c.cfg.MaxBackoff)
		} else {
			backoff = c.cfg.Interval
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-c.trigger:
			timer.Stop()
		case <-timer.C:
		}
	}
}
