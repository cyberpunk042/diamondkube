package guard

import (
	"strings"
	"testing"
)

func TestParseAndEvaluateAIProposal(t *testing.T) {
	t.Parallel()
	ref := strings.Repeat("a", 64)
	raw := `
version: 1
source: qwen-local
rationale: Strengthen payments admission and runtime controls based on audit evidence
evidenceRefs:
  - ` + ref + `
proposedIntent:
  apiVersion: diamondkube.io/v1alpha1
  kind: SecurityIntent
  metadata:
    name: payments-hardened
  spec:
    protection:
      admission: strict
      runtime: restricted
    remediation:
      mode: approval-required
`
	p, err := ParseAIProposal([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	baseline := &SecurityIntent{
		APIVersion: IntentAPIVersion,
		Kind:       IntentKind,
		Metadata:   IntentMetadata{Name: "org"},
		Spec: IntentSpec{
			Protection:  IntentProtection{Admission: IntentAdmissionBaseline, Network: IntentNetworkDefaultDeny},
			Remediation: IntentRemediation{Mode: IntentRemediationApprovalRequired},
		},
	}
	caps := IntentCapabilities{Network: "cilium", Runtime: "Tetragon"}
	ev, err := EvaluateAIProposal(p, baseline, caps, []string{"payments", "orders"})
	if err != nil {
		t.Fatal(err)
	}
	if !ev.Accepted || !ev.RequiresApproval || ev.IntentDigest == "" || ev.Compiled == nil {
		t.Fatalf("unexpected accepted evaluation: %+v", ev)
	}
	if ev.Intent.Spec.Protection.Admission != IntentAdmissionStrict ||
		ev.Intent.Spec.Protection.Network != IntentNetworkDefaultDeny ||
		ev.Intent.Spec.Protection.Runtime != IntentRuntimeRestricted {
		t.Fatalf("unexpected merged intent: %+v", ev.Intent.Spec.Protection)
	}

	// Reject attempt to weaken parent baseline (e.g. prompt injection).
	weaken := *p
	weaken.ProposedIntent = &SecurityIntent{
		APIVersion: IntentAPIVersion,
		Kind:       IntentKind,
		Metadata:   IntentMetadata{Name: "inject"},
		Spec:       IntentSpec{Protection: IntentProtection{Network: IntentNetworkOff}},
	}
	ev, err = EvaluateAIProposal(&weaken, baseline, caps, nil)
	if err != nil || ev.Accepted || !ev.RequiresApproval || !strings.Contains(ev.RejectionReason, "weakens") {
		t.Fatalf("weakening proposal must be rejected: %+v err=%v", ev, err)
	}

	// Reject attempt to request controlled auto-execution.
	auto := *p
	auto.ProposedIntent = &SecurityIntent{
		APIVersion: IntentAPIVersion,
		Kind:       IntentKind,
		Metadata:   IntentMetadata{Name: "auto"},
		Spec:       IntentSpec{Remediation: IntentRemediation{Mode: IntentRemediationControlled}},
	}
	ev, err = EvaluateAIProposal(&auto, baseline, caps, nil)
	if err != nil || ev.Accepted || !ev.RequiresApproval || !strings.Contains(ev.RejectionReason, "auto-execution") {
		t.Fatalf("auto-execution proposal must be rejected: %+v err=%v", ev, err)
	}

	// Strict parsing rejects unknown fields, bad evidence refs, and missing rationale.
	for _, tc := range []struct {
		name string
		yaml string
		want string
	}{
		{"unknown field", raw + "executeNow: true\n", "invalid"},
		{"bad evidence ref", strings.Replace(raw, ref, "not-a-hash", 1), "SHA-256"},
		{"missing rationale", strings.Replace(raw, "Strengthen payments admission and runtime controls based on audit evidence", "   ", 1), "rationale"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseAIProposal([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
	// Nil proposal evaluates as rejected without panicking.
	ev, err = EvaluateAIProposal(nil, baseline, caps, nil)
	if err != nil || ev.Accepted || !ev.RequiresApproval {
		t.Fatalf("nil proposal should be rejected: %+v err=%v", ev, err)
	}
}
