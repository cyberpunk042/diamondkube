package guard

import (
	"strings"
	"testing"
)

func TestCompliancePackEvaluation(t *testing.T) {
	t.Parallel()
	pack := BaselineCompliancePack()
	posture := &EffectivePosture{
		LowestLevel: AssuranceUnknown,
		Controls: []EffectiveControl{
			{Control: "admission", Level: AssuranceVerified, Effective: true},
			{Control: "network", Level: AssuranceOperational, Effective: true}, // below verified
			{Control: "identity", Level: AssuranceOperational, Effective: true},
			{Control: "supplyChain", Level: AssuranceObserved, Effective: true},
			// runtime missing -> not-evaluated
		},
	}
	report, err := EvaluateCompliancePack(pack, posture)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(report.Disclaimer), "not a certification") {
		t.Fatalf("missing non-certification disclaimer: %q", report.Disclaimer)
	}
	byID := map[string]ComplianceResult{}
	for _, r := range report.Results {
		byID[r.ID] = r
	}
	want := map[string]string{
		"DK-ADM-1": ComplianceVerified,
		"DK-NET-1": CompliancePartial,
		"DK-IDN-1": ComplianceVerified,
		"DK-RUN-1": ComplianceNotEvaluated,
		"DK-SUP-1": ComplianceVerified,
		"DK-GOV-1": ComplianceAdministrative,
	}
	for id, w := range want {
		if byID[id].Status != w {
			t.Errorf("%s: got %q, want %q (%+v)", id, byID[id].Status, w, byID[id])
		}
	}
	if txt := report.Text(); !strings.Contains(txt, "DK-ADM-1") || !strings.Contains(txt, "not a certification") {
		t.Fatalf("unexpected report text:\n%s", txt)
	}

	// Custom strict YAML pack with not-applicable and unknown-field rejection.
	yamlPack := `apiVersion: diamondkube.io/v1alpha1
kind: CompliancePack
metadata:
  name: custom
spec:
  version: "1.0"
  controls:
    - id: C-1
      title: Legacy control
      notApplicable: true
    - id: C-2
      title: Admission check
      domain: admission
      minLevel: verified
`
	parsed, err := ParseCompliancePack([]byte(yamlPack))
	if err != nil {
		t.Fatal(err)
	}
	res, err := EvaluateCompliancePack(parsed, posture)
	if err != nil || res.Counts[ComplianceNotApplicable] != 1 || res.Counts[ComplianceVerified] != 1 {
		t.Fatalf("unexpected custom pack result: %+v err=%v", res, err)
	}
	if _, err := ParseCompliancePack([]byte(yamlPack + "extra: true\n")); err == nil {
		t.Fatal("expected strict YAML unknown field rejection")
	}
}
