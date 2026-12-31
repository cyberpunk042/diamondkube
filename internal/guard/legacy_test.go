package guard

import (
	"testing"

	"sigs.k8s.io/yaml"
)

func TestRunsOld(t *testing.T) {
	for v, want := range map[string][2]bool{"v1.19.2": {true, true}, "1.9.0": {true, true}, "v1.20.0": {false, true}, "v1.20.0-rc.1": {false, true},
		"v2.0.0": {false, true}, "": {false, false}, "latest": {false, false}, "sha256:12": {false, false}} {
		if yes, known := runsOld(v); yes != want[0] || known != want[1] {
			t.Errorf("%q: %v, %v", v, yes, known)
		}
	}
}

func TestOldBlocks(t *testing.T) {
	for spec, want := range map[string]bool{
		`{validationFailureAction: Enforce, rules: [{validate: {}}]}`:                     true,
		`{validationFailureAction: enforce, rules: [{validate: {}}]}`:                     true,
		`{rules: [{validate: {}}]}`:                                                       false,
		`{rules: [{validate: {}}, {validate: {failureAction: Enforce}}]}`:                 true,
		`{validationFailureAction: Enforce, rules: [{validate: {failureAction: Audit}}]}`: false,
		`{validationFailureAction: Enforce, rules: [{mutate: {}}]}`:                       false,
	} {
		var s any
		if err := yaml.Unmarshal([]byte(spec), &s); err != nil {
			t.Fatal(err)
		}
		if got := oldBlocks(map[string]any{"spec": s}); got != want {
			t.Errorf("%s: %v", spec, got)
		}
	}
}

func TestFits(t *testing.T) {
	for _, x := range []struct {
		pattern, name string
		want          bool
	}{{"*", "", true}, {"a", "a", true}, {"a", "ab", false}, {"a*", "ab", true}, {"*b*d", "abcd", true}, {"*b*d", "abc", false}, {"a*a", "a", false}} {
		if got := fits(x.pattern, x.name); got != x.want {
			t.Errorf("%s and %s: %v", x.pattern, x.name, got)
		}
	}
}

// Each warning is told once, and those about old kinds of Kyverno never.
func TestWarnings(t *testing.T) {
	w := &warnings{told: map[string]bool{}}
	w.HandleWarningHeader(299, "", "kyverno.io/v1 ClusterPolicy is deprecated and will be removed")
	w.HandleWarningHeader(200, "", "not a warning")
	if len(w.told) != 0 {
		t.Error(w.told)
	}
}
