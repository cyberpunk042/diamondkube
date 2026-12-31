package guard

import (
	"slices"
	"strings"
	"testing"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestSecondLock(t *testing.T) {
	t.Parallel()
	c := Choices{Profile: Production, Strictness: Progressive, Lock: LockOn, Exploited: ExploitedNow, Network: NetworkApp, Images: ImagesKnown, SignedPlaces: []string{"ghcr.io/acme/"}, SignGitHub: "acme"}
	p, err := BuildPlan(workloads(), c, Facts{})
	if err != nil {
		t.Fatal(err)
	}
	kyverno, own, bound := map[string]*unstructured.Unstructured{}, map[string]*unstructured.Unstructured{}, map[string]bool{}
	for _, o := range p.policies {
		switch o.GetKind() {
		case "ValidatingPolicy":
			kyverno[o.GetName()] = o
		case lockKind:
			own[o.GetName()] = o
		case lockBindKind:
			bound[o.GetName()] = blocks(o)
		}
	}
	for name, o := range kyverno {
		// These two need Kyverno: one only reports, and the other reads a list from the cluster.
		if can := blocks(o) && !strings.Contains(name, exploitedRule); can != (own[name] != nil) || can != bound[name] {
			t.Errorf("%s: Kubernetes follows it: %v, switched on: %v, want %v", name, own[name] != nil, bound[name], can)
		}
	}
	if len(own) != len(bound) || own[policyPrefix+knownRule] == nil {
		t.Errorf("%d policies and %d switches", len(own), len(bound))
	}
	named := map[string]bool{}
	for _, o := range p.policies {
		if n := nameOf(o); named[n] {
			t.Errorf("two policies are called %q while they're turned on", n)
		} else {
			named[n] = true
		}
	}
	x := own[policyPrefix+"no-root"]
	for _, ns := range append([]string{"bad"}, systemNamespaces...) { // it only reports in bad
		if !strings.Contains(strings.Join(excluded(x), " "), ns) {
			t.Errorf("Kubernetes would refuse apps in %s", ns)
		}
	}
	if strings.Contains(x.Object["spec"].(map[string]any)["validations"].([]any)[0].(map[string]any)["expression"].(string), "{}") {
		t.Error("Kyverno's way to say that there's no old pod is still in there")
	}

	// Kubernetes knows no exceptions of Kyverno, so it would refuse what somebody let in with one.
	if p, err = BuildPlan(workloads(), c, Facts{Exempt: []string{policyPrefix + "no-root", "someone-elses"}}); err != nil {
		t.Fatal(err)
	}
	if n := slices.IndexFunc(p.policies, func(o *unstructured.Unstructured) bool { return isLock(o) && strings.Contains(o.GetName(), "no-root") }); n >= 0 || !slices.Equal(p.Unlocked, []string{"no-root"}) {
		t.Errorf("a rule with an exception is locked: %d, %v", n, p.Unlocked)
	}

	c.Strictness = AuditOnly
	if p, err = BuildPlan(workloads(), c, Facts{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(p.YAML, lockKind) {
		t.Error("report only must never refuse")
	}
	c.Lock = "Maybe"
	if c.Validate() == nil {
		t.Error("an unknown answer is accepted")
	}
}
