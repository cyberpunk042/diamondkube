package guard

import (
	"strings"
	"testing"
)

// brandWorkload is one app for the brand tests.
func brandWorkload() Workload {
	return Workload{Namespace: "shop", Kind: "Deployment", Name: "web",
		Pod: map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "a", "image": "mine.example/shop/web:1"}}}}}
}

// A setup can say what to call what it makes. The names carry the brand; the mark never changes.
func TestBrandNamesThePolicies(t *testing.T) {
	t.Parallel()
	c := Choices{Profile: Production, Strictness: Enforce, Network: NetworkDeny, Name: "acme"}
	p, err := BuildPlan([]Workload{brandWorkload()}, c, Facts{})
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range p.policies {
		if !strings.HasPrefix(o.GetName(), "acme-") {
			t.Errorf("%s %s kept the default name", o.GetKind(), o.GetName())
		}
		if o.GetLabels()[managedByLabel] != managedBy {
			t.Errorf("%s %s lost the mark", o.GetKind(), o.GetName())
		}
	}
}

// Without a name, or with the default one, the plan is exactly what it always was.
func TestBrandDefaultKeepsThePlan(t *testing.T) {
	t.Parallel()
	base := Choices{Profile: Production, Strictness: Enforce, Network: NetworkDeny}
	want, err := BuildPlan([]Workload{brandWorkload()}, base, Facts{})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", brandDefault} {
		c := base
		c.Name = name
		got, err := BuildPlan([]Workload{brandWorkload()}, c, Facts{})
		if err != nil {
			t.Fatal(err)
		}
		if got.YAML != want.YAML || got.Digest != want.Digest {
			t.Errorf("Name %q changed the plan", name)
		}
	}
}

// A name that Kubernetes can't hold is refused before anything is made.
func TestBrandValidation(t *testing.T) {
	t.Parallel()
	for _, bad := range []string{"Acme!", strings.Repeat("a-", 40)} {
		c := Choices{Profile: Production, Strictness: Enforce, Name: bad}
		if err := c.Validate(); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	good := Choices{Profile: Production, Strictness: Enforce, Name: "acme-1"}
	if err := good.Validate(); err != nil {
		t.Error("a good name was refused")
	}
}

// A refusal message names the policy that stopped the pod, whatever brand it carries.
func TestBrandWhyRefused(t *testing.T) {
	t.Parallel()
	for _, said := range []string{
		"admission webhook denied the request: ValidatingPolicy " + policyPrefix + "no-privilege-gain",
		"admission webhook denied the request: ValidatingPolicy acme-no-privilege-gain",
	} {
		by, reasons := WhyRefused(said)
		if by == "" || len(reasons) == 0 {
			t.Errorf("%q explains nothing", said)
		}
	}
	if by, _ := WhyRefused("nothing to see here"); by != "" {
		t.Error("an unrelated message was blamed on a rule")
	}
}
