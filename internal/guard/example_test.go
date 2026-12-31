package guard_test

import (
	"fmt"

	"github.com/cyberpunk042/diamondkube/internal/guard"
)

// A preview needs no cluster: give BuildPlan the apps and your answers. This app runs as root, among
// other things.
func ExampleBuildPlan() {
	apps := []guard.Workload{{
		Namespace: "shop", Kind: "Deployment", Name: "web",
		Pod: map[string]any{"spec": map[string]any{"containers": []any{
			map[string]any{"name": "web", "image": "registry.example.com/web:1.4"},
		}}},
	}}
	answers := guard.Choices{Profile: guard.Production, Strictness: guard.Enforce}

	plan, err := guard.BuildPlan(apps, answers, guard.Facts{})
	if err != nil {
		fmt.Println(err)
		return
	}
	for _, app := range plan.Results {
		fmt.Printf("%s in %s would be blocked: %t\n", app.Name, app.Namespace, app.Blocked)
		for _, f := range app.Findings {
			fmt.Println("-", f.Rule)
		}
	}
	// Output:
	// web in shop would be blocked: true
	// - no-root
	// - no-privilege-gain
	// - read-only-files
}

// The same apps and answers always give the same digest. Apply only accepts the one that you saw.
func ExamplePlan_digest() {
	digest := func(apps ...guard.Workload) string {
		p, err := guard.BuildPlan(apps, guard.Choices{Profile: guard.Production, Strictness: guard.Enforce}, guard.Facts{})
		if err != nil {
			return err.Error()
		}
		return p.Digest
	}
	web := guard.Workload{Namespace: "shop", Kind: "Deployment", Name: "web", Pod: map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "web:1"}}}}}
	web2 := guard.Workload{Namespace: "shop", Kind: "Deployment", Name: "web", Pod: map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "web", "image": "web:1"}}}}}
	fmt.Println("nothing changed:", digest(web) == digest(web2))
	fmt.Println("one more app:", digest(web) == digest(web, guard.Workload{Namespace: "shop", Kind: "Deployment", Name: "api", Pod: web.Pod}))
	// Output:
	// nothing changed: true
	// one more app: false
}

// WhyRefused turns what kubectl prints into something that helps.
func ExampleWhyRefused() {
	by, reasons := guard.WhyRefused(`admission webhook "vpol.validate.kyverno.svc-fail" denied the request: Policy diamondkube-no-root failed`)
	fmt.Println(by)
	for _, r := range reasons {
		fmt.Println("Rule:", r.Title)
		fmt.Println("Fix: ", r.Fix)
	}
	// Output:
	// A rule of DiamondKube
	// Rule: Apps don't run as root
	// Fix:  Set runAsNonRoot: true. The image also needs a non-root user, or set runAsUser. If the app can't do without root, set hostUsers: false for the pod.
}
