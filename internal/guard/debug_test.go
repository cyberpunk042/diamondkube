package guard

import (
	"slices"
	"strings"
	"testing"

	"github.com/cyberpunk042/diamondkube/internal/rewrite"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

// kubectl debug, and pods/dynamic from Kubernetes 1.38 on, add a container to a pod that already runs.
func TestAddedContainers(t *testing.T) {
	t.Parallel()
	good := func() map[string]any { return compliantPod()["containers"].([]any)[0].(map[string]any) }
	named := func(name string, change func(c map[string]any)) map[string]any {
		c := good()
		c["name"] = name
		if change != nil {
			change(c)
		}
		return c
	}
	env, err := rewrite.Language()
	if err != nil {
		t.Fatal(err)
	}
	p, err := BuildPlan(workloads(), Choices{Profile: Production, Strictness: Enforce}, Facts{})
	if err != nil {
		t.Fatal(err)
	}
	// refusedBy asks the policies' own expressions.
	refusedBy := func(part string, before, after map[string]any) (out []string) {
		for _, o := range p.policies {
			name, ok := strings.CutSuffix(strings.TrimPrefix(o.GetName(), policyPrefix), "-debug")
			if !ok {
				continue
			}
			on, _, _ := unstructured.NestedSlice(o.Object, "spec", "matchConstraints", "resourceRules")
			if !slices.Contains(on[0].(map[string]any)["resources"].([]any), any(part)) {
				continue
			}
			l, _, _ := unstructured.NestedSlice(o.Object, "spec", "validations")
			ast, issues := env.Compile(l[0].(map[string]any)["expression"].(string))
			if issues.Err() != nil {
				t.Fatal(o.GetName(), issues.Err())
			}
			run, err := env.Program(ast)
			if err != nil {
				t.Fatal(err)
			}
			got, _, err := run.Eval(map[string]any{"object": map[string]any{"spec": after}, "oldObject": map[string]any{"spec": before}})
			if err != nil {
				t.Fatal(o.GetName(), err)
			}
			if got.Value() != true {
				out = append(out, name)
			}
		}
		return out
	}
	old := compliantPod()
	old["containers"] = append(old["containers"].([]any), named("root", func(c map[string]any) { // has an exception
		c["securityContext"] = map[string]any{"privileged": true}
	}))
	privileged := func(c map[string]any) {
		securityContext(c)["privileged"], securityContext(c)["allowPrivilegeEscalation"] = true, true
	}
	for name, x := range map[string]struct {
		list string
		c    map[string]any
		want string
	}{
		"good debug container":           {"ephemeralContainers", named("debug", nil), ""},
		"privileged debug container":     {"ephemeralContainers", named("debug", privileged), "no-privileged no-privilege-gain"},
		"debug container without a word": {"ephemeralContainers", map[string]any{"name": "debug", "image": "busybox"}, "no-root no-privilege-gain fixed-image-version"},
		"container without a word":       {"containers", map[string]any{"name": "more", "image": "busybox"}, "no-root no-privilege-gain fixed-image-version read-only-files"},
		"good container":                 {"containers", named("more", nil), ""},
		"privileged container":           {"containers", named("more", privileged), "no-privileged no-privilege-gain"},
	} {
		after := runtime.DeepCopyJSON(old)
		l, _ := after[x.list].([]any)
		after[x.list] = append(l, x.c)
		part := "pods/dynamic"
		if x.list == "ephemeralContainers" {
			part = "pods/ephemeralcontainers"
		}
		if got := strings.Join(refusedBy(part, old, after), " "); got != x.want {
			t.Errorf("%s: refused by %q, want %q", name, got, x.want)
		}
	}
	if got := refusedBy("pods/dynamic", old, old); len(got) > 0 {
		t.Errorf("a change of something else is refused by %v", got)
	}
}
