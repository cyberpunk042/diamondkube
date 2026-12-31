package rewrite

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// example is an old rule with pods. Those whose name starts with "bad" must be refused, and no other.
type example struct {
	name, rule string
	pods       []string // name: spec
	exception  string   // the rest of an old exception, if there is one
}

// Both versions of Kyverno judge these too, see TestBothVersions in corpus_test.go.
var examples = []example{
	{name: "a text with stars", rule: `validate: {message: no latest, pattern: {spec: {containers: [{image: "!*:latest"}]}}}`,
		pods: []string{`good: {containers: [{name: a, image: "nginx:1"}]}`, `bad: {containers: [{name: a, image: "nginx:1"}, {name: b, image: "nginx:latest"}]}`}},
	{name: "a field that may be missing", rule: `validate: {message: no host, pattern: {spec: {"=(hostNetwork)": "false"}}}`,
		pods: []string{`good: {containers: [{name: a, image: x}]}`, `good-too: {hostNetwork: false, containers: [{name: a, image: x}]}`, `bad: {hostNetwork: true, containers: [{name: a, image: x}]}`}},
	{name: "a field that must be missing", rule: `validate: {message: no volumes, pattern: {spec: {"X(volumes)": "null"}}}`,
		pods: []string{`good: {containers: [{name: a, image: x}]}`, `bad: {volumes: [{name: v, emptyDir: {}}], containers: [{name: a, image: x}]}`}},
	{name: "only for some containers", rule: `validate: {message: pull, pattern: {spec: {containers: [{"(image)": "*:latest", imagePullPolicy: Always}]}}}`,
		pods: []string{`good: {containers: [{name: a, image: "x:1"}]}`, `good-too: {containers: [{name: a, image: "x:latest", imagePullPolicy: Always}]}`, `bad: {containers: [{name: a, image: "x:latest", imagePullPolicy: Never}]}`}},
	{name: "an amount", rule: `validate: {message: memory, pattern: {spec: {containers: [{resources: {limits: {memory: "<=1Gi"}}}]}}}`,
		pods: []string{`good: {containers: [{name: a, image: x, resources: {limits: {memory: 1024Mi}}}]}`, `bad: {containers: [{name: a, image: x, resources: {limits: {memory: 2Gi}}}]}`, `bad-missing: {containers: [{name: a, image: x}]}`}},
	{name: "one of two patterns", rule: `validate: {message: user, anyPattern: [{spec: {securityContext: {runAsNonRoot: true}}}, {spec: {containers: [{securityContext: {runAsNonRoot: true}}]}}]}`,
		pods: []string{`good: {securityContext: {runAsNonRoot: true}, containers: [{name: a, image: x}]}`, `good-too: {containers: [{name: a, image: x, securityContext: {runAsNonRoot: true}}]}`, `bad: {containers: [{name: a, image: x}]}`}},
	{name: "a condition", rule: `validate: {message: caps, deny: {conditions: {any: [{key: "{{ request.object.spec.containers[].securityContext.capabilities.add[] || ` + "`[]`" + ` }}", operator: AnyNotIn, value: [NET_BIND_SERVICE]}]}}}`,
		pods: []string{`good: {containers: [{name: a, image: x}]}`, `good-too: {containers: [{name: a, image: x, securityContext: {capabilities: {add: [NET_BIND_SERVICE]}}}]}`, `bad: {containers: [{name: a, image: x, securityContext: {capabilities: {add: [SYS_ADMIN]}}}]}`}},
	{name: "a loop", rule: `validate: {message: registry, foreach: [{list: request.object.spec.containers, deny: {conditions: {all: [{key: "{{ element.image }}", operator: NotEquals, value: "ghcr.io/*"}]}}}]}`,
		pods: []string{`good: {containers: [{name: a, image: ghcr.io/x}]}`, `bad: {containers: [{name: a, image: ghcr.io/x}, {name: b, image: docker.io/x}]}`}},
	{name: "a precondition", rule: `preconditions: {all: [{key: "{{ request.object.spec.hostPID || ` + "`false`" + ` }}", operator: Equals, value: true}]}
    validate: {message: named, pattern: {metadata: {labels: {"team": "?*"}}}}`,
		pods: []string{`good: {containers: [{name: a, image: x}]}`, `bad: {hostPID: true, containers: [{name: a, image: x}]}`}},
	{name: "an exception", rule: `validate: {message: no host, pattern: {spec: {"=(hostNetwork)": "false"}}}`,
		pods:      []string{`good: {containers: [{name: a, image: x}]}`, `bad: {hostNetwork: true, containers: [{name: a, image: x}]}`, `let-in: {hostNetwork: true, containers: [{name: a, image: x}]}`},
		exception: `{exceptions: [{policyName: example, ruleNames: ["*"]}], match: {any: [{resources: {kinds: [Pod], names: ["let-*"]}}]}}`},
}

func read(t *testing.T, format string, a ...any) map[string]any {
	t.Helper()
	var o map[string]any
	if err := yaml.Unmarshal(fmt.Appendf(nil, format, a...), &o); err != nil {
		t.Fatal(err)
	}
	return o
}

func (e example) policy(t *testing.T) map[string]any {
	return read(t, `
apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata: {name: example, annotations: {pod-policies.kyverno.io/autogen-controllers: none}}
spec:
  validationFailureAction: Enforce
  rules:
  - name: the-rule
    match: {any: [{resources: {kinds: [Pod]}}]}
    %s`, e.rule)
}

func (e example) objects(t *testing.T) (out []map[string]any) {
	for _, p := range e.pods {
		name, spec, _ := strings.Cut(p, ": ")
		out = append(out, read(t, "{apiVersion: v1, kind: Pod, metadata: {name: %s, namespace: shop}, spec: %s}", name, spec))
	}
	return out
}

func (e example) letIn(t *testing.T) map[string]any {
	return read(t, "{apiVersion: kyverno.io/v2, kind: PolicyException, metadata: {name: let-in, namespace: shop}, spec: %s}", e.exception)
}

// next gives the new policies of an example, and its new exception.
func (e example) next(t *testing.T) (policies []map[string]any, exception map[string]any) {
	t.Helper()
	for _, r := range Policy(e.policy(t), nil) {
		if r.Policies == nil {
			t.Fatalf("not rewritten: %s", r.Why)
		}
		policies = append(policies, r.Policies...)
	}
	if e.exception != "" {
		var why string
		if exception, why = Exception(e.letIn(t), nil, func(string, string) []map[string]any { return policies }); exception == nil {
			t.Fatal(why)
		}
	}
	return policies, exception
}

// The new policies refuse the pods that the old ones refused.
func TestExamples(t *testing.T) {
	t.Parallel()
	for _, e := range examples {
		t.Run(e.name, func(t *testing.T) {
			t.Parallel()
			policies, exception := e.next(t)
			trial, err := NewTrial()
			if err != nil {
				t.Fatal(err)
			}
			for _, o := range e.objects(t) {
				name := text(object(o["metadata"])["name"])
				var no bool
				for _, p := range policies {
					refused, message, err := trial.Refuses(p, o, nil)
					if err != nil {
						t.Fatal(err)
					}
					if no = no || refused; refused && message == "" {
						t.Error("no message")
					}
				}
				if exception != nil {
					c := object(anyList(object(exception["spec"])["matchConditions"])[0])
					in, err := trial.yes(text(c["expression"]), map[string]any{"object": o, "request": map[string]any{"operation": "CREATE"}})
					if err != nil {
						t.Fatal(err)
					}
					no = no && !in
				}
				if no != strings.HasPrefix(name, "bad") {
					b, _ := yaml.Marshal(policies)
					t.Errorf("%s: refused is %v\n%s", name, no, b)
				}
			}
		})
	}
}

// Whatever can't be carried over gives a reason, and never a policy that only looks like the old one.
func TestReasons(t *testing.T) {
	t.Parallel()
	for rule, want := range map[string]string{
		`mutate: {patchStrategicMerge: {metadata: {labels: {a: b}}}}`: "MutatingPolicy",
		`generate: {kind: ConfigMap, name: a}`:                        "GeneratingPolicy",
		`verifyImages: [{imageReferences: ["*"]}]`:                    "ImageValidatingPolicy",
		`validate: {podSecurity: {level: baseline, version: latest}}`: "Pod Security",
		"context: [{name: x, apiCall: {urlPath: /api/v1/pods}}]\n    validate: {deny: {conditions: {any: [{key: a, operator: Equals, value: a}]}}}": "",
		`validate: {message: x, deny: {conditions: {any: [{key: "{{ unknown_function(request.object) }}", operator: Equals, value: a}]}}}`:          "",
	} {
		rs := Policy(example{rule: rule}.policy(t), nil)
		if len(rs) != 1 || rs[0].Policies != nil || rs[0].Why == "" || !strings.Contains(rs[0].Why, want) {
			t.Errorf("%s: %+v", rule, rs)
		}
	}
	if p, why := Exception(example{exception: `{exceptions: [{policyName: gone, ruleNames: [a]}]}`}.letIn(t), nil, func(string, string) []map[string]any { return nil }); p != nil || !strings.Contains(why, "gone") {
		t.Error(p, why)
	}
	if p, why := Exception(example{exception: `{podSecurity: [{controlName: Capabilities}]}`}.letIn(t), nil, nil); p != nil || why == "" {
		t.Error(p, why)
	}
}

// What the old policy said about itself stays: what it does when it's broken, where, and in which namespace.
func TestAround(t *testing.T) {
	t.Parallel()
	old := read(t, `
apiVersion: kyverno.io/v1
kind: Policy
metadata: {name: two, namespace: shop, labels: {team: a, argocd.argoproj.io/instance: x}}
spec:
  failurePolicy: Ignore
  rules:
  - name: one
    match: {any: [{resources: {kinds: [Pod]}}]}
    exclude: {any: [{resources: {namespaces: [kube-*]}}]}
    validate:
      failureAction: Audit
      failureActionOverrides: [{action: Enforce, namespaces: [payments]}]
      message: "{{ request.object.metadata.name }} may not"
      pattern: {spec: {"=(ephemeralContainers)": [{image: "a:*"}], containers: [{image: "a:*"}]}}
  - name: other
    match: {any: [{resources: {kinds: [Service]}}]}
    validate: {message: no, pattern: {spec: {type: "!NodePort"}}}`)
	rs := Policy(old, nil)
	if len(rs) != 2 || rs[0].Why != "" || rs[1].Why != "" {
		t.Fatalf("%+v", rs)
	}
	var names []string
	for _, r := range rs {
		for _, p := range r.Policies {
			m, s := object(p["metadata"]), object(p["spec"])
			names = append(names, fmt.Sprint(m["name"], s["validationActions"]))
			if p["kind"] != "NamespacedValidatingPolicy" || m["namespace"] != "shop" || object(m["labels"])["team"] != "a" || len(object(m["labels"])) != 2 || s["failurePolicy"] != "Ignore" {
				t.Errorf("%v", p)
			}
		}
	}
	if want := []string{"two-one[Audit]", "two-one-elsewhere-1[Deny]", "two-one-debug[Audit]", "two-one-elsewhere-1-debug[Deny]", "two-other[Audit]"}; !slices.Equal(names, want) {
		t.Errorf("%q", names)
	}
	b, _ := json.Marshal(rs[0].Policies[0]["spec"])
	for _, want := range []string{"messageExpression", "not-excluded", "kube-", `"resources":["pods"]`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("no %s in %s", want, b)
		}
	}
	if b, _ := json.Marshal(rs[0].Policies[2]["spec"]); !strings.Contains(string(b), `"resources":["pods/ephemeralcontainers"]`) {
		t.Errorf("%s", b)
	}
}

// A path with a mistake is an error. It never panics, whatever is in a policy.
func FuzzPath(f *testing.F) {
	for _, s := range []string{"request.object.spec.containers[].image", "a[?b=='c'].d | [0]", "length(a || `[]`)", "a.b.*.c", "'x", "a[", "\"a.b\"", "{a: b}", "[0", "[0:", strings.Repeat("(", 5000)} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, s string) {
		w := &writer{names: map[string]int{}, vars: map[string]found{}, pod: true, spec: true}
		_, _ = w.template("{{ " + s + " }}")
	})
}
