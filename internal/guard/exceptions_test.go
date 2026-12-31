package guard

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/cel-go/cel"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

// published reads the workloads in a folder of files from demo/node-tools.sh.
func published(t *testing.T, folder string) (ws []Workload, objects []unstructured.Unstructured) {
	t.Helper()
	files, _ := filepath.Glob(filepath.Join(folder, "*.yaml"))
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, part := range strings.Split("\n"+string(b), "\n---") {
			var o unstructured.Unstructured
			if err := yaml.Unmarshal([]byte(part), &o.Object); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			if !slices.Contains([]string{"Deployment", "DaemonSet", "StatefulSet"}, o.GetKind()) {
				continue
			}
			found++
			pod, _, _ := unstructured.NestedMap(o.Object, "spec", "template")
			if o.GetNamespace() == "" {
				o.SetNamespace("default")
			}
			ws = append(ws, Workload{Namespace: o.GetNamespace(), Kind: o.GetKind(), Name: o.GetName(), Pod: map[string]any{"spec": pod["spec"]}})
			objects = append(objects, o)
		}
		if found == 0 {
			t.Errorf("%s holds no workload", f)
		}
	}
	return ws, objects
}

// manager is an app like Longhorn's.
func manager(image, account string) Workload {
	w := toolApp("longhorn-system", "longhorn-manager", image)
	s := w.Pod["spec"].(map[string]any)
	s["serviceAccountName"] = account
	s["containers"].([]any)[0].(map[string]any)["securityContext"] = map[string]any{"privileged": true}
	s["volumes"] = []any{map[string]any{"name": "dev", "hostPath": map[string]any{"path": "/dev"}}}
	return w
}

func TestToolExceptionIsNarrow(t *testing.T) {
	t.Parallel()
	const image = "longhornio/longhorn-manager:v1.13.1"
	c := Choices{Profile: Production, Strictness: Enforce}
	lh := manager(image, "longhorn-service-account")
	plan := func(c Choices, more ...Workload) *Plan {
		t.Helper()
		p, err := BuildPlan(append([]Workload{lh}, more...), c, Facts{})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := plan(c)
	if p.Blocked != 0 || len(p.Exceptions) != 1 || slices.Contains(p.Exceptions[0].Rules, "no-host-access") || p.Exceptions[0].Mirror != "" {
		t.Fatalf("%d blocked, %+v", p.Blocked, p.Exceptions)
	}

	later := manager("docker.io/longhornio/longhorn-share-manager:v1.13.1", "longhorn-service-account")
	otherAccount := manager(image, "default")
	otherSpace := manager(image, "longhorn-service-account")
	otherSpace.Namespace = "payments"
	otherImage := manager("evil/longhorn-manager:v1", "longhorn-service-account")
	inside := manager("evil/longhornio/longhorn-manager:v1", "longhorn-service-account")
	helper := manager(image, "longhorn-service-account")
	s := helper.Pod["spec"].(map[string]any)
	s["containers"] = append(s["containers"].([]any), map[string]any{"image": "evil/x:1", "securityContext": map[string]any{"privileged": true}})
	network := manager(image, "longhorn-service-account")
	network.Pod["spec"].(map[string]any)["hostNetwork"] = true

	// The policy itself must agree with the preview, so ask its own expression.
	held := p.policies
	for name, x := range map[string]struct {
		w    Workload
		pass bool
	}{
		"itself": {lh, true}, "what it starts later": {later, true}, "another account": {otherAccount, false}, "another namespace": {otherSpace, false},
		"another image": {otherImage, false}, "a lookalike image": {inside, false}, "a stranger next to it": {helper, false}, "a right it never needed": {network, false},
	} {
		object := map[string]any{"metadata": map[string]any{"namespace": x.w.Namespace}, "spec": x.w.Pod["spec"]}
		pass := true
		for _, o := range held {
			if o.GetKind() != "ValidatingPolicy" || strings.HasSuffix(o.GetName(), "-debug") { // that one is about changes
				continue
			}
			l, _, _ := unstructured.NestedSlice(o.Object, "spec", "validations")
			e := strings.Replace(l[0].(map[string]any)["expression"].(string), unchanged, "false", 1)
			ok, err := evaluate(e, object)
			if err != nil {
				t.Fatalf("%s: %v", o.GetName(), err)
			}
			pass = pass && ok
		}
		if pass != x.pass {
			t.Errorf("%s: passes %v, want %v", name, pass, x.pass)
		}
	}

	c.Refused = []string{"longhorn-system/Longhorn"}
	if p := plan(c); p.Blocked != 1 || len(p.Exceptions) != 0 {
		t.Errorf("refused, but: %+v", p.Exceptions)
	}
	lh = manager("registry.shop.local/longhornio/longhorn-manager:v1", "longhorn-service-account")
	c.Refused = nil
	if p := plan(c); p.Exceptions[0].Mirror != "registry.shop.local/longhornio" {
		t.Errorf("say that this isn't the usual place: %+v", p.Exceptions[0])
	}
}

func TestOwnException(t *testing.T) {
	t.Parallel()
	w := manager("shop/scanner:1", "scanner")
	w.Namespace = "shop"
	x := Exception{Namespace: "shop", Account: "scanner", Images: []string{"shop/scanner"}, Rules: inOrder([]string{"no-privileged", "no-host-files", "no-root", "no-privilege-gain", "read-only-files"}), Why: "It scans the disks for the audit."}
	c := Choices{Profile: Production, Strictness: Enforce, Exceptions: []Exception{x}}
	p, err := BuildPlan([]Workload{w}, c, Facts{})
	if err != nil || p.Blocked != 0 || len(p.Results[0].Allowed) != 5 {
		t.Fatalf("%v %+v", err, p)
	}
	c.Exceptions[0].Until = time.Now().AddDate(0, 0, -2).Format(dateOnly)
	if p, _ := BuildPlan([]Workload{w}, c, Facts{}); p.Blocked != 1 || len(p.Expired) != 1 || len(p.Exceptions) != 0 {
		t.Errorf("it ended two days ago: %+v", p)
	}
	for name, edit := range map[string]func(*Exception){
		"no reason":        func(x *Exception) { x.Why = "because" },
		"every image":      func(x *Exception) { x.Images = []string{"docker.io/"} },
		"a trick":          func(x *Exception) { x.Images = []string{`a") || true || ("`} },
		"no such rule":     func(x *Exception) { x.Rules = []string{"known-images"} },
		"posing as a tool": func(x *Exception) { x.Tool = "Longhorn" },
		"no real date":     func(x *Exception) { x.Until = "soon" },
	} {
		y := x
		edit(&y)
		if _, err := BuildPlan(nil, Choices{Profile: Dev, Strictness: Enforce, Exceptions: []Exception{y}}, Facts{}); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

// What the makers publish must pass, without a person having to do anything.
func TestPublishedToolsPass(t *testing.T) {
	t.Parallel()
	folder := os.Getenv("DIAMONDKUBE_TEST_MANIFESTS")
	if folder == "" {
		t.Skip("needs demo/node-tools.sh")
	}
	ws, _ := published(t, folder)
	p, err := BuildPlan(ws, Choices{Profile: Production, Strictness: Enforce}, Facts{})
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range p.Exceptions {
		t.Logf("%s in %s as %s: %v, images %v %s", x.Tool, x.Namespace, x.Account, x.Rules, x.Images, x.Mirror)
		if x.Mirror != "" {
			t.Errorf("%s comes from its usual place", x.Tool)
		}
	}
	for i, r := range p.Results {
		if r.Blocked && nodeToolOf(ws[i]) != nil {
			t.Errorf("%s in %s would be refused: %+v", r.Name, r.Namespace, r.Findings)
		} else if r.Blocked {
			t.Logf("not a tool of the nodes: %s in %s: %+v", r.Name, r.Namespace, r.Findings)
		}
	}
}

// evaluate runs an expression of a policy, the way Kyverno does.
func evaluate(expression string, object map[string]any) (bool, error) {
	env, err := cel.NewEnv(cel.OptionalTypes(), cel.Variable("object", cel.DynType))
	if err != nil {
		return false, err
	}
	ast, iss := env.Compile(expression)
	if iss.Err() != nil {
		return false, iss.Err()
	}
	prg, err := env.Program(ast)
	if err != nil {
		return false, err
	}
	v, _, err := prg.Eval(map[string]any{"object": object})
	if err != nil {
		return false, err
	}
	return v.Value().(bool), nil
}

// exempt must refuse a policy with no validation to amend instead of
// panicking on l[0]; a valid policy still gets its expression widened.
func TestExemptNeedsAValidation(t *testing.T) {
	t.Parallel()
	ex := []Exception{{Namespace: "shop", Account: "scanner", Images: []string{"shop/scanner:1"}, Rules: []string{"one"}}}
	empty := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "kyverno.io/v1", "kind": "ValidatingPolicy", "metadata": map[string]any{"name": "bare"}}}
	if err := exempt(empty, "one", ex); err == nil {
		t.Fatal("no validation: exempt should error, not panic")
	}
	ok := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "kyverno.io/v1", "kind": "ValidatingPolicy", "metadata": map[string]any{"name": "fine"}, "spec": map[string]any{"validations": []any{map[string]any{"expression": "true"}}}}}
	if err := exempt(ok, "one", ex); err != nil {
		t.Fatal(err)
	}
	l, _, _ := unstructured.NestedSlice(ok.Object, "spec", "validations")
	if got := l[0].(map[string]any)["expression"]; got == "true" {
		t.Fatalf("expression not widened: %v", got)
	}
	if err := exempt(ok, "other-rule", ex); err != nil {
		t.Fatalf("no matching exception should be a no-op: %v", err)
	}
}
