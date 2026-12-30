package play

import (
	"strings"
	"testing"
)

// The commands that DiamondKube shows, with Kyverno's own policies.
func TestCommands(t *testing.T) {
	c, err := New()
	if err != nil {
		t.Fatal(err)
	}
	const helm = "helm install kyverno-policies oci://ghcr.io/kyverno/charts/kyverno-policies --version 3.10.0 -n kyverno --set podSecurityStandard="
	run := func(line string) string {
		t.Helper()
		s := c.Run(line, func(string) ([]byte, error) { return []byte("spec: {replicas: 2}"), nil })
		if strings.Contains(s, "Error") {
			t.Fatal(s)
		}
		return s
	}
	pod := func(ns, spec string) string {
		o, err := read([]byte("{metadata: {name: x, namespace: " + ns + "}, spec: " + spec + "}"))
		if err != nil {
			t.Fatal(err)
		}
		fill(o, kindNamed("Pod"))
		if err := c.admit(asked{kind: kindNamed("Pod"), ns: ns}, o, nil); err != nil {
			return err.Error()
		}
		return ""
	}
	const root, privileged = `{containers: [{name: c, image: x}]}`, `{containers: [{name: c, image: x, securityContext: {privileged: true}}]}`
	run(helm + "baseline")
	if n := len(c.all(policies)); n < 10 || pod("frontend", privileged) != "" {
		t.Errorf("%d policies. At first they only report: %q", n, pod("frontend", privileged))
	}
	run(strings.Replace(helm, "install", "upgrade", 1) + "restricted --set validationFailureAction=Enforce --set 'vpolExclude.excludeNamespaces={kubearmor,batch}'")
	if s := pod("frontend", privileged); !strings.Contains(s, "disallow-privileged-containers") {
		t.Errorf("a privileged pod may start: %q", s)
	}
	if s := pod("frontend", root); !strings.Contains(s, "require-run-as-nonroot") || strings.Contains(s, "error:") {
		t.Errorf("root may start, or a policy doesn't work here: %q", s)
	}
	if s := pod("batch", privileged); s != "" {
		t.Errorf("a namespace that was left out: %q", s)
	}
	strict := len(c.all(policies))
	if run(strings.Replace(helm, "install", "upgrade", 1)[:len(helm)-len("--set podSecurityStandard=")] + "--reuse-values --set validationFailureAction=Enforce"); len(c.all(policies)) != strict || pod("batch", privileged) != "" {
		t.Error("Helm would have kept the earlier settings")
	}
	run(helm + "baseline --set validationFailureAction=Enforce")
	if n := len(c.all(policies)); n >= strict || pod("frontend", root) != "" {
		t.Errorf("the strict ones are still there: %d of %d", n, strict)
	}
	run("kubectl patch deployment -n databases cache --patch-file fixes/cache.yaml")
	if n := number(at(c.objects["apps/deployments"]["databases/cache"], "spec", "replicas")); n != 2 {
		t.Errorf("%d copies", n)
	}
	for _, x := range []string{"rm -rf /", "kubectl delete ns payments", helm + "baseline; rm x"} {
		if s := c.Run(x, nil); !strings.HasPrefix(s, "Error: the demo doesn't know") {
			t.Errorf("%s: %q", x, s)
		}
	}
}
