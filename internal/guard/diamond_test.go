package guard

import (
	"strings"
	"testing"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	psa "k8s.io/pod-security-admission/api"
	"sigs.k8s.io/yaml"
)

func TestStandards(t *testing.T) {
	t.Parallel()
	app := func(name string, edit func(spec, c map[string]any)) Workload {
		return Workload{Name: name, Pod: pod(edit)}
	}
	ws := []Workload{
		app("plain", func(_, c map[string]any) { delete(c, "securityContext") }),
		app("admin", func(_, c map[string]any) {
			c["securityContext"] = map[string]any{"capabilities": map[string]any{"add": []any{"SYS_ADMIN"}}}
		}),
		app("port", func(_, c map[string]any) {
			c["ports"] = []any{map[string]any{"containerPort": int64(80), "hostPort": int64(80)}}
		}),
	}
	for level, want := range map[psa.Level]string{psa.LevelBaseline: "admin and port", psa.LevelRestricted: "plain, admin and port"} {
		bad, why, err := standards(ws, level)
		if err != nil || appNames(bad) != want || len(why) == 0 {
			t.Errorf("%s: %q %v %v", level, appNames(bad), why, err)
		}
	}
	// The wizard's own rules miss both of these, so they must never count as the standard set.
	for _, w := range ws[1:] {
		for _, r := range RulesFor(Dev) {
			if ok, _ := r.Passes(w.Pod); !ok {
				t.Errorf("%s now breaks %s: update what the diamond says about our rules", w.Name, r.ID)
			}
		}
	}
}

func TestDenied(t *testing.T) {
	t.Parallel()
	const denyAll = `{podSelector: {}, policyTypes: [Ingress, Egress]}`
	for _, x := range []struct {
		name, specs string
		in, out     bool
	}{
		{"nothing", ``, false, false},
		{"deny all", denyAll, true, true},
		{"with name lookups", denyAll + `|{podSelector: {}, policyTypes: [Egress], egress: [{ports: [{port: 53, protocol: UDP}]}]}`, true, true},
		{"one app only", `{podSelector: {matchLabels: {a: b}}, policyTypes: [Ingress, Egress]}`, false, false},
		{"incoming only", `{podSelector: {}, policyTypes: [Ingress]}`, true, false},
		{"undone by a rule for everyone", denyAll + `|{podSelector: {}, policyTypes: [Ingress], ingress: [{}]}`, false, true},
		{"all of the internet", denyAll + `|{podSelector: {}, policyTypes: [Egress], egress: [{to: [{ipBlock: {cidr: 0.0.0.0/0, except: [169.254.169.254/32]}}]}]}`, true, false},
	} {
		var ps []networkingv1.NetworkPolicy
		for _, s := range strings.Split(x.specs, "|") {
			if s == "" {
				continue
			}
			p := networkingv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: "shop"}}
			if err := yaml.Unmarshal([]byte(s), &p.Spec); err != nil {
				t.Fatal(err)
			}
			ps = append(ps, p)
		}
		if in, out := denied(ps); in != x.in || out != x.out {
			t.Errorf("%s: in %v, out %v", x.name, in, out)
		}
	}
}

func TestFacetsAreComplete(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, f := range facets {
		if seen[f.ID] || f.Title == "" || f.Why == "" || f.Limit < LevelBaseline || f.Goals[0] == "" || f.Goals[1] == "" || f.Goals[2] == "" {
			t.Errorf("%+v", f.Facet)
		}
		seen[f.ID] = true
	}
	for _, id := range order {
		if !seen[id] {
			t.Errorf("unknown facet %s", id)
		}
		delete(seen, id)
	}
	if len(seen) > 0 {
		t.Errorf("no place in the order: %v", seen)
	}
}
