package guard

import (
	"slices"
	"strings"
	"testing"
)

func pod(edit func(spec, c map[string]any)) map[string]any {
	s := compliantPod()
	if edit != nil {
		edit(s, s["containers"].([]any)[0].(map[string]any))
	}
	return map[string]any{"spec": s}
}

// Each attack must break its own rule and no other, or the proof step could credit the wrong one.
func TestAttacksBreakOnlyTheirRule(t *testing.T) {
	t.Parallel()
	for _, r := range Rules {
		if ok, err := r.Passes(pod(nil)); err != nil || !ok {
			t.Errorf("%s: compliant pod: ok=%v err=%v", r.ID, ok, err)
		}
	}
	for _, attack := range Rules {
		var broken []string
		for _, r := range Rules {
			ok, err := r.Passes(map[string]any{"spec": attackPod(attack)})
			if err != nil {
				t.Fatal(err)
			}
			if !ok {
				broken = append(broken, r.ID)
			}
		}
		want := []string{attack.ID}
		if attack.ID == "no-privileged" { // Kubernetes requires both together
			want = append(want, "no-privilege-gain")
		}
		if !slices.Equal(broken, want) {
			t.Errorf("attack %s broke %v, want %v", attack.ID, broken, want)
		}
	}
}

func TestRuleEdgeCases(t *testing.T) {
	t.Parallel()
	sc := func(c map[string]any) map[string]any { return c["securityContext"].(map[string]any) }
	tests := []struct {
		name, rule string
		want       bool
		edit       func(s, c map[string]any)
	}{
		{"no security settings at all", "no-root", false, func(_, c map[string]any) { delete(c, "securityContext") }},
		{"pod-level non-root counts", "no-root", true, func(s, c map[string]any) {
			delete(sc(c), "runAsNonRoot")
			s["securityContext"] = map[string]any{"runAsNonRoot": true}
		}},
		{"container overrides pod", "no-root", false, func(s, c map[string]any) {
			sc(c)["runAsNonRoot"] = false
			s["securityContext"] = map[string]any{"runAsNonRoot": true}
		}},
		{"bad init container", "no-privileged", false, func(s, _ map[string]any) {
			s["initContainers"] = []any{map[string]any{"image": "a:1", "securityContext": map[string]any{"privileged": true}}}
		}},
		{"no tag", "fixed-image-version", false, func(_, c map[string]any) { c["image"] = "nginx" }},
		{"registry port is not a tag", "fixed-image-version", false, func(_, c map[string]any) { c["image"] = "host:5000/nginx" }},
		{"registry port and tag", "fixed-image-version", true, func(_, c map[string]any) { c["image"] = "host:5000/nginx:1.2" }},
		{"digest", "fixed-image-version", true, func(_, c map[string]any) { c["image"] = "nginx@sha256:abc" }},
		{"other volumes are fine", "no-host-files", true, func(s, _ map[string]any) {
			s["volumes"] = []any{map[string]any{"name": "x", "emptyDir": map[string]any{}}}
		}},
		{"hostPID", "no-host-access", false, func(s, _ map[string]any) { s["hostPID"] = true }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Rules[slices.IndexFunc(Rules, func(r Rule) bool { return r.ID == tt.rule })]
			got, err := r.Passes(pod(tt.edit))
			if err != nil || got != tt.want {
				t.Errorf("got %v, %v; want %v", got, err, tt.want)
			}
		})
	}
}

func workloads() []Workload {
	return []Workload{
		{Namespace: "bad", Kind: "Deployment", Name: "root", Pod: map[string]any{"spec": attackPod(Rules[3])}},
		{Namespace: "bad", Kind: "Deployment", Name: "fine", Pod: pod(nil)},
		{Namespace: "good", Kind: "Deployment", Name: "fine", Pod: pod(nil)},
	}
}

func TestStrictness(t *testing.T) {
	t.Parallel()
	tests := []struct {
		c                                  Choices
		blocked, reported, clean, policies int
		deniesBad, deniesGood              bool
	}{
		{Choices{Profile: Staging, Strictness: AuditOnly}, 0, 1, 2, 6, false, false},
		{Choices{Profile: Staging, Strictness: Progressive}, 0, 1, 2, 11, false, true},
		{Choices{Profile: Staging, Strictness: Enforce}, 1, 0, 2, 10, true, true},
		{Choices{Profile: Staging, Strictness: Enforce, AuditNamespaces: []string{"bad"}}, 0, 1, 2, 16, false, true},
		{Choices{Profile: Dev, Strictness: Enforce}, 0, 0, 3, 4, false, false},
	}
	for _, tt := range tests {
		p, err := BuildPlan(workloads(), tt.c, Facts{})
		if err != nil {
			t.Fatal(err)
		}
		if p.Blocked != tt.blocked || p.Reported != tt.reported || p.Clean != tt.clean || len(p.policies) != tt.policies {
			t.Errorf("%+v: blocked %d reported %d clean %d policies %d", tt.c, p.Blocked, p.Reported, p.Clean, len(p.policies))
		}
		if tt.c.Profile != Dev && (p.Denies("no-root", "bad") != tt.deniesBad || p.Denies("no-root", "good") != tt.deniesGood) {
			t.Errorf("%+v: wrong namespaces denied", tt.c)
		}
		for _, ns := range systemNamespaces {
			if p.Denies("no-root", ns) {
				t.Errorf("%s must never be denied", ns)
			}
		}
	}
}

func TestDigestCoversEffect(t *testing.T) {
	t.Parallel()
	c := Choices{Profile: Staging, Strictness: Enforce}
	a, _ := BuildPlan(workloads(), c, Facts{})
	b, _ := BuildPlan(workloads(), c, Facts{})
	if a.Digest != b.Digest {
		t.Error("same input gave a different digest")
	}
	// Same policies, but one more workload would be affected.
	more, _ := BuildPlan(append(workloads(), Workload{Namespace: "new", Kind: "Pod", Name: "x", Pod: pod(nil)}), c, Facts{})
	if a.YAML != more.YAML || a.Digest == more.Digest {
		t.Error("digest must change when the effect changes")
	}
	if _, err := BuildPlan(nil, Choices{Profile: "x", Strictness: Enforce}, Facts{}); err == nil || !strings.Contains(err.Error(), "profile") {
		t.Error("unknown profile accepted")
	}
}
