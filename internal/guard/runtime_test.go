package guard

import (
	"slices"
	"strings"
	"testing"
)

func app(edit func(spec, c map[string]any)) Workload {
	return Workload{Namespace: "shop", Kind: "Deployment", Name: "web", Selector: map[string]string{"app": "web"},
		Pod: pod(func(s, c map[string]any) {
			c["command"] = []any{"/usr/bin/server"}
			if edit != nil {
				edit(s, c)
			}
		})}
}

// A guard must hold back when the app's own definition shows it needs the thing.
func TestGuardConflicts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		watch []string
		edit  func(s, c map[string]any)
	}{
		{"plain server", nil, nil},
		{"starts with a shell", []string{"no-shell"}, func(_, c map[string]any) { c["command"] = []any{"/bin/bash", "-c", "exec server"} }},
		{"starts a script", []string{"no-shell"}, func(_, c map[string]any) { c["command"] = []any{"/app/start.sh"} }},
		{"npm starts a shell", []string{"no-shell"}, func(_, c map[string]any) { c["command"] = []any{"npm", "start"} }},
		{"shell-like word is fine", nil, func(_, c map[string]any) { c["command"] = []any{"/usr/bin/flash", "--dash"} }},
		{"hidden start command", []string{"no-shell"}, func(_, c map[string]any) { delete(c, "command") }},
		{"health check uses a shell", []string{"no-shell"}, func(_, c map[string]any) {
			c["livenessProbe"] = map[string]any{"exec": map[string]any{"command": []any{"sh", "-c", "true"}}}
		}},
		{"stop hook uses a shell", []string{"no-shell"}, func(_, c map[string]any) {
			c["lifecycle"] = map[string]any{"preStop": map[string]any{"exec": map[string]any{"command": []any{"/bin/sh", "-c", "true"}}}}
		}},
		{"init container installs packages", []string{"no-shell", "no-package-managers"}, func(s, _ map[string]any) {
			s["initContainers"] = []any{map[string]any{"command": []any{"sh", "-c", "apk add curl"}}}
		}},
		{"own service account", []string{"no-credentials"}, func(s, _ map[string]any) { s["serviceAccountName"] = "operator" }},
		{"runs from /tmp", []string{"no-dropped-tools"}, func(_, c map[string]any) { c["command"] = []any{"/tmp/server"} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := app(tt.edit)
			rs := guardsFor(w, Choices{Runtime: RuntimeBlock}, nil)
			ps := armorPolicies([]Workload{w}, [][]GuardResult{rs})
			for i, r := range rs {
				want := RuntimeBlock
				if slices.Contains(tt.watch, r.Guard) {
					want = RuntimeWatch
				}
				if r.Mode != want || (want == RuntimeWatch) != (r.Why != "") {
					t.Errorf("%s: %s (%q), want %s", r.Guard, r.Mode, r.Why, want)
				}
				if a := ps[i].Object["spec"].(map[string]any)["action"]; (a == "Block") != (want == RuntimeBlock) {
					t.Errorf("%s: policy action %v, want %s", r.Guard, a, want)
				}
			}
		})
	}
}

func TestGuardModes(t *testing.T) {
	t.Parallel()
	w := app(nil)
	modes := func(w Workload, c Choices, seen Seen) string {
		rs := guardsFor(w, c, seen)
		var out []string
		for _, r := range rs {
			out = append(out, r.Mode)
		}
		return strings.Join(out, " ")
	}
	if got := modes(w, Choices{Runtime: RuntimeOff}, nil); got != "" {
		t.Errorf("off: %s", got)
	}
	if got := modes(w, Choices{Runtime: RuntimeWatch}, nil); got != "Watch Watch Watch Watch" {
		t.Errorf("watch: %s", got)
	}
	if got := modes(w, Choices{Runtime: RuntimeBlock}, Seen{"shop/diamondkube-no-shell-deployment-web": "/bin/sh"}); got != "Block Block Watch Block" {
		t.Errorf("seen using a shell: %s", got)
	}
	if got := modes(w, Choices{Runtime: RuntimeBlock, AuditNamespaces: []string{"shop"}}, nil); got != "Watch Watch Watch Watch" {
		t.Errorf("report-only namespace: %s", got)
	}
	// An empty selector would match every pod in the namespace.
	w.Selector = nil
	if guardsFor(w, Choices{Runtime: RuntimeBlock}, nil) != nil {
		t.Error("an app without labels got guards")
	}
	w.Name = strings.Repeat("x", 253)
	if n := guardName(Guards[0], w); len(n) > 253 {
		t.Errorf("name has %d characters", len(n))
	}
}

// The container runtime wraps the reason in a long message, so it must not be cut before we read it.
func TestExecErrors(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("Internal error occurred: failed to start exec: ", 10)
	if r := (execResult{stderr: long + `exec: "/bin/sh": permission denied`}); !r.denied() || r.missing() {
		t.Error("refusal not recognised")
	}
	if r := (execResult{stderr: long + `exec: "/bin/bash": stat /bin/bash: no such file or directory`}); r.denied() || !r.missing() {
		t.Error("missing program not recognised")
	}
}
