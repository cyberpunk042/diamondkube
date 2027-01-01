package guard

import (
	"strings"
	"testing"
	"time"
)

func TestRefusedPods(t *testing.T) {
	t.Parallel()
	n, start := emptyNotes(), time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	n.Started = start
	why := func(id string) []Reason { return []Reason{ruleByID(id).reason()} }
	l := []Refusal{
		{Namespace: "shop", Kind: "Deployment", Name: "api", At: start.Add(time.Minute), Now: true, App: true, By: "A rule of DiamondKube", Reasons: why("no-root")},
		{Namespace: "shop", Kind: "Pod", Name: "shell-1", At: start.Add(time.Minute), By: "A rule of DiamondKube", Reasons: why("no-privileged")},
		{Namespace: "shop", Kind: "Pod", Name: "tool", At: start.Add(time.Minute), By: "A rule of DiamondKube", Reasons: why("no-root")},
		{Namespace: "shop", Kind: "Pod", Name: "old", At: start.Add(-time.Minute), By: "A rule of DiamondKube", Reasons: why("no-host-files")},
	}
	n.turnedAway(start.Add(2*time.Minute), "prod", l)
	said := n.Waiting
	want(t, n, "Can't start on prod: 1 app", "Refused on prod: 1 dangerous pod")
	if a, b := said[0].Text(), said[1].Text(); !strings.Contains(a, "api in shop can't start new pods") || !strings.Contains(b, "shell-1 in shop") || !strings.Contains(b, "taken over its node") {
		t.Error(a, b)
	}

	// The same events again, and a pod with a new name for the same mistake.
	l[1].Name, l[1].At = "shell-2", start.Add(20*time.Minute)
	n.turnedAway(start.Add(21*time.Minute), "prod", l)
	want(t, n)
	n.summarize(start.Add(time.Hour), "prod", false)
	s := n.Waiting[0].Text()
	for _, x := range []string{"api in shop couldn't start new pods", "Someone tried to start tool in shop", "Someone tried to start shell-1 in shop"} {
		if !strings.Contains(s, x) {
			t.Errorf("%q isn't in %s", x, s)
		}
	}
	if strings.Contains(s, "old in shop") {
		t.Error("that was before the watcher started")
	}
	n.summarize(start.Add(48*time.Hour), "prod", false)
	if len(n.Turned) != 0 || strings.Contains(n.Waiting[1].Text(), "in shop") {
		t.Errorf("%+v", n.Turned)
	}
}

func TestCounts(t *testing.T) {
	t.Parallel()
	page := `# HELP apiserver_validating_admission_policy_check_total x
apiserver_validating_admission_policy_check_total{enforcement_action="deny",error_type="invalid_error",policy="diamondkube-no-privileged",policy_binding="diamondkube-no-privileged"} 5
apiserver_validating_admission_policy_check_total{enforcement_action="deny",error_type="no_error",policy="diamondkube-no-privileged-debug",policy_binding="diamondkube-no-privileged-debug"} 2
apiserver_validating_admission_policy_check_total{enforcement_action="audit",error_type="no_error",policy="diamondkube-no-root",policy_binding="x"} 7
apiserver_validating_admission_policy_check_total{enforcement_action="deny",error_type="no_error",policy="other",policy_binding="diamondkube-no-root"} 9
apiserver_request_total{x="` + strings.Repeat("y", 70<<10) + `"} 1
process_start_time_seconds 1.79873666737e+09
`
	server, by, err := readCounts(strings.NewReader(page), policyPrefix)
	if err != nil || server != "1.79873666737e+09" || len(by) != 1 || by["no-privileged"] != 7 {
		t.Fatal(server, by, err)
	}
	// A renamed setup counts its own rules, and another brand's never.
	_, branded, err := readCounts(strings.NewReader(strings.ReplaceAll(page, "policy=\"diamondkube-", "policy=\"acme-")), "acme-")
	if err != nil || len(branded) != 1 || branded["no-privileged"] != 7 {
		t.Fatal(branded, err)
	}
	_, foreign, err := readCounts(strings.NewReader(strings.ReplaceAll(page, "policy=\"diamondkube-", "policy=\"acme-")), policyPrefix)
	if err != nil || len(foreign) != 0 {
		t.Fatal(foreign, err)
	}

	n, start := emptyNotes(), time.Unix(1798736700, 0)
	n.Started = start
	if d := n.since(server, by); d != nil {
		t.Error("it counted long before we looked: ", d)
	}
	if d := n.since(server, map[string]int{"no-privileged": 9}); d["no-privileged"] != 2 {
		t.Error(d)
	}
	// Another server has numbers of its own. One that started after us counts from zero.
	if d := n.since("1.7987369e+09", map[string]int{"no-privileged": 3}); d["no-privileged"] != 3 {
		t.Error(d)
	}
	if n.since("", nil) != nil {
		t.Error("a server that doesn't say when it started")
	}
	for i := range 9 {
		n.since(strings.Repeat("1", 9)+string(rune('0'+i)), nil)
	}
	if len(n.Servers) != maxServers {
		t.Error(len(n.Servers))
	}

	n.counted(start, "prod", map[string]int{"no-privileged": 2, "no-root": 4, "unheard-of": 1})
	n.counted(start.Add(time.Hour), "prod", map[string]int{"no-privileged": 1})
	want(t, n, "Refused on prod: a dangerous pod")
	n.summarize(start.Add(2*time.Hour), "prod", false)
	if s := n.Waiting[0].Text(); !strings.Contains(s, "Kubernetes itself refused 3 pods: "+ruleByID("no-privileged").Title) || !strings.Contains(s, "refused 4 pods") {
		t.Error(s)
	}

	// If an app is known to try again and again, that's what counts here.
	n = emptyNotes()
	n.turnedAway(start, "prod", []Refusal{{Namespace: "a", Kind: "Deployment", Name: "b", At: start, App: true, By: "x", Reasons: []Reason{ruleByID("no-privileged").reason()}}})
	n.Waiting = nil
	n.counted(start.Add(time.Minute), "prod", map[string]int{"no-privileged": 9})
	want(t, n)
}
