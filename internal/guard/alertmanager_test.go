package guard

import "testing"

func TestHeardBy(t *testing.T) {
	t.Parallel()
	const receivers = `
receivers:
- name: "null"
- name: team
  webhook_configs: [{url: <secret>}]
- name: other
  slack_configs: [{channel: "#x"}]
`
	for name, c := range map[string]struct{ route, want string }{
		"the chart's default":           {`{receiver: "null", routes: [{receiver: "null", matchers: ['alertname = "Watchdog"']}]}`, ""},
		"straight to a team":            {`{receiver: team}`, "team"},
		"one route for urgent alerts":   {`{receiver: "null", routes: [{receiver: team, matchers: ['severity="critical"']}]}`, "team"},
		"a route for other alerts":      {`{receiver: "null", routes: [{receiver: team, matchers: ['severity=warning']}]}`, ""},
		"swallowed on the way":          {`{receiver: team, routes: [{receiver: "null", matchers: ['severity =~ "crit.*"']}]}`, ""},
		"swallowed, but it goes on":     {`{receiver: team, routes: [{receiver: "null", match: {severity: critical}, continue: true}, {receiver: other, match_re: {alertname: "Diamond.*"}}]}`, "other"},
		"a receiver from the parent":    {`{receiver: team, routes: [{matchers: ['{severity="critical", alertname!="x"}']}]}`, "team"},
		"only for another namespace":    {`{receiver: "null", routes: [{receiver: team, matchers: ['namespace="shop"']}]}`, ""},
		"a regular expression is whole": {`{receiver: "null", routes: [{receiver: team, matchers: ['severity=~"crit"']}]}`, ""},
		"a condition we can't read":     {`{receiver: team, routes: [{receiver: "null", matchers: ['severity ? 1']}]}`, ""},
		"no such receiver":              {`{receiver: gone}`, ""},
	} {
		if got := heardBy("route: "+c.route+receivers, map[string]string{"alertname": stoppedAlert, "severity": "critical"}); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if heardBy("not: [yaml", nil) != "" {
		t.Error("broken settings")
	}
}
