package guard

import (
	"regexp"
	"strings"

	"sigs.k8s.io/yaml"
)

// A receiver's name says nothing: most Alertmanagers start with a route that sends everything to an
// empty receiver, and adding another one changes nothing until a route leads to it. So this follows
// the routes the way Alertmanager does.

// alertRoute is one step on an alert's way through Alertmanager. The first that takes it decides, unless it
// says to continue.
type alertRoute struct {
	Receiver string            `json:"receiver"`
	Match    map[string]string `json:"match"`
	MatchRE  map[string]string `json:"match_re"`
	Matchers []string          `json:"matchers"`
	Continue bool              `json:"continue"`
	Routes   []alertRoute      `json:"routes"`
}

var matcher = regexp.MustCompile(`^\s*"?([^"=!~\s]+)"?\s*(=~|!~|!=|=)\s*(?:"((?:[^"\\]|\\.)*)"|([^"{},]*?))\s*(?:,|$)`)

// heardBy returns the first receiver that an alert with these labels really reaches, or "" if
// nobody gets it. What it can't read counts as nobody.
func heardBy(config string, labels map[string]string) string {
	var c struct {
		Route     alertRoute       `json:"route"`
		Receivers []map[string]any `json:"receivers"`
	}
	if yaml.Unmarshal([]byte(config), &c) != nil {
		return ""
	}
	sends := map[string]bool{}
	for _, r := range c.Receivers {
		name, _ := r["name"].(string)
		for k, v := range r {
			if l, ok := v.([]any); ok && strings.HasSuffix(k, "_configs") && len(l) > 0 {
				sends[name] = true
			}
		}
	}
	names, ok := c.Route.follow(labels, "")
	if !ok {
		return ""
	}
	for _, n := range names {
		if sends[n] {
			return n
		}
	}
	return ""
}

// follow returns the receivers of an alert that reached this route. It's not ok if a condition on
// the way can't be read.
func (r alertRoute) follow(labels map[string]string, parent string) ([]string, bool) {
	if r.Receiver == "" {
		r.Receiver = parent
	}
	var out []string
	for _, next := range r.Routes {
		yes, ok := next.takes(labels)
		if !ok {
			return nil, false
		}
		if !yes {
			continue
		}
		names, ok := next.follow(labels, r.Receiver)
		if !ok {
			return nil, false
		}
		out = append(out, names...)
		if !next.Continue {
			break
		}
	}
	if len(out) == 0 {
		out = []string{r.Receiver}
	}
	return out, true
}

// takes reports whether an alert with these labels goes this way. ok is false if a condition can't be read.
func (r alertRoute) takes(labels map[string]string) (yes, ok bool) {
	yes = true
	test := func(name, op, value string) bool {
		if op == "=" || op == "!=" {
			yes = yes && (labels[name] == value) == (op == "=")
			return true
		}
		re, err := regexp.Compile("^(?:" + value + ")$")
		if err != nil {
			return false
		}
		yes = yes && re.MatchString(labels[name]) == (op == "=~")
		return true
	}
	for k, v := range r.Match {
		test(k, "=", v)
	}
	for k, v := range r.MatchRE {
		if !test(k, "=~", v) {
			return false, false
		}
	}
	for _, m := range r.Matchers {
		m = strings.TrimSpace(m)
		if strings.HasPrefix(m, "{") && strings.HasSuffix(m, "}") {
			m = m[1 : len(m)-1]
		}
		for strings.TrimSpace(m) != "" {
			p := matcher.FindStringSubmatch(m)
			if p == nil {
				return false, false
			}
			value := p[4]
			if value == "" {
				value = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\n`, "\n").Replace(p[3])
			}
			if !test(p[1], p[2], value) {
				return false, false
			}
			m = m[len(p[0]):]
		}
	}
	return yes, true
}
