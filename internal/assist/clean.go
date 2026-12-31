package assist

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// What goes out: secrets never belong in the facts, and this is the second net under that. It also
// covers what a person types.
var secrets = []*regexp.Regexp{
	regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(-----END [A-Z ]*PRIVATE KEY-----|$)`),
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]*)?`),
	regexp.MustCompile(`\b(AKIA|ASIA)[A-Z0-9]{12,}`),
	regexp.MustCompile(`\b(gh[pousr]_|github_pat_|glpat-|xox[a-z]-|sk-|re_|AIza|hvs\.)[A-Za-z0-9_-]{12,}`),
	regexp.MustCompile(`(?i)\bhttps://hooks\.slack\.com/\S+`),
	regexp.MustCompile(`(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)["']?\s*[=:]\s*["']?[^\s"',;]+`),
	regexp.MustCompile(`://[^/\s:@]+:[^/\s@]+@`),
	regexp.MustCompile(`\b[A-Za-z0-9+_]{40,}={0,2}`),
}

const removed = "(removed: it looked like a secret)"

var digest = regexp.MustCompile(`@?sha256:[a-f0-9]{64}`)

// scrub takes out what looks like a secret. It would rather take out too much.
func scrub(s string) string {
	s = digest.ReplaceAllString(s, "") // it says nothing to a reader, and looks like a secret
	for _, r := range secrets {
		s = r.ReplaceAllString(s, removed)
	}
	return s
}

// visible drops marks that nobody can see, or that change the order in which text is shown.
func visible(s string) string {
	return strings.Map(func(r rune) rune {
		if r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r)) {
			if r == '\t' {
				return ' '
			}
			return -1
		}
		return r
	}, s)
}

// mask swaps a cluster's own names for numbers, and back.
type mask struct {
	to   map[string]string // name → number
	from []string          // number → name, starting at 1
	long []string          // longest first
}

var (
	token   = regexp.MustCompile(`[A-Za-z0-9](?:[A-Za-z0-9._/@-]*[A-Za-z0-9])?`)
	alias   = regexp.MustCompile(`(?i)\bname-(\d+)\b`)
	address = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)
	webSite = regexp.MustCompile(`(?i)\bhttps?://[^\s"')]+`)
	imageAt = regexp.MustCompile(`\b[a-z0-9-]+(\.[a-z0-9-]+)+(:\d+)?/[a-z0-9][A-Za-z0-9._/@:-]*[A-Za-z0-9]`)
)

// newMask gives each name a number, in the order they come in: name-1, name-2. Longer names are tried first,
// so that shop-api isn't read as shop.
func newMask(names []string) *mask {
	m := &mask{to: map[string]string{}}
	for _, n := range names {
		n = strings.ToLower(n)
		if _, ok := m.to[n]; n == "" || ok {
			continue
		}
		m.from = append(m.from, n)
		m.to[n] = fmt.Sprintf("name-%d", len(m.from))
	}
	m.long = slices.Clone(m.from)
	slices.SortFunc(m.long, func(a, b string) int { return len(b) - len(a) })
	return m
}

// word hides one word, and tells whether it was a name. A pod keeps the number of its app: name-3-….
func (m *mask) word(s string) (string, bool) {
	low := strings.ToLower(s)
	if a := m.to[low]; a != "" {
		return a, true
	}
	for _, n := range m.long { // such as a pod, which has its app's name in front
		if strings.HasPrefix(low, n+"-") {
			return m.to[n] + "-…", true
		}
	}
	return s, false
}

// hide replaces the names it knows, and everything that looks like an address, in one piece of text.
func (m *mask) hide(s string) string {
	s = webSite.ReplaceAllString(s, "(an address)")
	s = token.ReplaceAllStringFunc(s, func(t string) string {
		if a, ok := m.word(t); ok {
			return a
		}
		for _, sep := range []string{"/", "."} {
			if !strings.Contains(t, sep) {
				continue
			}
			parts, any := strings.Split(t, sep), false
			for i, p := range parts {
				a, ok := m.word(p)
				if !ok && sep == "/" && strings.Contains(p, ".") {
					if b := m.dots(p); b != p {
						a, ok = b, true
					}
				}
				parts[i], any = a, any || ok
			}
			if any {
				return strings.Join(parts, sep)
			}
		}
		return t
	})
	s = imageAt.ReplaceAllStringFunc(s, func(t string) string {
		if strings.HasPrefix(t, "docker.io/library/") {
			return t
		}
		return "(an image)"
	})
	return address.ReplaceAllString(s, "(an address)")
}

// dots hides each part of an address such as api.shop.svc.
func (m *mask) dots(s string) string {
	parts := strings.Split(s, ".")
	for i, p := range parts {
		parts[i], _ = m.word(p)
	}
	return strings.Join(parts, ".")
}

// show puts the real names back, for the person's own screen.
func (m *mask) show(s string) string {
	return alias.ReplaceAllStringFunc(s, func(a string) string {
		var n int
		if _, err := fmt.Sscanf(strings.ToLower(a), "name-%d", &n); err != nil || n < 1 || n > len(m.from) {
			return a
		}
		return m.from[n-1]
	})
}

// What comes in: only plain sentences get through. Commands, files and links from a model never
// reach the screen, because the text it read may come from an attacker.
var (
	command = regexp.MustCompile(`(?i)(^|[\s$>#("':])(sudo\s+\S|` +
		`kubectl\s+(-\S|(apply|delete|get|edit|patch|label|annotate|create|run|exec|scale|rollout|set|describe|logs|drain|cordon|replace|auth|config|port-forward|cp|debug|taint|expose)\b)|` +
		`helm\s+(-\S|(install|upgrade|uninstall|repo|rollback|template|pull|get|show)\b)|` +
		`(docker|podman|nerdctl|crictl|ctr)\s+(-\S|(run|pull|push|exec|build|login|load)\b)|` +
		`(istioctl|cilium|calicoctl|cosign|gcloud|aws|az|eksctl|kubeadm|argocd|flux|k3s)\s+(-[a-z-]|\S+\s+--?[a-z])|` +
		`(curl|wget)\s+(-[a-z-]|http|\S+\.\S)|(ba|z|da)?sh\s+(-[a-z]|<|\S+\.sh)|(python3?|perl|ruby|node)\s+(-[a-z]\s|\S+\.(py|pl|rb|js)\b)|` +
		`(chmod|chown|rm|nc|ncat|eval)\s+(-[a-z]|\+x|/|\$)|(apt|apt-get|apk|yum|dnf|pip3?|npm)\s+(install|add)\b)|\|\s*(ba|z|da)?sh\b`)
	file    = regexp.MustCompile(`^\s*(-\s+)?["']?(apiVersion|kind|metadata|spec|data|stringData|rules|containers|securityContext|command|args|image|hostPath|hostNetwork|privileged|matchLabels|ingress|egress|validationActions|failurePolicy|roleRef|subjects|template|volumes|namespace|labels|annotations)["']?\s*:`)
	link    = regexp.MustCompile(`(?i)!?\[([^\]\[]*)\]\(\s*[^)]*\)|\b[a-z][a-z0-9+.-]{1,20}://\S+|\bwww\.\S+|\b(javascript|data|mailto|vbscript):\S+`)
	site    = regexp.MustCompile(`(?i)\b([a-z0-9-]+\.)+(com|net|org|io|dev|sh|ru|cn|xyz|top|info|co|me|app|cloud|site|online|link|click|zip|run|ai|gg|cc|tk|biz|eu|uk|de|fr)\b(/\S*)?`)
	tag     = regexp.MustCompile(`</?[A-Za-z!][^<>]*>`)
	target  = regexp.MustCompile(` *\[\[[^\[\]]*\]\]`)
	place   = regexp.MustCompile(`\[\[\s*([a-z-]+)\s*\]\]`)
	marks   = regexp.MustCompile("\\*\\*|__|`|^#{1,6}\\s+")
	thought = regexp.MustCompile(`(?i)</?(think|thinking|reasoning)>`)
)

const (
	noCommand = "(DiamondKube left out a command that the model wrote.)"
	noFile    = "(DiamondKube left out a file that the model wrote.)"
	noLink    = "(link removed)"
	maxAnswer = 20_000
)

// Places are where an answer may point to. The page has a button of its own for each.
var Places = []string{"permissions", "starting", "network", "running", "images", "vulnerabilities", "watching", "identity", "refused", "reach", "paths", "rights", "cloud", "ai", "wizard"}

// cleaner lets a model's answer through, line by line.
type cleaner struct {
	mask  *mask // nil if names aren't hidden
	emit  func(string)
	rest  string   // the start of a line that isn't complete yet
	fence bool     // inside a block of code
	think bool     // inside what the model wrote while thinking
	left  string   // the last remark, so that it isn't repeated for every line
	size  int      // of what was passed on
	see   []string // the pages that it points to
	short bool     // the answer was cut off
}

// write takes the answer in whatever pieces it arrives. Only whole lines are judged, because half a link or
// half a command looks harmless.
func (c *cleaner) write(s string) {
	c.rest += s
	for {
		i := strings.IndexByte(c.rest, '\n')
		if i < 0 {
			// Without a line's end there's nothing to judge yet, but don't keep everything either.
			if len(c.rest) > maxAnswer {
				c.line(c.rest)
				c.rest = ""
			}
			return
		}
		c.line(c.rest[:i])
		c.rest = c.rest[i+1:]
	}
}

// end cleans the last line, which may have no line's end.
func (c *cleaner) end() {
	if c.rest != "" {
		c.line(c.rest)
		c.rest = ""
	}
}

// say passes a clean line on, until the answer has reached its longest.
func (c *cleaner) say(s string) {
	if c.short {
		return
	}
	if room := maxAnswer - c.size - 1; len(s) > room {
		c.short = true
		s = strings.ToValidUTF8(s[:max(room, 0)], "")
	}
	c.size += len(s) + 1
	c.emit(s + "\n")
}

// instead writes a remark in place of what was left out, once for several lines in a row.
func (c *cleaner) instead(s string) {
	if c.left != s {
		c.left = s
		c.say(s)
	}
}

// line cleans one whole line of an answer, and leaves out what the model wrote while thinking.
func (c *cleaner) line(s string) {
	s = visible(s)
	for thought.MatchString(s) {
		at := thought.FindStringIndex(s)
		if s[at[0]+1] != '/' {
			c.think = true
			s = s[:at[0]] + s[at[1]:]
			continue
		}
		c.think = false // what came before was the end of a thought
		s = s[at[1]:]
	}
	if c.think {
		return
	}
	if t := strings.TrimSpace(s); strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
		if c.fence = !c.fence; c.fence {
			c.instead(noFile)
		}
		return
	}
	if c.fence {
		return
	}
	for _, m := range place.FindAllStringSubmatch(s, -1) {
		if slices.Contains(Places, m[1]) && !slices.Contains(c.see, m[1]) {
			c.see = append(c.see, m[1])
		}
	}
	had := strings.TrimSpace(s) != ""
	s = strings.TrimRight(tag.ReplaceAllString(target.ReplaceAllString(s, ""), ""), " ") // before looking for commands
	s = marks.ReplaceAllString(s, "")
	switch {
	case file.MatchString(s):
		c.instead(noFile)
		return
	case command.MatchString(s):
		c.instead(noCommand)
		return
	}
	s = link.ReplaceAllString(s, noLink)
	s = site.ReplaceAllStringFunc(s, func(t string) string {
		if host, _, _ := strings.Cut(strings.ToLower(t), "/"); slices.Contains([]string{"docker.io", "registry.k8s.io", "ghcr.io", "quay.io", "gcr.io"}, host) {
			return t
		}
		return noLink
	})
	if c.mask != nil {
		s = c.mask.show(s)
	}
	if strings.Trim(s, " .:-*") == "" && had {
		return // it only held places to go
	}
	c.left = ""
	c.say(s)
}
