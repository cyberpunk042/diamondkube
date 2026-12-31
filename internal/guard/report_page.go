package guard

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"strings"
)

//go:embed report.html
var reportPage string

var statusWords = map[string]string{Met: "Holds everywhere we looked", Partly: "Holds in part", NotMet: "Doesn't hold", Judge: "You decide", Unknown: "Can't be seen from here",
	"level-0": "Nothing yet", "level-1": "Supported at baseline", "level-2": "Supported at intermediary", "level-3": "Supported at zero trust"}

var reportTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"join":  func(l []string) string { return strings.Join(l, ", ") },
	"side":  facetTitle,
	"level": func(n int) string { return strings.ToUpper(levelNames[n][:1]) + levelNames[n][1:] },
	"words": func(s string) string { return statusWords[s] },
	"short": func(s string) string {
		s = strings.TrimSpace(strings.Join(strings.Fields(s), " "))
		if r := []rune(s); len(r) > 320 {
			return string(r[:320]) + "…"
		}
		return s
	},
	"counts": Standard.Counts,
}).Parse(reportPage))

// Page is the report as one file that opens in any browser, also without a network. It prints well.
func (r *Report) Page() ([]byte, error) {
	var b bytes.Buffer
	err := reportTemplate.Execute(&b, r)
	return b.Bytes(), err
}

// Counts says in one line how the points of a standard turned out.
func (s Standard) Counts() string {
	n, out := map[string]int{}, []string{}
	for _, c := range s.Controls {
		n[c.Status]++
	}
	for _, k := range []string{Met, Partly, NotMet, Judge, "level-3", "level-2", "level-1", "level-0", Unknown} {
		if n[k] > 0 {
			out = append(out, fmt.Sprintf("%s: %d", statusWords[k], n[k]))
		}
	}
	return strings.Join(out, " · ")
}
