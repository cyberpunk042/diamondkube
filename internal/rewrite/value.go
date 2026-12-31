package rewrite

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/api/resource"
)

// place is where a value is, written in CEL. The base is always there. A field may not be.
type place struct {
	base   string
	fields []string
	firm   int // this many of the fields are always there
}

func (p place) field(name string) place {
	return place{base: p.base, fields: append(slices.Clip(p.fields), name), firm: p.firm}
}

// known is the same place, where the value turned out to be there.
func (p place) known() place { p.firm = len(p.fields); return p }

func (p place) last() string {
	if len(p.fields) == 0 {
		return ""
	}
	return p.fields[len(p.fields)-1]
}

var plainName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// reserved words can't follow a dot in CEL.
var reserved = strings.Fields("true false null in as break const continue else for function if import let loop package namespace return var void while")

func dotted(name string) bool {
	return plainName.MatchString(name) && (name == "namespace" || !slices.Contains(reserved, name))
}

// maybe says that the value can be missing.
func (p place) maybe() bool { return len(p.fields) > p.firm }

// sure reads the value. If it's missing, that's an error in CEL.
func (p place) sure() string {
	s := p.base
	for _, f := range p.fields {
		if dotted(f) {
			s += "." + f
		} else {
			s += "[" + quote(f) + "]"
		}
	}
	return s
}

// option reads the value as an optional one. Only for a place that may be missing.
func (p place) option() string {
	s := place{base: p.base, fields: p.fields[:p.firm]}.sure()
	for _, f := range p.fields[p.firm:] {
		if dotted(f) {
			s += ".?" + f
		} else {
			s += "[?" + quote(f) + "]"
		}
	}
	return s
}

// or reads the value, or gives another one if it's missing.
func (p place) or(other string) string {
	if !p.maybe() {
		return p.sure()
	}
	return p.option() + ".orValue(" + other + ")"
}

// there says that the value isn't missing.
func (p place) there() string {
	switch n := len(p.fields); {
	case !p.maybe():
		return "true"
	case n == p.firm+1 && dotted(p.last()):
		return "has(" + p.sure() + ")"
	case n == p.firm+1:
		return quote(p.last()) + " in " + place{base: p.base, fields: p.fields[:n-1]}.sure()
	}
	return p.option() + ".hasValue()"
}

// quote writes a text for CEL.
func quote(s string) string {
	s = strings.NewReplacer(`\`, `\\`, `'`, `\'`, "\n", `\n`, "\r", `\r`, "\t", `\t`).Replace(s)
	return "'" + s + "'"
}

// quoteAll writes a list of texts in CEL.
func quoteAll(list []string) string {
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = quote(s)
	}
	return "[" + strings.Join(out, ", ") + "]"
}

// join puts conditions together. Alternatives inside others get parentheses.
func join(sign string, conds ...string) string {
	neutral, final := "true", "false"
	if sign == "||" {
		neutral, final = final, neutral
	}
	var out []string
	for _, c := range conds {
		switch {
		case c == final:
			return final
		case c == neutral || c == "" || slices.Contains(out, c):
		default:
			out = append(out, c)
		}
	}
	switch len(out) {
	case 0:
		return neutral
	case 1:
		return out[0]
	}
	for i, c := range out {
		if loose(c) {
			out[i] = "(" + c + ")"
		}
	}
	return strings.Join(out, " "+sign+" ")
}

func and(conds ...string) string { return join("&&", conds...) }
func or(conds ...string) string  { return join("||", conds...) }

// outside gives a condition without what's in brackets and quotes.
func outside(s string) string {
	var b strings.Builder
	depth := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\'':
			for i++; i < len(s) && s[i] != '\''; i++ {
				if s[i] == '\\' {
					i++
				}
			}
		case strings.IndexByte("([{", c) >= 0:
			depth++
		case strings.IndexByte(")]}", c) >= 0:
			depth--
		case depth == 0:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// loose says that a condition needs parentheses next to another sign.
func loose(s string) bool {
	o := outside(s)
	return strings.Contains(o, "||") || strings.Contains(o, "&&") || strings.Contains(o, " ? ")
}

// bare takes off parentheses that are around everything.
func bare(s string) string {
	if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") && outside(s) == "" {
		if depth := 0; !strings.ContainsFunc(s[:len(s)-1], func(c rune) bool {
			switch c {
			case '(':
				depth++
			case ')':
				depth--
			}
			return depth == 0
		}) {
			return s[1 : len(s)-1]
		}
	}
	return s
}

// not turns a condition around, as short as possible.
func not(c string) string {
	switch c {
	case "true":
		return "false"
	case "false":
		return "true"
	}
	o := outside(c)
	if strings.HasPrefix(c, "!") && !strings.ContainsAny(o[1:], " !") {
		return c[1:]
	}
	if n := strings.Count(o, "=="); n == 1 && !loose(c) {
		if a, b, ok := strings.Cut(c, " == "); ok && !strings.Contains(outside(a), "==") && strings.Count(c, " == ") == 1 {
			return a + " != " + b
		}
	}
	if strings.Contains(o, " ") {
		return "!(" + c + ")"
	}
	return "!" + c
}

// wild says that a text has a wildcard: * for anything, ? for one character.
func wild(s string) bool { return strings.ContainsAny(s, "*?") }

// expression turns a text with wildcards into a regular expression.
func expression(s string) string {
	var b strings.Builder
	b.WriteString("^")
	for _, c := range s {
		switch c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return strings.TrimPrefix(strings.TrimSuffix(b.String()+"$", ".*$"), "^.*")
}

// like says that a text, which is there, fits one with wildcards.
func like(value, s string) string {
	inner := strings.Trim(s, "*")
	switch {
	case s != "" && inner == "":
		return "true"
	case s == "?*" || s == "*?":
		return value + " != ''"
	case !wild(s):
		return value + " == " + quote(s)
	case !wild(inner) && s == inner+"*":
		return value + ".startsWith(" + quote(inner) + ")"
	case !wild(inner) && s == "*"+inner:
		return value + ".endsWith(" + quote(inner) + ")"
	case !wild(inner) && s == "*"+inner+"*":
		return value + ".contains(" + quote(inner) + ")"
	}
	return value + ".matches(" + quote(expression(s)) + ")"
}

var spans = regexp.MustCompile(`^([-|\+]?\d+(?:\.\d+)?[A-Za-z]*)(!?-)([-|\+]?\d+(?:\.\d+)?[A-Za-z]*)$`)

// signs are what a text in a pattern can start with.
var signs = []string{">=", "<=", ">", "<", "!"}

func isDuration(s string) bool { _, err := time.ParseDuration(s); return err == nil }
func isQuantity(s string) bool { _, err := resource.ParseQuantity(s); return err == nil }

// durations are the texts that CEL and Go read as a duration.
const durations = `^[-+]?(0|([0-9]+([.][0-9]*)?(ns|us|ms|s|m|h))+)$`

// words says that a value meets a text from a pattern, such as "?*", ">= 1Gi", "!*:latest" or "a | b".
func words(v place, pattern string) string {
	var alts, same []string
	for _, alt := range strings.Split(pattern, "|") {
		alt = strings.Trim(alt, " ")
		if p := strings.TrimSpace(alt); p != "" && !strings.Contains(alt, "&") && !wild(p) && !number(p) && sign(p) == "" && spans.FindString(p) == "" {
			same = append(same, p)
			continue
		}
		var alls, none []string
		for _, one := range strings.Split(alt, "&") {
			one = strings.Trim(one, " ")
			if p := strings.TrimSpace(strings.TrimPrefix(one, "!")); sign(one) == "!" && p != "" && !wild(p) && !number(p) {
				none = append(none, p)
				continue
			}
			alls = append(alls, word(v, one))
		}
		switch len(none) {
		case 0:
		case 1:
			alls = append(alls, and(v.there(), v.sure()+" != "+quote(none[0])))
		default:
			alls = append(alls, and(v.there(), "!("+v.sure()+" in "+quoteAll(none)+")"))
		}
		alts = append(alts, and(alls...))
	}
	switch len(same) {
	case 0:
	case 1:
		alts = append(alts, v.or("''")+" == "+quote(same[0]))
		if same[0] == "true" || same[0] == "false" {
			alts[len(alts)-1] = "string(" + v.or("''") + ") == " + quote(same[0])
		}
	default:
		alts = append(alts, v.or("''")+" in "+quoteAll(same))
	}
	return or(alts...)
}

func number(s string) bool { return isQuantity(s) || isDuration(s) }

// sign is what a text starts with, such as >= or !.
func sign(s string) string {
	if len(s) >= 2 {
		for _, sg := range signs {
			if strings.HasPrefix(s, sg) {
				return sg
			}
		}
	}
	return ""
}

// word says that a value meets one part of a text from a pattern.
func word(v place, p string) string {
	sg := sign(p)
	if m := spans.FindStringSubmatch(p); sg == "" && m != nil {
		if m[2] == "-" {
			return and(word(v, ">= "+m[1]), word(v, "<= "+m[3]))
		}
		return or(word(v, "< "+m[1]), word(v, "> "+m[3]))
	}
	p = strings.TrimSpace(p[len(sg):])
	if number(p) {
		return size(v, sg, p)
	}
	switch sg {
	case ">", ">=", "<", "<=":
		return "false" // only numbers can be compared like this
	}
	value := v.sure()
	if wild(p) && !strings.ContainsFunc(p, func(c rune) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }) && p != "?*" && p != "*" {
		value = "string(" + value + ")" // it can be about a number
	}
	switch {
	case sg == "!" && p == "?*": // there, and empty
		return and(v.there(), value+" == ''")
	case sg == "!" && strings.Trim(p, "*") == "" && p != "":
		return "false"
	case sg == "!":
		return and(v.there(), not(like(value, p)))
	case p == "?*" || p == "*?":
		return v.or("''") + " != ''"
	case p == "":
		return and(v.there(), value+" == ''")
	case !strings.Contains(value, "string("):
		if strings.Trim(p, "*") != "" {
			return like(v.or("''"), p)
		}
	}
	return and(v.there(), like(value, p))
}

// size compares an amount, such as 1Gi, or a time, such as 30s. A missing value counts as 0.
func size(v place, sg, p string) string {
	value := v.or("'0'")
	if !strings.HasPrefix(value, "string(") {
		value = "string(" + value + ")"
	}
	if sg == "" {
		sg = "=="
	}
	cmp := sg
	if sg == "!" {
		cmp = "=="
	}
	var out string
	if isQuantity(p) {
		out = and("isQuantity("+value+")", fmt.Sprintf("quantity(%s).compareTo(quantity(%s)) %s 0", value, quote(p), cmp))
	} else {
		out = and(value+".matches("+quote(durations)+")", fmt.Sprintf("duration(%s) %s duration(%s)", value, cmp, quote(p)))
	}
	if sg == "!" {
		return "!(" + out + ")"
	}
	return out
}

// value says that a value is the same as one from a pattern.
func value(v place, want any) string {
	switch w := want.(type) {
	case string:
		return words(v, w)
	case bool:
		if w {
			return v.or("false") + " == true"
		}
		return v.or("true") + " == false"
	case int64:
		return "string(" + v.or("''") + ") == " + quote(strconv.FormatInt(w, 10))
	case int:
		return value(v, int64(w))
	case float64:
		if w == float64(int64(w)) {
			return value(v, int64(w))
		}
		return v.or("0") + " == " + strconv.FormatFloat(w, 'f', -1, 64)
	}
	// null in a pattern: missing, or empty
	x := v.sure()
	return or(not(v.there()), x+" == null", x+" == ''", x+" == 0", x+" == false")
}
