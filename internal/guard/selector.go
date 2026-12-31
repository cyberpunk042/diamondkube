package guard

import (
	"errors"
	"regexp"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/labels"
)

// selector tells whether labels fit one of Calico's expressions, such as: role == "db" && has(team).
type selector func(labels.Set) verdict

var selectorToken = regexp.MustCompile(`^\s*(&&|\|\||==|!=|!|\(|\)|\{|\}|,|"[^"]*"|'[^']*'|[A-Za-z0-9_./-]+)`)

// selectorReader reads such an expression. Each label in it gets the prefix.
type selectorReader struct {
	tokens []string
	prefix string
}

var errSelector = errors.New("this expression can't be read")

// parseSelector reads one of Calico's expressions. An empty one fits everything. If we can't read it, nobody knows.
func parseSelector(text, prefix string) selector {
	r := &selectorReader{prefix: prefix}
	for rest := strings.TrimSpace(text); rest != ""; rest = strings.TrimSpace(rest) {
		t := selectorToken.FindString(rest)
		if t == "" {
			return func(labels.Set) verdict { return maybe }
		}
		r.tokens, rest = append(r.tokens, strings.TrimSpace(t)), rest[len(t):]
	}
	if len(r.tokens) == 0 {
		return func(labels.Set) verdict { return yes }
	}
	f, err := r.or()
	if err != nil || len(r.tokens) > 0 {
		return func(labels.Set) verdict { return maybe }
	}
	return func(l labels.Set) verdict { return says(f(l)) }
}

// next takes a token, or returns "" at the end.
func (r *selectorReader) next() string {
	if len(r.tokens) == 0 {
		return ""
	}
	t := r.tokens[0]
	r.tokens = r.tokens[1:]
	return t
}

// skip takes the next token if it's this one.
func (r *selectorReader) skip(t string) bool {
	if len(r.tokens) > 0 && r.tokens[0] == t {
		r.next()
		return true
	}
	return false
}

// or reads conditions with || between them. It binds less than &&.
func (r *selectorReader) or() (func(labels.Set) bool, error) {
	a, err := r.and()
	for err == nil && r.skip("||") {
		var b func(labels.Set) bool
		b, err = r.and()
		first := a
		a = func(l labels.Set) bool { return first(l) || b(l) }
	}
	return a, err
}

// and reads conditions with && between them.
func (r *selectorReader) and() (func(labels.Set) bool, error) {
	a, err := r.one()
	for err == nil && r.skip("&&") {
		var b func(labels.Set) bool
		b, err = r.one()
		first := a
		a = func(l labels.Set) bool { return first(l) && b(l) }
	}
	return a, err
}

// one reads a single condition, or one in brackets.
func (r *selectorReader) one() (func(labels.Set) bool, error) {
	if r.skip("!") {
		f, err := r.one()
		return func(l labels.Set) bool { return !f(l) }, err
	}
	if r.skip("(") {
		f, err := r.or()
		if err == nil && !r.skip(")") {
			err = errSelector
		}
		return f, err
	}
	word := r.next()
	if word == "" || strings.ContainsAny(word[:1], `"'{}),&|=!`) {
		return nil, errSelector
	}
	if len(r.tokens) > 0 && r.tokens[0] == "(" && slices.Contains([]string{"all", "global", "has"}, word) {
		r.next()
		name := ""
		if word == "has" {
			name = r.prefix + r.next()
		}
		if !r.skip(")") {
			return nil, errSelector
		}
		return map[string]func(labels.Set) bool{
			"all":    func(labels.Set) bool { return true },
			"global": func(l labels.Set) bool { return l["projectcalico.org/namespace"] == "" },
			"has":    func(l labels.Set) bool { _, ok := l[name]; return ok },
		}[word], nil
	}
	return r.compare(r.prefix + word)
}

// compare reads what comes after a label.
func (r *selectorReader) compare(label string) (func(labels.Set) bool, error) {
	op := r.next()
	if op == "not" && r.next() == "in" {
		op = "not in"
	}
	switch op {
	case "starts", "ends":
		if r.next() != "with" {
			return nil, errSelector
		}
	case "in", "not in":
		if !r.skip("{") {
			return nil, errSelector
		}
		var l []string
		for !r.skip("}") {
			v, ok := unquote(r.next())
			if !ok {
				return nil, errSelector
			}
			l = append(l, v)
			r.skip(",")
		}
		return func(s labels.Set) bool { v, ok := s[label]; return (ok && slices.Contains(l, v)) == (op == "in") }, nil
	}
	want, ok := unquote(r.next())
	test := map[string]func(v string, has bool) bool{
		"==":       func(v string, has bool) bool { return has && v == want },
		"!=":       func(v string, has bool) bool { return !has || v != want },
		"contains": func(v string, has bool) bool { return has && strings.Contains(v, want) },
		"starts":   func(v string, has bool) bool { return has && strings.HasPrefix(v, want) },
		"ends":     func(v string, has bool) bool { return has && strings.HasSuffix(v, want) },
	}[op]
	if !ok || test == nil {
		return nil, errSelector
	}
	return func(s labels.Set) bool { v, has := s[label]; return test(v, has) }, nil
}

// unquote takes the quotes off a text.
func unquote(s string) (string, bool) {
	if len(s) < 2 || s[0] != '"' && s[0] != '\'' {
		return "", false
	}
	return s[1 : len(s)-1], true
}
