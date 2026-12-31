package rewrite

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// node is one part of a JMESPath expression, which is what the old policies write between {{ and }}.
type node struct {
	op   string // see the parser below
	text string // the name of a field or function, the operator of a comparison
	val  any    // of a literal
	at   int    // of an index
	kids []*node
	odd  bool // the name was in quotes, though it didn't have to be
}

// token is one word of a JMESPath expression.
type token struct {
	kind string // "name", "quoted", "raw", "json", "number", "end", or the sign itself
	text string
}

// cutTokens splits an expression into words.
func cutTokens(s string) (out []token, err error) {
	letter := func(c byte) bool { return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
	digit := func(c byte) bool { return c >= '0' && c <= '9' }
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case strings.IndexByte(" \t\r\n", c) >= 0:
			i++
		case letter(c):
			j := i
			for j < len(s) && (letter(s[j]) || digit(s[j])) {
				j++
			}
			out = append(out, token{"name", s[i:j]})
			i = j
		case digit(c) || c == '-':
			j := i + 1
			for j < len(s) && digit(s[j]) {
				j++
			}
			out = append(out, token{"number", s[i:j]})
			i = j
		case strings.HasPrefix(s[i:], "'{{"):
			// an expression inside a text, which can have quotes of its own
			j := i + 3
			for depth := 1; depth > 0; j++ {
				if j >= len(s) {
					return nil, fmt.Errorf("a brace isn't closed")
				}
				switch {
				case strings.HasPrefix(s[j:], "{{"):
					depth++
					j++
				case strings.HasPrefix(s[j:], "}}"):
					depth--
					j++
				}
			}
			end := strings.IndexByte(s[j:], '\'')
			if end < 0 {
				return nil, fmt.Errorf("a quote isn't closed")
			}
			out = append(out, token{"raw", s[i+1 : j+end]})
			i = j + end + 1
		case c == '\'' || c == '"' || c == '`':
			j := i + 1
			for j < len(s) && s[j] != c {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			if j >= len(s) {
				return nil, fmt.Errorf("a quote isn't closed")
			}
			text := s[i+1 : j]
			i = j + 1
			switch c {
			case '\'':
				out = append(out, token{"raw", strings.ReplaceAll(text, `\'`, `'`)})
			case '`':
				out = append(out, token{"json", strings.ReplaceAll(text, "\\`", "`")})
			default:
				if err := json.Unmarshal([]byte(`"`+text+`"`), &text); err != nil {
					return nil, err
				}
				out = append(out, token{"quoted", text})
			}
		default:
			sign := string(c)
			for _, two := range []string{"||", "&&", "==", "!=", "<=", ">=", "[?", "[]"} {
				if strings.HasPrefix(s[i:], two) {
					sign = two
				}
			}
			if !strings.Contains("|| && == != <= >= [? [] . * , : @ & ( ) { } [ ] ! < >", sign) {
				return nil, fmt.Errorf("%q isn't expected", sign)
			}
			out = append(out, token{sign, sign})
			i += len(sign)
		}
	}
	return append(out, token{kind: "end"}), nil
}

// How strongly the signs bind, as in JMESPath's own grammar. What binds less than 10 ends a projection.
var binding = map[string]int{"|": 1, "||": 2, "&&": 3, "==": 5, "!=": 5, "<": 5, "<=": 5, ">": 5, ">=": 5,
	"[]": 9, "*": 20, "[?": 21, ".": 40, "!": 45, "{": 50, "[": 55, "(": 60}

// parser reads the words one by one. It stops with a panic that parsePath turns into an error.
type parser struct {
	words []token
	i     int
	deep  int
}

// parsePath reads a JMESPath expression.
func parsePath(s string) (n *node, err error) {
	words, err := cutTokens(s)
	if err != nil {
		return nil, err
	}
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(error)
			if !ok {
				panic(r)
			}
			n, err = nil, e
		}
	}()
	p := &parser{words: words}
	n = p.expr(0)
	p.want("end")
	return n, nil
}

func (p *parser) next() token  { t := p.words[p.i]; p.i = min(p.i+1, len(p.words)-1); return t }
func (p *parser) peek() string { return p.words[p.i].kind }

// want takes the next word, which must be of this kind.
func (p *parser) want(kind string) token {
	t := p.next()
	if t.kind != kind {
		panic(fmt.Errorf("%q isn't expected, but %q is", t.text, kind))
	}
	return t
}

// expr reads an expression, as far as its operators bind more tightly than power.
func (p *parser) expr(power int) *node {
	if p.deep++; p.deep > 200 { // nobody writes this, and it could use up all the memory
		panic(errors.New("too many things inside each other"))
	}
	defer func() { p.deep-- }()
	left := p.first()
	for power < binding[p.peek()] {
		left = p.after(left)
	}
	return left
}

// first reads what an expression can start with.
func (p *parser) first() *node {
	switch t := p.next(); t.kind {
	case "raw":
		return &node{op: "literal", val: t.text}
	case "json":
		var v any
		if err := json.Unmarshal([]byte(t.text), &v); err != nil {
			v = strings.TrimSpace(t.text) // old JMESPath allowed `text` without quotes
		}
		return &node{op: "literal", val: v}
	case "name", "quoted":
		return &node{op: "field", text: t.text, odd: t.kind == "quoted" && plainName.MatchString(t.text)}
	case "@":
		return &node{op: "this"}
	case "!":
		return &node{op: "!", kids: []*node{p.expr(binding["!"])}}
	case "&":
		return &node{op: "ref", kids: []*node{p.expr(0)}}
	case "(":
		n := p.expr(0)
		p.want(")")
		return n
	case "[]":
		return p.project(&node{op: "flatten", kids: []*node{{op: "this"}}}, binding["[]"])
	case "[?":
		return p.filter(&node{op: "this"})
	case "*":
		return &node{op: "values", kids: []*node{{op: "this"}, p.rest(binding["*"])}}
	case "[":
		return p.bracket(&node{op: "this"}, true)
	case "{":
		n := &node{op: "hash"}
		for {
			k := p.next()
			p.want(":")
			n.kids = append(n.kids, &node{op: "pair", text: k.text, kids: []*node{p.expr(0)}})
			if p.peek() != "," {
				p.want("}")
				return n
			}
			p.next()
		}
	default:
		panic(fmt.Errorf("%q isn't expected", t.text))
	}
}

// after reads what can follow a part that's already read.
func (p *parser) after(left *node) *node {
	switch t := p.next(); t.kind {
	case ".":
		if p.peek() == "*" {
			p.next()
			return &node{op: "values", kids: []*node{left, p.rest(binding["*"])}}
		}
		return &node{op: "then", kids: []*node{left, p.dot(binding["."])}}
	case "|", "||", "&&":
		return &node{op: t.kind, kids: []*node{left, p.expr(binding[t.kind])}}
	case "==", "!=", "<", "<=", ">", ">=":
		return &node{op: "compare", text: t.kind, kids: []*node{left, p.expr(binding[t.kind])}}
	case "[]":
		return p.project(&node{op: "flatten", kids: []*node{left}}, binding["[]"])
	case "[?":
		return p.filter(left)
	case "[":
		return p.bracket(left, false)
	case "(":
		if left.op != "field" {
			panic(fmt.Errorf("%q isn't expected", "("))
		}
		n := &node{op: "call", text: left.text}
		for p.peek() != ")" {
			n.kids = append(n.kids, p.expr(0))
			if p.peek() != "," {
				break
			}
			p.next()
		}
		p.want(")")
		return n
	default:
		panic(fmt.Errorf("%q isn't expected", t.text))
	}
}

// dot reads what follows a dot.
func (p *parser) dot(power int) *node {
	switch p.peek() {
	case "name", "quoted", "*":
		return p.expr(power)
	case "[":
		p.next()
		return p.list()
	case "{":
		return p.first()
	}
	panic(fmt.Errorf("%q isn't expected after a dot", p.words[p.i].text))
}

// rest reads what is done with each item of a list.
func (p *parser) rest(power int) *node {
	switch k := p.peek(); {
	case binding[k] < 10:
		return &node{op: "this"}
	case k == "[" || k == "[?":
		return p.expr(power)
	case k == ".":
		p.next()
		return p.dot(power)
	default:
		panic(fmt.Errorf("%q isn't expected", p.words[p.i].text))
	}
}

func (p *parser) project(list *node, power int) *node {
	return &node{op: "each", kids: []*node{list, p.rest(power)}}
}

// filter reads the rest of list[?condition].
func (p *parser) filter(list *node) *node {
	cond := p.expr(0)
	p.want("]")
	if p.peek() == "[]" { // the rest works on what's left of the list
		return &node{op: "filter", kids: []*node{list, {op: "this"}, cond}}
	}
	return &node{op: "filter", kids: []*node{list, p.rest(binding["[?"]), cond}}
}

// bracket reads [0], [*], or, at the start of an expression, a list of expressions.
func (p *parser) bracket(left *node, start bool) *node {
	switch p.peek() {
	case "number", ":":
		var ends []string
		for p.peek() == "number" || p.peek() == ":" {
			ends = append(ends, p.next().text)
		}
		p.want("]")
		if len(ends) == 1 && ends[0] != ":" {
			i, err := strconv.Atoi(ends[0])
			if err != nil {
				panic(err)
			}
			return &node{op: "index", at: i, kids: []*node{left}}
		}
		return p.project(&node{op: "slice", text: strings.Join(ends, ""), kids: []*node{left}}, binding["*"])
	case "*":
		if p.words[p.i+1].kind == "]" {
			p.next()
			p.next()
			return p.project(left, binding["*"])
		}
	}
	if !start {
		panic(fmt.Errorf("%q isn't expected", p.words[p.i].text))
	}
	return p.list()
}

// list reads the rest of [a, b].
func (p *parser) list() *node {
	n := &node{op: "list"}
	for {
		n.kids = append(n.kids, p.expr(0))
		if p.peek() != "," {
			p.want("]")
			return n
		}
		p.next()
	}
}

// piece is a part of a text: words as they are, or an expression that was between {{ and }}.
type piece struct {
	text string
	expr string
	is   bool // it's an expression
}

// cutText splits a text with {{ expressions }}. A pair of braces inside another belongs to the outer one.
func cutText(s string) []piece {
	var out []piece
	for {
		i := strings.Index(s, "{{")
		if i < 0 {
			break
		}
		depth, j := 1, i+2
		for j < len(s) && depth > 0 {
			switch {
			case strings.HasPrefix(s[j:], "{{"):
				depth++
				j += 2
			case strings.HasPrefix(s[j:], "}}"):
				depth--
				j += 2
			default:
				j++
			}
		}
		if depth > 0 {
			break
		}
		if i > 0 {
			out = append(out, piece{text: s[:i]})
		}
		out = append(out, piece{expr: strings.TrimSpace(s[i+2 : j-2]), is: true})
		s = s[j:]
	}
	if s != "" || out == nil {
		out = append(out, piece{text: s})
	}
	return out
}

// hasExpr says whether there's an expression anywhere in a value.
func hasExpr(v any) bool {
	switch t := v.(type) {
	case string:
		return slices.ContainsFunc(cutText(t), func(p piece) bool { return p.is })
	case []any:
		return slices.ContainsFunc(t, hasExpr)
	case map[string]any:
		for k, v := range t {
			if hasExpr(k) || hasExpr(v) {
				return true
			}
		}
	}
	return false
}
