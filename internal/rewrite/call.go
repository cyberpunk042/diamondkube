package rewrite

import (
	"slices"
	"strings"
)

// call compiles a function of JMESPath.
func (w *writer) call(n *node, at found, strict bool) (found, error) {
	args := make([]found, len(n.kids))
	for i, k := range n.kids {
		a, err := w.read(k, at, n.text != "to_array")
		if err != nil {
			return found{}, err
		}
		args[i] = w.request(a)
	}
	need := func(count int) bool { return len(args) == count }
	text := func(f found) string {
		v := f.whole()
		if f.kind != isText {
			v = "string(" + v + ")"
		}
		if f.alt == "" && f.null {
			v = f.sure() // a missing value is an error for these functions
		}
		return v
	}
	give := func(kind, cel string) (found, error) {
		return found{place: place{base: cel}, kind: kind}, nil
	}
	switch name := n.text; {
	case name == "contains" && need(2):
		if args[1].many {
			break
		}
		want := args[1].whole()
		switch f := args[0]; {
		case f.many:
			return give(isBool, "("+f.any(func(v string) string { return v + " == " + want })+")")
		case f.kind == isList || slices.Contains([]string{"resources", "hosts"}, f.last()):
			return give(isBool, "("+want+" in "+f.or("[]")+")")
		case f.maybe() && f.alt == "":
			// a missing text is an error, as before
			return give(isBool, f.sure()+".contains("+want+")")
		default:
			return give(isBool, f.whole()+".contains("+want+")")
		}
	case name == "length" && need(1):
		if f := args[0]; f.kind == isText && !f.is && f.alt == "''" {
			// length of a list or, if there's none, of ''
			return give(isInt, "size("+f.or("''")+")")
		}
		return give(isInt, "size("+args[0].whole()+")")
	case name == "keys" && need(1) && !args[0].many:
		m := args[0]
		k := w.name("key")
		w.use(k)
		src := m.sure()
		if m.alt != "" || !strict {
			src = m.or("{}")
		}
		return found{place: place{base: k}, loops: []loop{{list: src, x: k}}, many: true}, nil
	case name == "values" && need(1):
		return w.values(args[0])
	case name == "to_string" && need(1) && !args[0].many:
		return give(isText, "string("+args[0].whole()+")")
	case name == "to_array" && need(1):
		if args[0].many {
			return args[0], nil
		}
	case name == "to_number" && need(1) && !args[0].many:
		return give(isInt, "double("+text(args[0])+")")
	case name == "starts_with" && need(2) && !args[0].many:
		return give(isBool, text(args[0])+".startsWith("+text(args[1])+")")
	case name == "ends_with" && need(2) && !args[0].many:
		return give(isBool, text(args[0])+".endsWith("+text(args[1])+")")
	case name == "to_lower" && need(1) && !args[0].many:
		return give(isText, text(args[0])+".lowerAscii()")
	case name == "to_upper" && need(1) && !args[0].many:
		return give(isText, text(args[0])+".upperAscii()")
	case name == "trim" && need(2), name == "truncate":
	case name == "replace_all" && need(3) && !args[0].many:
		return give(isText, text(args[0])+".replace("+text(args[1])+", "+text(args[2])+")")
	case name == "split" && need(2) && !args[0].many:
		return give(isList, text(args[0])+".split("+text(args[1])+")")
	case name == "join" && need(2) && args[1].many:
		return give(isText, args[1].collect()+".join("+text(args[0])+")")
	case name == "regex_match" && need(2) && args[0].is && !args[1].many:
		if s, ok := args[0].lit.(string); ok {
			return give(isBool, text(args[1])+".matches("+quote(s)+")")
		}
	case name == "pattern_match" && need(2) && args[0].is && !args[1].many:
		if s, ok := args[0].lit.(string); ok {
			return give(isBool, "("+like(text(args[1]), s)+")")
		}
	}
	return found{}, cannot("the function %s with these values has no counterpart here", strings.TrimSpace(n.text))
}
