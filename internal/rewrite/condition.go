package rewrite

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// cannot is a reason why something can't be rewritten without a person.
func cannot(format string, a ...any) error { return fmt.Errorf(format, a...) }

// kinds of values, as far as they're known.
const (
	unknown = ""
	isText  = "text"
	isBool  = "bool"
	isInt   = "number"
	isList  = "list"
	isMap   = "map"
)

// loop goes through a list, and can leave items out.
type loop struct {
	list, x, cond string
}

// found is what an expression gives: one value at a place, or, with loops, a list with one value for each round.
type found struct {
	place
	loops []loop
	many  bool // it's a list made by loops, even if there are none left
	kind  string
	null  bool // null stands for a missing value here, which is no error in JMESPath
	// alt is what || gives for a value that is missing or empty. alt is written in CEL.
	alt string
	lit any // for a literal
	is  bool
}

// literal is a value that the policy itself holds.
func literal(v any) found {
	f := found{lit: v, is: true}
	switch t := v.(type) {
	case string:
		f.base, f.kind = quote(t), isText
	case bool:
		f.base, f.kind = strconv.FormatBool(t), isBool
	case float64:
		f.base, f.kind = strconv.FormatFloat(t, 'f', -1, 64), isInt
	case int64:
		f.base, f.kind = strconv.FormatInt(t, 10), isInt
	case []any:
		f.kind = isList
		f.base = "[]"
		if list, ok := texts(t); ok && len(list) > 0 {
			f.base = quoteAll(list)
		}
	case map[string]any:
		f.base, f.kind = "{}", isMap
	case nil:
		f.base = "null"
	}
	return f
}

// texts turns a list into texts, the way Kyverno compares them.
func texts(list []any) ([]string, bool) {
	out := make([]string, len(list))
	for i, v := range list {
		switch t := v.(type) {
		case string:
			out[i] = t
		case bool, int, int64:
			out[i] = fmt.Sprint(t)
		case float64:
			out[i] = strconv.FormatFloat(t, 'g', -1, 64)
		default:
			return nil, false
		}
	}
	return out, true
}

// whole gives the value itself, in CEL.
func (f found) whole() string {
	if f.many {
		return f.collect()
	}
	if f.alt != "" {
		if f.alt == "''" || f.alt == "[]" || f.alt == "{}" || f.alt == "false" {
			return f.or(f.alt)
		}
		v := f.or("''")
		return "(" + v + " != '' ? " + v + " : " + f.alt + ")"
	}
	if f.null {
		return f.or("null")
	}
	return f.sure()
}

// collect makes one list out of the rounds.
func (f found) collect() string {
	inner := ""
	for i, l := range slices.Backward(f.loops) {
		if i == len(f.loops)-1 {
			list := l.list
			if c := and(l.cond, f.there()); c != "true" {
				list += ".filter(" + l.x + ", " + c + ")"
			}
			if v := f.sure(); v != l.x {
				list += ".map(" + l.x + ", " + v + ")"
			}
			inner = list
			continue
		}
		list := l.list
		if l.cond != "" && l.cond != "true" {
			list += ".filter(" + l.x + ", " + l.cond + ")"
		}
		inner = list + ".map(" + l.x + ", " + inner + ").flatten()"
	}
	return inner
}

// any says that some value meets a condition. Every value that's missing is left out.
func (f found) any(cond func(v string) string) string {
	c := cond(f.sure())
	if c != "false" {
		c = and(f.there(), c)
	}
	for _, l := range slices.Backward(f.loops) {
		c = exists(l.list, l.x, and(l.cond, c))
	}
	return c
}

func (f found) every(cond func(v string) string) string {
	return not(f.any(func(v string) string { return not(cond(v)) }))
}

// read compiles a JMESPath expression, for the value that @ stands for. strict means that a list which is
// missing makes a difference to one that's empty.
func (w *writer) read(n *node, at found, strict bool) (found, error) {
	two := func() (a, b found, err error) {
		if a, err = w.read(n.kids[0], at, false); err == nil {
			b, err = w.read(n.kids[1], at, false)
		}
		return a, b, err
	}
	switch n.op {
	case "this":
		return at, nil
	case "literal":
		if s, ok := n.val.(string); ok && hasExpr(s) {
			return w.template(s)
		}
		return literal(n.val), nil
	case "field":
		f, err := w.member(at, n.text)
		if err == nil && n.odd && f.base == "request" && len(f.fields) == 1 {
			// request."object" was the way to say: this object, and not the template that's in it
			f.fields = []string{"\"" + n.text + "\""}
		}
		return f, err
	case "then":
		left, err := w.read(n.kids[0], at, false)
		if err != nil {
			return found{}, err
		}
		return w.read(n.kids[1], left, strict)
	case "|":
		left, err := w.read(n.kids[0], at, true)
		if err != nil {
			return found{}, err
		}
		left.null = true
		return w.read(n.kids[1], left, strict)
	case "list":
		// [a, b][] is a list of lists, which flatten joins
		if len(n.kids) == 1 {
			return w.read(n.kids[0], at, false)
		}
		return found{}, cannot("a list of several expressions")
	case "flatten":
		return w.flatten(n.kids[0], at, strict)
	case "each":
		list, err := w.items(n.kids[0], at, strict)
		if err != nil {
			return found{}, err
		}
		return w.inside(list, n.kids[1])
	case "filter":
		list, err := w.items(n.kids[0], at, strict)
		if err != nil {
			return found{}, err
		}
		item := list
		item.loops, item.many = nil, false
		cond, err := w.truth(n.kids[2], item)
		if err != nil {
			return found{}, err
		}
		if len(list.fields) > 0 && list.maybe() {
			cond = and(list.there(), cond)
		}
		list.loops = slices.Clone(list.loops)
		l := &list.loops[len(list.loops)-1]
		l.cond = and(l.cond, cond)
		return w.inside(list, n.kids[1])
	case "values":
		m, err := w.read(n.kids[0], at, false)
		if err != nil {
			return found{}, err
		}
		list, err := w.values(m)
		if err != nil {
			return found{}, err
		}
		return w.inside(list, n.kids[1])
	case "index":
		list, err := w.read(n.kids[0], at, false)
		if err != nil {
			return found{}, err
		}
		if n.at < 0 {
			return found{}, cannot("an index from the end of a list")
		}
		if list.many {
			return found{place: place{base: list.collect() + "[" + strconv.Itoa(n.at) + "]"}}, nil
		}
		if list.maybe() || list.alt != "" {
			l := list.or("[]")
			return found{place: place{base: fmt.Sprintf("(size(%s) > %d ? %s[%d] : null)", l, n.at, l, n.at)}, null: true}, nil
		}
		return found{place: place{base: list.sure() + "[" + strconv.Itoa(n.at) + "]"}}, nil
	case "||":
		a, b, err := two()
		if err != nil {
			return found{}, err
		}
		if a.many { // an empty list, then the other one
			if b.is && (b.kind == isList && b.base == "[]" || b.kind == isText && b.base == "''") {
				return a, nil
			}
			return found{}, cannot("a list with something else for when it's empty")
		}
		if a.kind == isBool {
			c, err := w.truth(n, at)
			return found{place: place{base: "(" + c + ")"}, kind: isBool}, err
		}
		if a.alt == "" && b.is && a.maybe() {
			a.alt, a.null = b.base, false
			if a.kind == unknown {
				a.kind = b.kind
			}
			return a, nil
		}
		if a.maybe() || a.alt != "" {
			return found{}, cannot("|| with more than one expression")
		}
		if b.is && (b.base == "''" || b.base == "[]" || a.sure() == "request.operation") {
			return a, nil
		}
		return found{}, cannot("|| with these expressions")
	case "&&", "!", "compare":
		c, err := w.truth(n, at)
		return found{place: place{base: "(" + c + ")"}, kind: isBool}, err
	case "call":
		return w.call(n, at, strict)
	}
	return found{}, cannot("the expression has a part (%s) that can't be rewritten", n.op)
}

// member reads a field.
func (w *writer) member(at found, name string) (found, error) {
	if at.is || at.kind == isText || at.many {
		return found{}, cannot("a field %s of something that has no fields", name)
	}
	if at.base != "" {
		if at.alt != "" {
			return found{}, cannot("a field of something with ||")
		}
		at.place = at.field(name)
		at.kind, at.null = unknown, at.null || at.maybe() && len(at.fields) > at.firm+1
		if slices.Contains(lists, name) {
			at.kind = isList
		}
		if at.sure() == "request.operation" || at.sure() == "request.name" || at.sure() == "request.namespace" {
			at.kind, at.firm = isText, len(at.fields)
		}
		return at, nil
	}
	// the names that Kyverno itself gives
	switch v, ok := w.vars[name]; {
	case ok:
		return v, v.err()
	case name == "request":
		return found{place: place{base: "request"}}, nil
	case name == "serviceAccountName" || name == "serviceAccountNamespace":
		return found{}, cannot("{{%s}}, the account that asks", name)
	case name == "images":
		return found{}, cannot("{{images}}, the parts of an image's name")
	}
	return found{}, cannot("{{%s}}, which isn't defined in the rule", name)
}

func (f found) err() error {
	if f.kind == "error" {
		return errors.New(f.base)
	}
	return nil
}

// request turns request.object into object, and so on.
func (w *writer) request(f found) found {
	if f.base != "request" || len(f.fields) == 0 {
		return f
	}
	var as string
	switch f.fields[0] {
	case "object":
		as = "object"
	case "oldObject":
		as = "oldObject"
	case `"object"`, `"oldObject"`:
		if len(f.fields) > 1 && dotted(f.fields[1]) {
			f.place = place{base: strings.Trim(f.fields[0], `"`) + "['" + f.fields[1] + "']", fields: f.fields[2:]}
			f.null = len(f.fields) > 1
		}
		return f
	default:
		f.firm = max(f.firm, 1)
		return f
	}
	fields := f.fields[1:]
	f.place = place{base: as}
	for _, x := range fields {
		f.place = w.step(f.place, x)
	}
	f.null = len(f.fields) > f.firm+1
	return f
}

// step goes to a field of a place, and knows which fields of an object are always there.
func (w *writer) step(at place, name string) place {
	next := at.field(name)
	if at.base != "object" && at.base != "oldObject" || at.maybe() {
		return next
	}
	switch path := strings.Join(next.fields, "."); path {
	case "metadata.labels", "metadata.annotations":
		if w.templates { // the template of a pod may have no metadata
			return place{base: "(has(" + at.sure() + ") ? " + at.sure() + " : {})", fields: []string{name}}
		}
	case "metadata", "kind", "apiVersion", "metadata.name":
		return next.known()
	case "spec":
		if w.spec {
			return next.known()
		}
	case "spec.containers":
		if w.pod {
			return next.known()
		}
	}
	return next
}

// items reads something as a list, with one loop more.
func (w *writer) items(n *node, at found, strict bool) (found, error) {
	list, err := w.read(n, at, strict)
	if err != nil || list.many {
		return list, err
	}
	return w.loop(list, strict)
}

// loop goes through a list. With strict, a missing list is an error, as in the old kind.
func (w *writer) loop(list found, strict bool) (found, error) {
	list = w.request(list)
	if list.is || list.kind == isText || list.kind == isBool {
		return found{}, cannot("a loop over something that isn't a list")
	}
	src := list.or("[]")
	if n := list.last(); len(list.fields) == 1 && (n == "rules" || n == "subjects") { // these can be null
		f := list.sure()
		src = "(" + and(list.there(), f+" != null") + " ? " + f + " : [])"
	}
	if strict && list.alt == "" {
		src = list.sure()
	}
	last := list.last()
	if last == "" {
		last = "item"
	}
	x := w.name(last)
	w.use(x)
	return found{place: place{base: x}, loops: []loop{{list: src, x: x}}, many: true}, nil
}

// values goes through what's in a map, such as every annotation.
func (w *writer) values(m found) (found, error) {
	m = w.request(m)
	if m.many || m.is {
		return found{}, cannot("the values of something that isn't a map")
	}
	k := w.name("key")
	w.use(k)
	src := m.or("{}")
	return found{place: place{base: m.sure() + "[" + k + "]"}, loops: []loop{{list: src, x: k}}, many: true}, nil
}

// inside applies the rest of an expression to each item.
func (w *writer) inside(list found, rest *node) (found, error) {
	if rest.op == "this" {
		return list, nil
	}
	item := list
	item.loops, item.many = nil, false
	in, err := w.read(rest, item, false)
	if err != nil {
		return found{}, err
	}
	if in.alt != "" || in.is {
		return found{}, cannot("|| for each item of a list")
	}
	in.loops = append(slices.Clone(list.loops), in.loops...)
	in.many = true
	return in, nil
}

// flatten joins the lists in a list.
func (w *writer) flatten(n *node, at found, strict bool) (found, error) {
	// spec.[containers, initContainers][]
	base, several := at, n
	if n.op == "then" && n.kids[1].op == "list" {
		left, err := w.read(n.kids[0], at, false)
		if err != nil {
			return found{}, err
		}
		base, several = left, n.kids[1]
	}
	if several.op == "list" {
		var parts []string
		for _, k := range several.kids {
			f, err := w.read(k, base, false)
			if err != nil {
				return found{}, err
			}
			if f.many || f.is || f.kind == isText {
				return found{}, cannot("lists that are joined like this")
			}
			parts = append(parts, w.request(f).or("[]"))
		}
		x := w.name(several.kids[0].text)
		w.use(x)
		src := "(" + strings.Join(parts, " + ") + ")"
		if len(parts) == 1 {
			src = parts[0]
		}
		return found{place: place{base: x}, loops: []loop{{list: src, x: x}}, many: true}, nil
	}
	list, err := w.read(n, at, strict)
	if err != nil {
		return found{}, err
	}
	if !list.many {
		return w.loop(list, strict)
	}
	if len(list.fields) == 0 {
		return list, nil // the items are no lists themselves
	}
	in := list
	in.loops, in.many = nil, false
	if list.last() == "resources" && w.kindOf("match") { // in Kyverno's own policies, it's a map
		return list, nil
	}
	more, err := w.loop(in, false)
	if err != nil {
		return found{}, err
	}
	more.loops = append(slices.Clone(list.loops), more.loops...)
	return more, nil
}

func (w *writer) kindOf(string) bool {
	return slices.ContainsFunc(w.kinds, func(k string) bool { return strings.HasSuffix(k, "Policy") })
}

// truth compiles an expression that is used as a condition. Missing, empty and false are all false.
func (w *writer) truth(n *node, at found) (string, error) {
	switch n.op {
	case "&&", "||":
		a, err := w.truth(n.kids[0], at)
		if err != nil {
			return "", err
		}
		b, err := w.truth(n.kids[1], at)
		if err != nil {
			return "", err
		}
		return join(n.op, a, b), nil
	case "!":
		a, err := w.truth(n.kids[0], at)
		return not(a), err
	case "compare":
		a, err := w.read(n.kids[0], at, false)
		if err != nil {
			return "", err
		}
		b, err := w.read(n.kids[1], at, false)
		if err != nil {
			return "", err
		}
		a, b = w.request(a), w.request(b)
		if a.many || b.many {
			return "", cannot("a comparison with a list")
		}
		if n.text != "==" && n.text != "!=" {
			return and(a.there(), b.there(), a.sure()+" "+n.text+" "+b.sure()), nil
		}
		var c string
		switch {
		case b.is && b.base != "null":
			c = a.or(missing(b.kind)) + " == " + b.base
			if a.maybe() && b.base == missing(b.kind) {
				c = and(a.there(), a.sure()+" == "+b.base)
			}
		default:
			c = a.or("null") + " == " + b.or("null")
			if a.maybe() {
				c = a.option() + ".orValue(dyn(null)) == "
				if b.maybe() {
					c += b.option() + ".orValue(dyn(null))"
				} else {
					c += b.sure()
				}
			}
		}
		if n.text == "!=" {
			c = not(c)
		}
		return c, nil
	}
	f, err := w.read(n, at, false)
	if err != nil {
		return "", err
	}
	f = w.request(f)
	switch {
	case f.many:
		return f.any(func(string) string { return "true" }), nil
	case f.kind == isBool && !f.maybe():
		return bare(f.sure()), nil
	case f.is:
		return strconv.FormatBool(f.lit != nil && f.lit != "" && f.lit != false), nil
	case f.kind == isBool || slices.Contains(booleans, f.last()):
		return f.or("false") + " == true", nil
	case slices.Contains(objects, f.last()):
		return f.there(), nil
	case f.last() == "emptyDir": // it's there, but empty, which counts as false
		return and(f.there(), f.sure()+" != {}"), nil
	}
	v := f.sure()
	return and(f.there(), v+" != null", v+" != false", v+" != ''", v+" != []", v+" != {}"), nil
}

// Fields whose value is true or false, or an object that is never empty.
var (
	booleans = strings.Fields("readOnly optional privileged allowPrivilegeEscalation hostNetwork hostPID hostIPC runAsNonRoot readOnlyRootFilesystem automountServiceAccountToken")
	objects  = strings.Fields("hostPath secret configMap persistentVolumeClaim readinessProbe livenessProbe startupProbe secretRef configMapRef secretKeyRef configMapKeyRef projected downwardAPI")
)

// missing is a value that no real one is equal to, for a comparison with a kind of value.
func missing(kind string) string {
	switch kind {
	case isText:
		return "''"
	case isBool:
		return "false"
	case isInt:
		return "0"
	}
	return "null"
}

// template reads a text with expressions in it as one text.
func (w *writer) template(s string) (found, error) {
	parts := cutText(s)
	var out []string
	for _, p := range parts {
		if !p.is {
			out = append(out, quote(p.text))
			continue
		}
		f, err := w.expression(p.expr)
		if err != nil {
			return found{}, err
		}
		if len(parts) == 1 {
			return f, nil
		}
		if f.many || f.kind == isList || f.kind == isMap {
			return found{}, cannot("a list inside a text")
		}
		v := f.whole()
		if f.kind != isText {
			v = "string(" + v + ")"
		}
		out = append(out, v)
	}
	return found{place: place{base: strings.Join(out, " + ")}, kind: isText}, nil
}

// expression compiles what's between {{ and }}.
func (w *writer) expression(s string) (found, error) {
	n, err := parsePath(s)
	if err != nil {
		return found{}, cannot("the expression {{ %s }} can't be read: %v", s, err)
	}
	f, err := w.read(n, found{}, n.op == "call") // a function complains about a value that's missing
	if err != nil {
		return found{}, fmt.Errorf("{{ %s }}: %w", s, err)
	}
	return w.request(f), nil
}
