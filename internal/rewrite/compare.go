package rewrite

import (
	"slices"
	"strconv"
	"strings"
)

// The operations that Kyverno can be asked about.
var operations = []string{"CREATE", "UPDATE", "DELETE", "CONNECT"}

// condition is one line of a precondition or a deny rule: a key, an operator and a value.
type condition struct {
	key      any
	operator string
	value    any
	message  string
}

// block is a list of conditions, where one or all of them must hold.
type block struct{ some, all []condition }

// conditionsOf reads a list of conditions.
func conditionsOf(v any) (out []condition) {
	list, _ := v.([]any)
	for _, x := range list {
		m, _ := x.(map[string]any)
		op, _ := m["operator"].(string)
		msg, _ := m["message"].(string)
		out = append(out, condition{key: m["key"], operator: op, value: m["value"], message: msg})
	}
	return out
}

// blocks reads all the ways to write conditions: any and all, a list of those, or just a list.
func blocks(v any) (out []block) {
	switch t := v.(type) {
	case map[string]any:
		return []block{{some: conditionsOf(t["any"]), all: conditionsOf(t["all"])}}
	case []any:
		var plain []any
		for _, x := range t {
			m, _ := x.(map[string]any)
			if _, isLine := m["key"]; isLine {
				plain = append(plain, x)
			} else {
				out = append(out, blocks(m)...)
			}
		}
		if plain != nil {
			out = append(out, block{all: conditionsOf(plain)})
		}
	}
	return out
}

// forOperation says whether a condition is only about the operation, and which ones meet it.
func (c condition) forOperation() (map[string]bool, bool) {
	key, _ := c.key.(string)
	parts := cutText(key)
	if len(parts) != 1 || !parts[0].is {
		return nil, false
	}
	expr, other, _ := strings.Cut(parts[0].expr, "||")
	if strings.TrimSpace(expr) != "request.operation" || strings.ContainsAny(other, "|.") || hasExpr(c.value) {
		return nil, false
	}
	var values []string
	switch v := c.value.(type) {
	case string:
		values = []string{v}
	case []any:
		var ok bool
		if values, ok = texts(v); !ok {
			return nil, false
		}
	}
	out := map[string]bool{}
	for _, o := range operations {
		in := slices.ContainsFunc(values, func(v string) bool { return v == o || v == "*" })
		switch c.operator {
		case "Equal", "Equals", "In", "AnyIn", "AllIn":
			out[o] = in
		case "NotEqual", "NotEquals", "NotIn", "AnyNotIn", "AllNotIn":
			out[o] = !in
		default:
			return nil, false
		}
	}
	return out, true
}

// conditions compiles blocks, which must all hold. What's only about the operation is taken out, because
// the new policy says that in its own place.
func (w *writer) conditions(list []block, take bool) ([]string, error) {
	var out []string
	for _, b := range list {
		for i, c := range b.all {
			if ops, ok := c.forOperation(); ok && take {
				w.only(ops)
				continue
			}
			s, err := w.compare(b.all[i])
			if err != nil {
				return nil, err
			}
			out = append(out, s)
		}
		if len(b.some) == 1 {
			if ops, ok := b.some[0].forOperation(); ok && take {
				w.only(ops)
				continue
			}
		}
		var some []string
		for _, c := range b.some {
			s, err := w.compare(c)
			if err != nil {
				return nil, err
			}
			some = append(some, s)
		}
		if len(some) > 0 {
			out = append(out, or(some...))
		}
	}
	return out, nil
}

// amounts are fields that hold a quantity.
var amounts = strings.Fields("cpu memory storage ephemeral-storage")

// starless are fields whose values never have a wildcard. The old operators also read those in the value
// of an object, so that a role for the verb * is in any list of verbs.
var starless = strings.Fields(`operation name namespace kind apiVersion uid serviceAccountName serviceAccount image type
	hostPort containerPort port replicas driver effect runtimeClassName storageClassName ingressClassName nodeName project`)

// operand is one side of a condition: a text, maybe with expressions, a number or a list.
func (w *writer) operand(v any) (found, error) {
	switch t := v.(type) {
	case string:
		if !hasExpr(t) {
			return literal(t), nil
		}
		f, err := w.template(t)
		if err != nil {
			return found{}, err
		}
		return w.request(f), nil
	case []any:
		if hasExpr(t) {
			return found{}, cannot("a list with expressions in it")
		}
	case map[string]any:
		return found{}, cannot("a comparison with an object")
	}
	return literal(v), nil
}

// compare compiles one condition, with the old operators' ways of reading texts, amounts and wildcards.
func (w *writer) compare(c condition) (string, error) {
	k, err := w.operand(c.key)
	if err != nil {
		return "", err
	}
	v, err := w.operand(c.value)
	if err != nil {
		return "", err
	}
	if k.is && v.is {
		return "", cannot("a condition that compares two fixed values")
	}
	switch c.operator {
	case "Equal", "Equals":
		return w.equals(k, v, false)
	case "NotEqual", "NotEquals":
		return w.equals(k, v, true)
	case "AnyIn", "AllIn", "AnyNotIn", "AllNotIn", "In", "NotIn":
		return w.in(k, v, c.operator)
	case "GreaterThan":
		return w.order(k, v, ">")
	case "GreaterThanOrEquals":
		return w.order(k, v, ">=")
	case "LessThan":
		return w.order(k, v, "<")
	case "LessThanOrEquals":
		return w.order(k, v, "<=")
	}
	return "", cannot("the operator %s", c.operator)
}

// guarded adds that the value is there, where a missing one meets no condition at all.
func guarded(k found, c string) string {
	if k.alt == "" && k.null && k.maybe() {
		return and(k.there(), strings.ReplaceAll(c, k.or("null"), k.sure()))
	}
	return c
}

// equals compares both sides of a condition, or with differ says that they differ.
func (w *writer) equals(k, v found, differ bool) (string, error) {
	flip := func(s string) string {
		if differ {
			return not(s)
		}
		return s
	}
	if k.is {
		k, v = v, k
		if s, _ := v.lit.(string); wild(s) {
			return "", cannot("a fixed text with a wildcard that is compared with a value")
		}
	}
	list := k.many || k.kind == isList
	x := k.whole()
	switch t := v.lit.(type) {
	case nil:
		if v.is {
			return "", cannot("a comparison with null")
		}
		if list || v.many || v.kind == isList {
			return guarded(k, flip(x+" == "+v.whole())), nil
		}
		if slices.Contains(amounts, k.last()) || slices.Contains(amounts, v.last()) {
			return guarded(k, flip("quantity(string("+x+")).compareTo(quantity(string("+v.whole()+"))) == 0")), nil
		}
		if !slices.Contains(v.fields, "labels") && !slices.Contains(starless, v.last()) && !slices.Contains(starless, k.last()) && k.kind != isBool && k.kind != isInt && v.kind != isInt {
			return "", cannot("a comparison of two values that could hold a wildcard or an amount (%s and %s)", k.sure(), v.sure())
		}
		return guarded(k, flip(x+" == "+v.whole())), nil
	case []any:
		if !list {
			return strconv.FormatBool(differ), nil
		}
		return guarded(k, flip(x+" == "+v.base)), nil
	case string:
		if list {
			return guarded(k, strconv.FormatBool(differ)), nil
		}
		if number(t) && k.kind != isText {
			return guarded(k, flip(size(place{base: x}, "", t))), nil
		}
		if (t == "true" || t == "false") && k.kind == isBool {
			return strconv.FormatBool(differ), nil
		}
		return guarded(k, flip(like(x, t))), nil
	case bool:
		if k.kind == isBool && !k.maybe() {
			x = bare(x)
			if t == differ {
				return not(x), nil
			}
			return x, nil
		}
	case float64, int64:
		if strings.HasPrefix(x, "double(") && !strings.Contains(v.base, ".") {
			v.base += ".0"
		}
		if k.kind == isText || strings.Contains(k.base, "metadata") {
			x = "string(" + x + ")"
			v.base = quote(v.base)
		}
	}
	return guarded(k, flip(x+" == "+v.base)), nil
}

// in compiles the operators that look for a value in a list.
func (w *writer) in(k, v found, op string) (string, error) {
	if op == "AnyIn" && k.is && k.kind == isList && !v.is {
		k, v = v, k // it's the same question the other way around
	}
	differ := strings.Contains(op, "NotIn")
	list := k.many || k.kind == isList || slices.Contains([]string{"resources", "hosts", "taints"}, k.last())
	safe := k.is || k.kind == isBool || k.kind == isInt || slices.Contains(starless, k.last()) || strings.Contains(k.base, "key")
	var fits func(x string) string
	switch {
	case v.is:
		items, ok, span := []string(nil), false, ""
		switch t := v.lit.(type) {
		case []any:
			items, ok = texts(t)
		case string:
			if m := spans.FindStringSubmatch(t); m != nil {
				if m[2] != "-" {
					return "", cannot("a range (%s) that is turned around", t)
				}
				ok, span = true, t
				break
			}
			if strings.HasPrefix(t, "[") {
				return "", cannot("a list that is written as a text")
			}
			items, ok = []string{t}, true
			safe = true // here, only the value was read as one with wildcards
		default:
			items, ok = texts([]any{t})
		}
		if !ok {
			return "", cannot("a list with more than texts and numbers")
		}
		var plain, stars []string
		for _, it := range items {
			if wild(it) {
				stars = append(stars, it)
			} else {
				plain = append(plain, it)
			}
		}
		fits = func(x string) string {
			if span != "" {
				return word(place{base: x}, span)
			}
			if k.kind == isBool && len(items) == 1 && (items[0] == "true" || items[0] == "false") {
				if items[0] == "true" {
					return x
				}
				return not(x)
			}
			if k.kind == isBool || k.kind == isInt || slices.ContainsFunc(items, func(s string) bool { return number(s) || s == "true" || s == "false" }) {
				if k.kind != isText {
					x = "string(" + x + ")"
				}
			}
			var c []string
			switch len(plain) {
			case 0:
			case 1:
				c = append(c, x+" == "+quote(plain[0]))
			default:
				c = append(c, x+" in "+quoteAll(plain))
			}
			for _, s := range stars {
				c = append(c, like(x, s))
			}
			if !safe && len(plain) > 0 {
				// * in the object itself stands for everything. Part of a text with one is turned into an expression.
				p := w.name("wanted")
				turned := x + ".replace('.', '[.]').replace('*', '.*').replace('?', '.')"
				c = append(c, and(or(x+".contains('*')", x+".contains('?')"), exists(quoteAll(plain), p, p+".matches('^' + "+turned+" + '$')")))
			}
			return or(c...)
		}
	case v.many:
		if !safe && !slices.Contains(starless, v.last()) {
			return "", cannot("a comparison of lists that could hold a wildcard")
		}
		fits = func(x string) string { return v.any(func(y string) string { return x + " == " + y }) }
	default:
		if v.kind != isList && k.is && k.kind == isText && slices.Contains(starless, v.last()) {
			fits = func(x string) string { return v.whole() + " == " + x }
			break
		}
		if v.kind != isList {
			return "", cannot("a list that isn't known as one (%s)", v.sure())
		}
		if !safe {
			return "", cannot("a comparison of lists that could hold a wildcard")
		}
		fits = func(x string) string { return x + " in " + v.whole() }
	}
	if !list {
		c := fits(k.whole())
		if differ {
			c = not(c)
		}
		return guarded(k, c), nil
	}
	missing := ""
	if !k.many {
		one := k
		if k.alt != "" && k.alt != "[]" {
			// || '' made a missing list into a text
			if missing = fits(k.alt); differ {
				missing = not(missing)
			}
			one.alt = ""
		}
		var err error
		if one, err = w.loop(one, k.alt == "" && !k.null); err != nil {
			return "", err
		}
		if missing != "" && k.alt == "''" {
			empty := and(not(k.there()), strconv.FormatBool(differ && !v.is || differ && !slices.Contains(quotedItems(v), "") || !differ && slices.Contains(quotedItems(v), "")))
			return or(empty, and(k.there(), inList(one, op, fits))), nil
		}
		k = one
	}
	return inList(k, op, fits), nil
}

func quotedItems(v found) []string {
	list, _ := v.lit.([]any)
	out, _ := texts(list)
	return out
}

// inList writes the operators about a list. fits says when one item is in it.
func inList(k found, op string, fits func(string) string) string {
	switch op {
	case "AnyIn":
		return k.any(fits)
	case "AnyNotIn", "NotIn":
		return k.any(func(x string) string { return not(fits(x)) })
	case "AllNotIn":
		return k.every(func(x string) string { return not(fits(x)) })
	}
	return k.every(fits)
}

// order compiles greater and less than.
func (w *writer) order(k, v found, sg string) (string, error) {
	if k.many || k.kind == isList || v.many || v.kind == isList {
		return "", cannot("%s for a list", sg)
	}
	if k.is {
		k, v = v, k
		sg = map[string]string{">": "<", ">=": "<=", "<": ">", "<=": ">="}[sg]
	}
	x := k.whole()
	switch t := v.lit.(type) {
	case string:
		if !number(t) {
			return "", cannot("a comparison of versions (%s)", t)
		}
		return guarded(k, size(place{base: x}, sg, t)), nil
	case float64, int64:
		n := v.base
		switch {
		case strings.HasPrefix(x, "double("):
			if !strings.Contains(n, ".") {
				n += ".0"
			}
		case k.kind == isText || strings.Contains(k.base, "metadata") || slices.Contains(k.fields, "metadata"):
			return guarded(k, size(place{base: x}, sg, n)), nil
		}
		return guarded(k, x+" "+sg+" "+n), nil
	case nil:
		if slices.Contains(amounts, k.last()) || slices.Contains(amounts, v.last()) {
			return guarded(k, "quantity(string("+x+")).compareTo(quantity(string("+v.whole()+"))) "+sg+" 0"), nil
		}
		if k.kind == isInt || v.kind == isInt {
			return guarded(k, x+" "+sg+" "+v.whole()), nil
		}
	}
	return "", cannot("%s for these values", sg)
}
