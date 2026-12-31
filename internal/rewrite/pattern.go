package rewrite

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// outcome is what a part of a pattern says about a value, as two conditions in CEL.
type outcome struct {
	// about says that the pattern is about this value at all. Otherwise it's skipped, which refuses nothing.
	about string
	// ok says that the value meets the pattern. It only counts if the pattern is about the value.
	ok string
	// lone means that ok is true anyway where the pattern isn't about the value.
	lone bool
}

// allowed says that the pattern refuses nothing.
func (o outcome) allowed() string {
	if o.about == "true" || o.lone {
		return o.ok
	}
	return or(not(o.about), o.ok)
}

// met says that the pattern is about the value, and that the value meets it.
func (o outcome) met() string { return and(o.about, o.ok) }

// anchor takes the sign from a key: (image), =(image), X(image), ^(image) or <(image).
func anchor(key string) (sign, name string) {
	i := strings.IndexByte(key, '(')
	if i < 0 || !strings.HasSuffix(key, ")") {
		return "", key
	}
	switch key[:i+1] {
	case "(", "=(", "X(", "^(", "<(", "+(":
		return key[:i+1], key[i+1 : len(key)-1]
	}
	return "", key
}

// anchored tells whether a pattern has an anchor anywhere in it.
func anchored(v any) bool {
	switch t := v.(type) {
	case map[string]any:
		for k, v := range t {
			if s, _ := anchor(k); s != "" || anchored(v) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(t, anchored)
	}
	return false
}

// lists are the fields of Kubernetes that hold a list of texts or numbers. In a pattern, one text is
// then about each of them.
var lists = strings.Fields(`accessModes add apiGroups apiVersions args command dnsNames drop externalIPs finalizers
	hosts ipAddresses loadBalancerSourceRanges nonResourceURLs nameservers operations policyTypes resourceNames searches supplementalGroups
	uris usages values verbs clusterResourceBlacklist`)

// shape compiles a part of a pattern for the value at a place.
func (w *writer) shape(p any, at place) (outcome, error) {
	switch t := p.(type) {
	case map[string]any:
		if !at.maybe() || proves(t) {
			return w.object(t, at)
		}
		o, err := w.object(t, at.known())
		if err != nil {
			return outcome{}, err
		}
		if o.about != "true" { // where the value is missing, the pattern refuses
			o.about = or(not(at.there()), o.about)
		}
		o.ok = and(at.there(), o.ok)
		return o, nil
	case []any:
		return w.list(t, at)
	}
	if slices.Contains(lists, at.last()) || at.last() == "resources" && strings.Contains(at.base, "rule") {
		x := w.name(at.last())
		done := w.use(x)
		defer done()
		// a missing value is no list, so then the pattern is about nothing
		return outcome{about: "true", ok: and(at.there(), all(at.sure(), x, value(place{base: x}, p)))}, nil
	}
	return outcome{about: "true", ok: value(at, p)}, nil
}

// proves says that a pattern can't be met by a value that's missing.
func proves(p map[string]any) bool {
	for k, v := range p {
		if s, _ := anchor(k); s != "" || wild(k) {
			continue
		}
		switch t := v.(type) {
		case string:
			if !strings.ContainsAny(t, "0123456789!") {
				return true
			}
		case bool, []any:
			return true
		case map[string]any:
			if proves(t) {
				return true
			}
		}
	}
	return false
}

func all(list, x, cond string) string {
	if cond == "true" {
		return "true"
	}
	return list + ".all(" + x + ", " + cond + ")"
}

// exists says that something holds for at least one item of a list.
func exists(list, x, cond string) string {
	if cond == "false" {
		return "false"
	}
	if cond == "true" {
		return "size(" + list + ") > 0"
	}
	return list + ".exists(" + x + ", " + cond + ")"
}

// object writes a pattern for an object, field by field.
func (w *writer) object(p map[string]any, at place) (outcome, error) {
	// Kyverno looks at (conditions) first. If one doesn't hold, nothing else counts.
	var about, met []string
	var early []outcome // =(a), X(a) and ^(a)
	idle := 0           // how many of them can be about nothing
	keys := slices.Sorted(maps.Keys(p))
	for _, k := range keys {
		sg, name := anchor(k)
		f := w.step(at, name)
		if wild(name) && sg != "" {
			o, err := w.anyKey(sg, name, p[k], at)
			if err != nil {
				return outcome{}, err
			}
			if sg == "(" {
				about = append(about, o.ok)
			} else {
				early = append(early, o)
			}
			continue
		}
		switch sg {
		case "(":
			o, err := w.shape(p[k], f.known())
			if err != nil {
				return outcome{}, err
			}
			about = append(about, and(f.there(), o.met()))
		case "=(":
			o, err := w.shape(p[k], f.known())
			if err != nil {
				return outcome{}, err
			}
			about := "true"
			if o.about != "true" {
				about = or(not(f.there()), o.about)
				idle++
			}
			early = append(early, outcome{about: about, ok: absent(f, o.allowed())})
		case "X(":
			early = append(early, outcome{about: "true", ok: not(f.there())})
		case "^(":
			items, isList := p[k].([]any)
			if !isList {
				return outcome{}, fmt.Errorf("%s isn't a list", k)
			}
			for _, it := range items {
				x := w.name(name)
				done := w.use(x)
				o, err := w.shape(it, place{base: x})
				done()
				if err != nil {
					return outcome{}, err
				}
				early = append(early, outcome{about: "true", ok: absent(f, exists(f.sure(), x, o.met()))})
			}
		case "+(":
			return outcome{}, fmt.Errorf("%s only works where something is changed", k)
		}
	}
	// If all that's there is about nothing, this isn't about anything either.
	var steps []outcome
	if idle > 0 {
		var a, ok []string
		for _, o := range early {
			a, ok = append(a, o.about), append(ok, o.ok)
		}
		step := outcome{about: "true", ok: and(ok...)}
		if idle == len(early) && len(about) == 0 {
			step = outcome{about: or(a...), ok: and(ok...), lone: true}
		}
		early = []outcome{step}
	}
	steps = append(steps, early...)

	// Then the fields: those with conditions inside come first, from the last to the first.
	var first, then []string
	for _, k := range keys {
		sg, _ := anchor(k)
		if sg != "" && sg != "<(" {
			continue
		}
		if sg == "<(" || anchored(p[k]) {
			first = append([]string{k}, first...)
		} else {
			then = append(then, k)
		}
	}
	for _, k := range append(first, then...) {
		sg, name := anchor(k)
		f := w.step(at, name)
		switch {
		case sg == "<(":
			o, err := w.shape(p[k], f.known())
			if err != nil {
				return outcome{}, err
			}
			steps = append(steps, outcome{about: absent(f, o.met()), ok: "true"})
		case wild(name):
			o, err := w.anyKey("", name, p[k], at)
			if err != nil {
				return outcome{}, err
			}
			steps = append(steps, o)
		case p[k] == "*":
			steps = append(steps, outcome{about: "true", ok: f.there()})
		default:
			o, err := w.shape(p[k], f)
			if err != nil {
				return outcome{}, err
			}
			steps = append(steps, o)
		}
	}
	// The first step that isn't met decides whether the value is refused or skipped.
	rest := "true"
	lone := true
	for i, s := range slices.Backward(steps) {
		met = append([]string{s.ok}, met...)
		if s.about != "true" && !(s.lone && i == len(steps)-1) {
			lone = false
		}
		if rest == "true" {
			rest = s.about
		} else {
			rest = and(s.about, or(not(s.ok), rest))
		}
	}
	if len(about) > 0 {
		lone = false
	}
	out := outcome{about: and(append(about, rest)...), ok: and(met...), lone: lone}
	if len(p) == 0 || len(met) == 0 && len(about) == 0 {
		out.ok = at.there()
	}
	return out, nil
}

func absent(f place, ok string) string {
	if ok == "true" {
		return "true"
	}
	return or(not(f.there()), ok)
}

// anyKey compiles a label or annotation whose name has a wildcard.
func (w *writer) anyKey(sg, name string, p any, at place) (outcome, error) {
	if l := at.last(); l != "labels" && l != "annotations" {
		return outcome{}, fmt.Errorf("a wildcard in the name %s only works for labels and annotations", name)
	}
	k := w.name("key")
	done := w.use(k)
	defer done()
	m := at.sure()
	o, err := w.shape(p, place{base: m + "[" + k + "]"})
	if err != nil {
		return outcome{}, err
	}
	ok := ""
	switch fits := like(k, name); sg {
	case "X(":
		ok = not(exists(m, k, fits))
	case "=(":
		ok = all(m, k, or(not(fits), o.ok))
	default:
		ok = exists(m, k, and(fits, o.met()))
	}
	return outcome{about: "true", ok: ok}, nil
}

// list writes a pattern for a list, whose items must all fit.
func (w *writer) list(p []any, at place) (outcome, error) {
	if len(p) == 0 {
		return outcome{}, fmt.Errorf("the list %s in the pattern is empty", at.last())
	}
	if len(p) > 1 {
		if _, isMap := p[0].(map[string]any); isMap {
			w.note("The pattern has a list with more than one item. The old Kyverno only ever looked at the first, so that's what this does too.")
		}
	}
	x := w.name(at.last())
	done := w.use(x)
	defer done()
	if _, isList := p[0].([]any); isList {
		return outcome{}, fmt.Errorf("a list inside a list isn't supported")
	}
	if _, isMap := p[0].(map[string]any); !isMap {
		return outcome{about: "true", ok: and(at.there(), all(at.sure(), x, value(place{base: x}, p[0])))}, nil
	}
	o, err := w.shape(p[0], place{base: x})
	if err != nil {
		return outcome{}, err
	}
	about := "true"
	if o.about != "true" {
		about = or(not(at.there()), "size("+at.sure()+") == 0", exists(at.sure(), x, o.about))
	}
	return outcome{about: about, ok: and(at.there(), all(at.sure(), x, o.allowed())), lone: true}, nil
}
