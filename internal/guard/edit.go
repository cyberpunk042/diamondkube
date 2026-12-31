package guard

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"reflect"
	"slices"
	"strings"
	"unicode/utf8"

	yamlv3 "go.yaml.in/yaml/v3"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/util/strategicpatch"
)

// A person's file has comments, an order and a style. Reading it and writing it again would change every line,
// and nobody can review that. So a fix changes the text itself, and only the lines that it must.

// errTooClever is a file that we could read, but that we wouldn't dare to change.
var errTooClever = errors.New("the file is written in a way that we can't change safely")

// kindTypes tells Kubernetes' own patch code which lists belong together by name.
var kindTypes = map[string]any{"Deployment": appsv1.Deployment{}, "StatefulSet": appsv1.StatefulSet{}, "DaemonSet": appsv1.DaemonSet{},
	"ReplicaSet": appsv1.ReplicaSet{}, "CronJob": batchv1.CronJob{}, "Job": batchv1.Job{}, "Pod": corev1.Pod{}}

// listKeys are the lists of a fix whose items are found by a name. All others are replaced as a whole.
var listKeys = map[string]string{"containers": "name", "initContainers": "name", "volumes": "name", "volumeMounts": "mountPath"}

// textChange replaces a part of a text.
type textChange struct {
	from, to int
	text     string
}

// editor changes one file.
type editor struct {
	text    string
	lines   []int // where each line starts, with the end of the text as the last one
	compact bool  // the author doesn't indent lists
	changes []textChange
}

// readNodes reads all objects in a file.
func readNodes(text string) ([]*yamlv3.Node, error) {
	var out []*yamlv3.Node
	d := yamlv3.NewDecoder(strings.NewReader(text))
	for {
		var n yamlv3.Node
		if err := d.Decode(&n); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		if n.Kind == yamlv3.DocumentNode && len(n.Content) == 1 {
			out = append(out, n.Content[0])
		}
	}
}

// entry finds a field of an object.
func entry(m *yamlv3.Node, key string) (k, v *yamlv3.Node) {
	if m == nil || m.Kind != yamlv3.MappingNode {
		return nil, nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i], m.Content[i+1]
		}
	}
	return nil, nil
}

// inside follows several fields.
func inside(n *yamlv3.Node, path ...string) *yamlv3.Node {
	for _, p := range path {
		_, n = entry(n, p)
	}
	return n
}

// isApp tells whether an object defines an app. A patch of Kustomize has the same name, but no images.
func isApp(n *yamlv3.Node, kind, name string) bool {
	if k, m := inside(n, "kind"), inside(n, "metadata", "name"); k == nil || m == nil || k.Value != kind || m.Value != name {
		return false
	}
	l := inside(n, append(podPath(kind), "containers")...)
	return l != nil && l.Kind == yamlv3.SequenceNode && len(l.Content) > 0 && !slices.ContainsFunc(l.Content, func(c *yamlv3.Node) bool {
		return inside(c, "image") == nil
	})
}

// podPath is where the pod's settings are in an object of a kind.
func podPath(kind string) []string {
	p := append([]string{"spec"}, kinds[kind].path...)
	if kinds[kind].path != nil {
		p = append(p, "spec")
	}
	return p
}

// editManifest puts a patch into one object of a file, and leaves every other line alone.
func editManifest(text string, at int, kind string, patch map[string]any) (string, error) {
	docs, err := readNodes(text)
	if err != nil {
		return "", err
	}
	e := &editor{text: text, lines: []int{0}}
	for i, c := range text {
		if c == '\n' {
			e.lines = append(e.lines, i+1)
		}
	}
	if e.lines[len(e.lines)-1] != len(text) {
		e.lines = append(e.lines, len(text))
	}
	for _, f := range []string{"apiVersion", "kind", "metadata"} { // they only say which app it is
		patch = maps.Clone(patch)
		delete(patch, f)
	}
	l, _ := entry(inside(docs[at], podPath(kind)...), "containers")
	e.compact = l != nil && l.Column == inside(docs[at], append(podPath(kind), "containers")...).Column
	if err := e.merge(docs[at], patch); err != nil {
		return "", err
	}
	// From the end to the start, so that the places stay right. At the same place, what came first stays first.
	slices.Reverse(e.changes)
	slices.SortStableFunc(e.changes, func(a, b textChange) int { return cmp.Compare(b.from, a.from) })
	out := text
	for i, c := range e.changes {
		if i > 0 && c.to > e.changes[i-1].from {
			return "", errTooClever
		}
		if strings.Contains(text, "\r\n") { // someone writes it on Windows
			c.text = strings.ReplaceAll(c.text, "\n", "\r\n")
		}
		out = out[:c.from] + c.text + out[c.to:]
	}
	return out, sameAsKubernetes(docs, out, at, kind, patch)
}

// sameAsKubernetes checks our work: the result must be what Kubernetes makes of the same patch, and nothing
// else in the file may have changed.
func sameAsKubernetes(before []*yamlv3.Node, text string, at int, kind string, patch map[string]any) error {
	after, err := readNodes(text)
	if err != nil || len(after) != len(before) {
		return errors.Join(errTooClever, err)
	}
	for i := range before {
		var was, now any
		if err := errors.Join(before[i].Decode(&was), after[i].Decode(&now)); err != nil {
			return errors.Join(errTooClever, err)
		}
		if i == at {
			a, err1 := json.Marshal(was)
			b, err2 := json.Marshal(patch)
			if err := errors.Join(err1, err2); err != nil {
				return errors.Join(errTooClever, err)
			}
			if a, err = strategicpatch.StrategicMergePatch(a, b, kindTypes[kind]); err != nil {
				return errors.Join(errTooClever, err)
			}
			if err := json.Unmarshal(a, &was); err != nil {
				return err
			}
		}
		if !reflect.DeepEqual(likeOther("", was), likeOther("", now)) {
			return errTooClever
		}
	}
	return nil
}

// likeOther makes two objects comparable: numbers have one type, and lists that go by name have one order.
func likeOther(field string, v any) any {
	switch v := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range v {
			out[k] = likeOther(k, x)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = likeOther("", x)
		}
		if key := listKeys[field]; key != "" {
			slices.SortStableFunc(out, func(a, b any) int { return cmp.Compare(nameIn(a, key), nameIn(b, key)) })
		}
		return out
	case int, int64, uint64, float64:
		return fmt.Sprint(v)
	}
	return v
}

// nameIn reads the field that names an item of a list.
func nameIn(v any, key string) string {
	m, _ := v.(map[string]any)
	return fmt.Sprint(m[key])
}

// offset is where a node starts in the text.
func (e *editor) offset(n *yamlv3.Node) int {
	at := e.lines[n.Line-1]
	for range n.Column - 1 { // a column counts letters, not bytes
		_, size := utf8.DecodeRuneInString(e.text[at:])
		at += size
	}
	return at
}

// line returns one line, counted from 1, without its end.
func (e *editor) line(n int) string {
	return strings.TrimRight(e.text[e.lines[n-1]:e.lines[n]], "\r\n")
}

// end returns the line after the last one of a node. dashes says that lines starting with a dash at
// the same depth still belong to it, as in a list that isn't indented.
func (e *editor) end(first, column int, dashes bool) int {
	last := first
	for i := first + 1; i < len(e.lines); i++ {
		l := e.line(i)
		rest := strings.TrimLeft(l, " ")
		if rest == "" {
			continue
		}
		depth := len(l) - len(rest)
		if depth < column-1 || depth == column-1 && (!dashes || rest != "-" && !strings.HasPrefix(rest, "- ")) {
			break
		}
		last = i
	}
	return last + 1
}

// after returns the line after one field of an object.
func (e *editor) after(k, v *yamlv3.Node) int {
	return e.end(k.Line, k.Column, v.Kind == yamlv3.SequenceNode)
}

// put adds lines in front of a line.
func (e *editor) put(line int, text string) {
	at := e.lines[min(line, len(e.lines))-1]
	if at > 0 && e.text[at-1] != '\n' {
		text = "\n" + strings.TrimSuffix(text, "\n")
	}
	e.changes = append(e.changes, textChange{at, at, text})
}

// merge puts a patch into an object.
func (e *editor) merge(m *yamlv3.Node, patch map[string]any) error {
	if m.Kind != yamlv3.MappingNode || m.Anchor != "" {
		return errTooClever
	}
	if k, _ := entry(m, "<<"); k != nil {
		return errTooClever
	}
	flow := m.Style&yamlv3.FlowStyle != 0
	added := map[string]any{}
	for _, key := range slices.Sorted(maps.Keys(patch)) {
		k, v := entry(m, key)
		want := patch[key]
		sub, isMap := want.(map[string]any)
		list, isList := want.([]any)
		var err error
		switch {
		case k == nil && want == nil:
		case k == nil:
			added[key] = want
		case want == nil:
			if flow || len(m.Content) == 2 || k.Column-1 != len(e.line(k.Line))-len(strings.TrimLeft(e.line(k.Line), " ")) {
				return errTooClever
			}
			e.changes = append(e.changes, textChange{e.lines[k.Line-1], e.lines[e.after(k, v)-1], ""})
		case v.Kind == yamlv3.AliasNode || v.Anchor != "":
			err = errTooClever
		case isMap && v.Kind == yamlv3.MappingNode && (flow || len(v.Content) > 0):
			err = e.merge(v, sub)
		case isList && v.Kind == yamlv3.SequenceNode && (flow || len(v.Content) > 0) && listKeys[key] != "":
			err = e.mergeList(v, listKeys[key], list)
		case isMap || isList:
			var now any
			if v.Decode(&now) == nil && reflect.DeepEqual(likeOther(key, now), likeOther(key, want)) {
				continue
			}
			if flow {
				return errTooClever
			}
			err = e.replace(m, k, v, want)
		default:
			err = e.scalar(m, k, v, want)
		}
		if err != nil {
			return err
		}
	}
	if len(added) == 0 {
		return nil
	}
	if flow {
		return e.inBraces(m, added)
	}
	n := len(m.Content)
	if n == 0 {
		return errTooClever
	}
	text, err := e.yamlLines(added, m.Column-1)
	if err == nil {
		e.put(e.after(m.Content[n-2], m.Content[n-1]), text)
	}
	return err
}

// mergeList puts items into a list whose items have names.
func (e *editor) mergeList(l *yamlv3.Node, key string, items []any) error {
	var added []any
next:
	for _, x := range items {
		want, ok := x.(map[string]any)
		if !ok {
			return errTooClever
		}
		for _, have := range l.Content {
			if n := inside(have, key); n != nil && n.Value == want[key] {
				if err := e.merge(have, want); err != nil {
					return err
				}
				continue next
			}
		}
		added = append(added, x)
	}
	if added == nil {
		return nil
	}
	if l.Style&yamlv3.FlowStyle != 0 {
		return e.inBraces(l, added)
	}
	text, err := e.yamlLines(added, l.Column-1)
	if err == nil {
		e.put(e.end(l.Content[len(l.Content)-1].Line, l.Column+1, false), text)
	}
	return err
}

// replace writes a whole field again.
func (e *editor) replace(m, k, v *yamlv3.Node, want any) error {
	text, err := e.yamlLines(map[string]any{k.Value: want}, m.Column-1)
	if err != nil {
		return err
	}
	line := e.after(k, v)
	text = strings.TrimLeft(text, " ") // the field may stand after the dash of a list
	if e.text[e.lines[line-1]-1] != '\n' {
		text = strings.TrimSuffix(text, "\n")
	}
	e.changes = append(e.changes, textChange{e.offset(k), e.lines[line-1], text})
	return nil
}

// scalar changes a simple value, and keeps the comment behind it.
func (e *editor) scalar(m, k, v *yamlv3.Node, want any) error {
	if v.Kind != yamlv3.ScalarNode {
		return errTooClever
	}
	var now any
	if v.Decode(&now) == nil && reflect.DeepEqual(likeOther("", now), likeOther("", want)) {
		return nil
	}
	at := e.offset(v)
	length := len(v.Value)
	switch {
	case v.Value == "" && v.Style == 0:
		return e.replace(m, k, v, want)
	case v.Style&(yamlv3.DoubleQuotedStyle|yamlv3.SingleQuotedStyle) != 0:
		if length += 2; e.text[at+1:min(at+length-1, len(e.text))] != v.Value {
			return errTooClever
		}
	case v.Style&(yamlv3.LiteralStyle|yamlv3.FoldedStyle) != 0 || !strings.HasPrefix(e.text[at:], v.Value):
		return errTooClever
	}
	text, err := e.yamlLines(want, 0)
	if err == nil {
		e.changes = append(e.changes, textChange{at, at + length, strings.TrimSpace(text)})
	}
	return err
}

// inBraces adds fields or items to a part in braces, such as {runAsUser: 5} or [a, b], before its last sign.
func (e *editor) inBraces(n *yamlv3.Node, more any) error {
	at := e.offset(n)
	depth, quote := 0, byte(0)
	for i := at; i < len(e.text); i++ {
		switch c := e.text[i]; {
		case quote != 0:
			if c == '\\' && quote == '"' {
				i++
			} else if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			return errTooClever
		case c == '{' || c == '[':
			depth++
		case c == '}' || c == ']':
			if depth--; depth > 0 {
				continue
			}
			text, err := flowText(more)
			if err != nil {
				return err
			}
			if text = text[1 : len(text)-1]; len(n.Content) > 0 {
				text = ", " + text
			}
			e.changes = append(e.changes, textChange{i, i, text})
			return nil
		}
	}
	return errTooClever
}

// flowText writes a value on one line, in braces.
func flowText(v any) (string, error) {
	var n yamlv3.Node
	if err := n.Encode(v); err != nil {
		return "", err
	}
	n.Style = yamlv3.FlowStyle
	b, err := yamlv3.Marshal(&n)
	return strings.TrimSpace(string(b)), err
}

// yamlLines writes a value as lines that start this deep.
func (e *editor) yamlLines(v any, depth int) (string, error) {
	var b bytes.Buffer
	w := yamlv3.NewEncoder(&b)
	w.SetIndent(2)
	if e.compact {
		w.CompactSeqIndent()
	}
	if err := errors.Join(w.Encode(v), w.Close()); err != nil {
		return "", err
	}
	out := &strings.Builder{}
	for l := range strings.Lines(b.String()) {
		out.WriteString(strings.Repeat(" ", depth) + l)
	}
	return out.String(), nil
}
