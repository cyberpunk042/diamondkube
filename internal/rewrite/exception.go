package rewrite

import (
	"slices"
	"strings"
)

// Exception rewrites a PolicyException of kyverno.io for policies that were rewritten. The policies are
// named as the new ones: next gives them for an old policy and rule. It returns nil and a reason if the
// exception can't be carried over.
func Exception(old map[string]any, lookup Lookup, next func(policy, rule string) []map[string]any) (map[string]any, string) {
	spec := object(old["spec"])
	w := &writer{lookup: lookup, names: map[string]int{}, vars: map[string]found{}, ops: []string{"CREATE", "UPDATE"}}
	if len(anyList(spec["podSecurity"])) > 0 {
		return nil, "It is about Kubernetes' own Pod Security Standards."
	}
	var refs []any
	for _, e := range anyList(spec["exceptions"]) {
		e := object(e)
		policy := text(e["policyName"])
		if i := strings.LastIndex(policy, "/"); i >= 0 {
			policy = policy[i+1:]
		}
		for _, rule := range list(e["ruleNames"]) {
			found := next(policy, strings.TrimPrefix(strings.TrimPrefix(rule, "autogen-cronjob-"), "autogen-"))
			for _, p := range found {
				ref := map[string]any{"name": object(p["metadata"])["name"], "kind": p["kind"]}
				if !slices.ContainsFunc(refs, func(x any) bool { return object(x)["name"] == ref["name"] }) {
					refs = append(refs, ref)
				}
			}
			if len(found) == 0 {
				return nil, "It is for the rule " + rule + " of " + policy + ", which has no new policy."
			}
		}
	}
	if len(refs) == 0 {
		return nil, "It names no policy."
	}
	filters, every, err := w.filters(spec["match"])
	if err != nil {
		return nil, "It uses " + err.Error() + "."
	}
	var some []string
	for _, f := range filters {
		c := f.cond
		if len(f.names) > 0 && !slices.Contains(f.names, "*") {
			c = and(anyLike("object.kind", f.names), c)
		}
		if len(f.ops) > 0 {
			c = and(anyLike("request.operation", f.ops), c)
		}
		some = append(some, c)
	}
	cond := or(some...)
	if every {
		cond = and(some...)
	}
	conds, err := w.conditions(blocks(spec["conditions"]), false)
	if err != nil {
		return nil, "It uses " + err.Error() + "."
	}
	fresh := map[string]any{"policyRefs": refs}
	if cond = and(append([]string{cond}, conds...)...); cond == "false" {
		return nil, "It chooses nothing."
	} else if cond != "true" {
		fresh["matchConditions"] = []any{map[string]any{"name": "chosen", "expression": cond}}
	}
	meta := object(old["metadata"])
	labels := kept(meta["labels"])
	labels[Label] = "exception"
	m := map[string]any{"name": meta["name"], "labels": labels}
	if ns := meta["namespace"]; ns != nil {
		m["namespace"] = ns
	}
	if notes := kept(meta["annotations"]); len(notes) > 0 {
		m["annotations"] = notes
	}
	return map[string]any{"apiVersion": "policies.kyverno.io/v1", "kind": "PolicyException", "metadata": m, "spec": fresh}, ""
}
