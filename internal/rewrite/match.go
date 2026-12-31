package rewrite

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Resource is how the API calls a kind of object.
type Resource struct{ Group, Version, Name string }

// known are the kinds that every cluster has.
var known = map[string]Resource{}

// init fills known.
func init() {
	for group, kinds := range map[string]string{
		"/v1": `Pod Service ConfigMap Secret Namespace Node ServiceAccount PersistentVolume PersistentVolumeClaim
			ReplicationController LimitRange Event ResourceQuota Endpoints`,
		"apps/v1":                         "Deployment StatefulSet DaemonSet ReplicaSet",
		"batch/v1":                        "Job CronJob",
		"networking.k8s.io/v1":            "Ingress NetworkPolicy IngressClass",
		"rbac.authorization.k8s.io/v1":    "Role ClusterRole RoleBinding ClusterRoleBinding",
		"policy/v1":                       "PodDisruptionBudget",
		"autoscaling/v2":                  "HorizontalPodAutoscaler",
		"storage.k8s.io/v1":               "StorageClass VolumeAttachment CSIDriver",
		"apiextensions.k8s.io/v1":         "CustomResourceDefinition",
		"admissionregistration.k8s.io/v1": "ValidatingWebhookConfiguration MutatingWebhookConfiguration ValidatingAdmissionPolicy ValidatingAdmissionPolicyBinding",
		"certificates.k8s.io/v1":          "CertificateSigningRequest",
		"scheduling.k8s.io/v1":            "PriorityClass",
		"coordination.k8s.io/v1":          "Lease",
		"discovery.k8s.io/v1":             "EndpointSlice",
		"node.k8s.io/v1":                  "RuntimeClass",
		"apiregistration.k8s.io/v1":       "APIService",
		"gateway.networking.k8s.io/v1":    "Gateway HTTPRoute GRPCRoute GatewayClass",
	} {
		g, v, _ := strings.Cut(group, "/")
		for _, k := range strings.Fields(kinds) {
			known[k] = Resource{g, v, plural(k)}
		}
	}
}

// withSpec are kinds whose objects always have a spec.
var withSpec = strings.Fields(`Pod Service Deployment StatefulSet DaemonSet ReplicaSet Job CronJob Ingress NetworkPolicy
	PersistentVolume PersistentVolumeClaim HorizontalPodAutoscaler CustomResourceDefinition CertificateSigningRequest`)

// plural guesses what a resource is called, for kinds that nobody told us about.
func plural(kind string) string {
	s := strings.ToLower(kind)
	switch {
	case s == "endpoints":
		return s
	case strings.HasSuffix(s, "y") && !strings.ContainsAny(s[len(s)-2:len(s)-1], "aeiou"):
		return s[:len(s)-1] + "ies"
	case strings.HasSuffix(s, "s") || strings.HasSuffix(s, "x") || strings.HasSuffix(s, "ch"):
		return s + "es"
	}
	return s + "s"
}

// resource finds what the API calls a kind that an old policy names, such as Pod, apps/v1/Deployment,
// */Deployment, Pod/exec or Deployment.status.
func (w *writer) resource(s string) (kind string, r Resource, err error) {
	parts := strings.Split(s, "/")
	group, version, sub := "", "", ""
	isVersion := func(s string) bool {
		return s == "*" || len(s) > 1 && s[0] == 'v' && s[1] >= '0' && s[1] <= '9'
	}
	switch {
	case len(parts) >= 3 && isVersion(parts[1]):
		group, version, kind = parts[0], parts[1], parts[2]
		sub = strings.Join(parts[3:], "/")
	case len(parts) >= 2 && isVersion(parts[0]) && parts[1] != "" && (parts[0] != "*" || parts[1][0] >= 'A' && parts[1][0] <= 'Z'):
		version, kind = parts[0], parts[1]
		sub = strings.Join(parts[2:], "/")
	default:
		kind = parts[0]
		sub = strings.Join(parts[1:], "/")
	}
	if k, rest, ok := strings.Cut(kind, "."); ok {
		kind, sub = k, rest
	}
	if kind == "*" {
		r = Resource{"*", "*", "*"}
		if group != "" {
			r.Group = group
		}
		if version != "" {
			r.Version = version
		}
	} else {
		if wild(kind) {
			return "", r, cannot("a kind with a wildcard (%s)", s)
		}
		ok := false
		if w.lookup != nil {
			r, ok = w.lookup(group, kind)
		}
		if !ok {
			r, ok = known[kind]
			ok = ok && (group == "" || group == "*" || group == r.Group)
		}
		if !ok {
			r = Resource{Group: group, Version: version, Name: plural(kind)}
			if group == "" {
				r.Group = "*"
				w.note(fmt.Sprintf("The cluster doesn't know the kind %s. Its name in the API (%s) is a guess, so check it.", kind, r.Name))
			}
		}
		switch {
		case group == "*" || group == "" && version == "*":
			r.Version = "*"
		case version != "":
			r.Version = version
		case !ok:
			r.Version = "*"
		}
	}
	if sub != "" {
		r.Name += "/" + strings.ToLower(sub)
	}
	return kind, r, nil
}

// filter is one block of match or exclude.
type filter struct {
	kinds []string // as in the old policy
	names []string // only the names of the kinds
	ops   []string
	cond  string // the rest, in CEL
	exact bool   // names or labels are chosen, which kept the rule from also covering what makes pods
}

// list reads a list of texts, or a single one.
func list(v any) []string {
	switch t := v.(type) {
	case []any:
		out, _ := texts(t)
		return out
	case string:
		return []string{t}
	}
	return nil
}

// anyLike says that a value is one of these, which can have stars.
func anyLike(value string, items []string) string {
	var plain, c []string
	for _, s := range items {
		if wild(s) {
			c = append(c, like(value, s))
		} else {
			plain = append(plain, s)
		}
	}
	switch len(plain) {
	case 0:
	case 1:
		c = append(c, value+" == "+quote(plain[0]))
	default:
		c = append(c, value+" in "+quoteAll(plain))
	}
	return or(c...)
}

// filters reads match or exclude. With every, all of them must fit, and otherwise one.
func (w *writer) filters(v any) (list []filter, every bool, err error) {
	m, _ := v.(map[string]any)
	read := func(x any) error {
		f, err := w.filter(x)
		list = append(list, f)
		return err
	}
	blocks, _ := m["any"].([]any)
	if len(blocks) == 0 {
		blocks, _ = m["all"].([]any)
		every = len(blocks) > 0
	}
	if len(blocks) == 0 && len(m) > 0 {
		blocks = []any{m}
	}
	for _, b := range blocks {
		if err := read(b); err != nil {
			return nil, false, err
		}
	}
	return list, every, nil
}

// filter reads one of them.
func (w *writer) filter(v any) (filter, error) {
	m, _ := v.(map[string]any)
	res, _ := m["resources"].(map[string]any)
	f := filter{kinds: list(res["kinds"]), ops: list(res["operations"])}
	conds := []string{}
	self := place{base: "object"}
	if len(f.ops) > 0 && !slices.ContainsFunc(f.ops, func(o string) bool { return o != "DELETE" }) {
		self.base = "oldObject"
	} else if slices.Contains(f.ops, "DELETE") {
		self.base = "(object != null ? object : oldObject)"
	}
	meta := place{base: self.base, fields: []string{"metadata"}, firm: 1}
	if names := append(list(res["name"]), list(res["names"])...); len(names) > 0 {
		f.exact = true
		conds = append(conds, anyLike(meta.field("name").or(meta.field("generateName").or("''")), names))
	}
	if spaces := list(res["namespaces"]); len(spaces) > 0 {
		// the name of the object for a namespace itself
		value := meta.field("namespace").or("''")
		if has := meta.field("namespace"); true {
			value = "(" + has.there() + " ? " + has.sure() + " : '')"
		}
		if slices.Contains(f.kinds, "Namespace") {
			value = meta.field("name").sure()
			if len(f.kinds) > 1 {
				value = "(" + self.base + ".kind == 'Namespace' ? " + value + " : " + meta.field("namespace").or("''") + ")"
			}
		} else if slices.Contains(f.kinds, "*") || len(f.kinds) == 0 && slices.Contains(w.kinds, "*") {
			value = "(" + self.base + ".kind == 'Namespace' ? " + meta.field("name").sure() + " : " + meta.field("namespace").or("''") + ")"
		}
		conds = append(conds, anyLike(value, spaces))
	}
	if notes, _ := res["annotations"].(map[string]any); len(notes) > 0 {
		f.exact = true
		c, err := w.labels(map[string]any{"matchLabels": notes}, meta.field("annotations"))
		if err != nil {
			return f, err
		}
		conds = append(conds, c)
	}
	if sel, ok := res["selector"].(map[string]any); ok {
		f.exact = true
		c, err := w.labels(sel, meta.field("labels"))
		if err != nil {
			return f, err
		}
		conds = append(conds, c)
	}
	if sel, ok := res["namespaceSelector"].(map[string]any); ok {
		c, err := w.labels(sel, place{base: "namespaceObject", fields: []string{"metadata", "labels"}, firm: 1})
		if err != nil {
			return f, err
		}
		conds = append(conds, c)
	}
	if m["roles"] != nil || m["clusterRoles"] != nil {
		return f, cannot("it looks at the roles of who asks. The new kind can only look at the name and the groups (request.userInfo)")
	}
	if subjects, ok := m["subjects"].([]any); ok {
		w.asks = true
		var who []string
		for _, s := range subjects {
			s, _ := s.(map[string]any)
			name, _ := s["name"].(string)
			switch s["kind"] {
			case "User":
				who = append(who, anyLike("request.userInfo.username", []string{name}))
			case "Group":
				if wild(name) {
					who = append(who, exists("request.userInfo.groups", "group", like("group", name)))
				} else {
					who = append(who, quote(name)+" in request.userInfo.groups")
				}
			case "ServiceAccount":
				ns, _ := s["namespace"].(string)
				who = append(who, anyLike("request.userInfo.username", []string{"system:serviceaccount:" + ns + ":" + name}))
			}
		}
		conds = append(conds, or(who...))
	}
	for _, k := range f.kinds {
		kind, _, err := w.resource(k)
		if err != nil {
			return f, err
		}
		f.names = append(f.names, kind)
	}
	f.cond = and(conds...)
	return f, nil
}

// labels compiles a selector.
func (w *writer) labels(sel map[string]any, at place) (string, error) {
	var conds []string
	wanted, _ := sel["matchLabels"].(map[string]any)
	for _, k := range slices.Sorted(maps.Keys(wanted)) {
		s := fmt.Sprint(wanted[k])
		if wild(k) {
			m := at.or("{}")
			conds = append(conds, exists(m, "key", and(like("key", k), like(m+"[key]", s))))
			continue
		}
		f := at.field(k)
		if wild(s) {
			conds = append(conds, and(f.there(), like(f.sure(), s)))
		} else {
			conds = append(conds, f.or("''")+" == "+quote(s))
		}
	}
	lines, _ := sel["matchExpressions"].([]any)
	for _, l := range lines {
		l, _ := l.(map[string]any)
		key, _ := l["key"].(string)
		f := at.field(key)
		values := list(l["values"])
		if wild(key) || slices.ContainsFunc(values, wild) {
			return "", cannot("a selector with a wildcard in matchExpressions")
		}
		switch l["operator"] {
		case "In":
			conds = append(conds, and(f.there(), f.sure()+" in "+quoteAll(values)))
		case "NotIn":
			conds = append(conds, or(not(f.there()), "!("+f.sure()+" in "+quoteAll(values)+")"))
		case "Exists":
			conds = append(conds, f.there())
		case "DoesNotExist":
			conds = append(conds, not(f.there()))
		}
	}
	return and(conds...), nil
}
