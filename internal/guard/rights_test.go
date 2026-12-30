package guard

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/yaml"
)

func auditLine(verb, account, object string, code int, day string) string {
	return fmt.Sprintf(`{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Request","stage":"ResponseComplete","verb":%q,"requestURI":"/healthz?x=1","user":{"username":"system:serviceaccount:%s"},%s"requestObject":{"data":{"password":"hunter2"}},"responseStatus":{"code":%d},"requestReceivedTimestamp":"%sT10:00:00.000000Z"}`, verb, account, object, code, day)
}

func objectRef(group, resource, sub, ns, name string) string {
	return fmt.Sprintf(`"objectRef":{"apiGroup":%q,"resource":%q,"subresource":%q,"namespace":%q,"name":%q},`, group, resource, sub, ns, name)
}

func TestRightsFromAnAuditLog(t *testing.T) {
	t.Parallel()
	rule := func(verbs, groups, resources string) rbacv1.PolicyRule {
		return rbacv1.PolicyRule{Verbs: strings.Split(verbs, ","), APIGroups: strings.Split(groups, ","), Resources: strings.Split(resources, ",")}
	}
	sa := func(name string) rbacv1.Subject {
		return rbacv1.Subject{Kind: "ServiceAccount", Name: name, Namespace: "a"}
	}
	g := &grants{notes: map[string]map[string]string{}, off: map[string]bool{},
		roles: map[string][]rbacv1.PolicyRule{
			"wide":      {rule("get,list,watch", ",apps", "pods,secrets,deployments,nodes"), {Verbs: []string{"get"}, NonResourceURLs: []string{"/health*"}}},
			"a/local":   {rule("*", "", "configmaps"), rule("delete", "", "pods")},
			"discovery": {rule("get", "", "everything")},
		},
		wide: []rbacv1.ClusterRoleBinding{
			{ObjectMeta: metav1.ObjectMeta{Name: "wide"}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: "wide"}, Subjects: []rbacv1.Subject{sa("robot"), sa("other")}},
			{ObjectMeta: metav1.ObjectMeta{Name: "built-in", Labels: map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"}}, RoleRef: rbacv1.RoleRef{Name: "discovery"}, Subjects: []rbacv1.Subject{{Kind: "Group", Name: "system:authenticated"}}},
		},
		local: []rbacv1.RoleBinding{{ObjectMeta: metav1.ObjectMeta{Namespace: "a", Name: "local"}, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "local"}, Subjects: []rbacv1.Subject{sa("robot")}}},
	}
	ws := []Workload{appOf("a", "robot", "robot"), appOf("a", "helper", "robot"), appOf("a", "plain", "default")}
	rs := g.rights(ws)
	if len(rs) != 1 || rs[0].Account != "robot" || !slices.Equal(rs[0].Apps, []string{"robot", "helper"}) || rs[0].Measured != "" {
		t.Fatalf("%+v", rs)
	}
	if s := strings.Join(rs[0].Problems, "|"); !strings.Contains(s, "share one account") || !strings.Contains(s, "star") || !strings.Contains(s, "Nobody compared") {
		t.Error(s)
	}

	log := strings.Join([]string{
		auditLine("list", "a:robot", objectRef("", "pods", "", "", ""), 200, "2026-11-01"),
		auditLine("get", "a:robot", objectRef("", "configmaps", "", "a", "settings"), 200, "2026-11-20"),
		auditLine("patch", "a:robot", objectRef("", "configmaps", "", "a", "state"), 200, "2026-11-20"),
		auditLine("get", "a:robot", objectRef("", "secrets", "", "b", "k"), 403, "2026-11-20"),                // refused, so not a use
		auditLine("create", "a:robot", objectRef("authorization.k8s.io", "x", "", "", ""), 201, "2026-11-21"), // everyone may
		auditLine("get", "a:robot", "", 200, "2026-11-30"),
		auditLine("get", "b:robot", objectRef("", "secrets", "", "b", "k"), 200, "2026-11-30"),
		`{"kind":"Event","stage":"Resp`,
	}, "\n")
	u, err := ReadAudit(strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	u.compare(rs)
	r := rs[0]
	want := []string{"get /healthz, in the whole cluster", "get configmaps named settings, in a", "list pods, in the whole cluster", "patch configmaps named state, in a"}
	want[0] = "get /healthz"
	if !r.Seen || !slices.Equal(r.Uses, want) {
		t.Errorf("uses: %q", r.Uses)
	}
	if !slices.Equal(r.Unused, []string{"delete pods, in a"}) {
		t.Errorf("unused: %q", r.Unused)
	}
	if s := strings.Join(r.Then, "|"); !strings.Contains(s, "kubectl delete rolebinding local -n a") || !strings.Contains(s, "kubectl edit clusterrolebinding wide ") {
		t.Error(s)
	}
	if strings.Contains(fmt.Sprintf("%+v%+v", r, u), "hunter2") {
		t.Error("it kept what's inside an object")
	}

	// With only those roles, everything is as zero trust wants it. A change by hand undoes that.
	next := &grants{roles: map[string][]rbacv1.PolicyRule{}, notes: map[string]map[string]string{}, off: map[string]bool{}}
	for _, part := range strings.Split(r.YAML, "---\n") {
		var role rbacv1.ClusterRole
		if err := yaml.Unmarshal([]byte(part), &role); err != nil {
			t.Fatal(err)
		}
		switch role.Kind {
		case "Role":
			next.roles[role.Namespace+"/"+role.Name], next.notes[role.Namespace+"/"+role.Name] = role.Rules, role.Annotations
		case "ClusterRole":
			next.roles[role.Name], next.notes[role.Name] = role.Rules, role.Annotations
		case "RoleBinding":
			var b rbacv1.RoleBinding
			_ = yaml.Unmarshal([]byte(part), &b)
			next.local = append(next.local, b)
		case "ClusterRoleBinding":
			var b rbacv1.ClusterRoleBinding
			_ = yaml.Unmarshal([]byte(part), &b)
			next.wide = append(next.wide, b)
		}
	}
	rs = next.rights(ws[:1])
	if len(rs) != 1 || rs[0].Measured != "2026-11-01 to 2026-11-30" || len(rs[0].Problems) > 0 {
		t.Fatalf("%+v\n%s", rs, r.YAML)
	}
	next.roles["a/robot-used"][0].Verbs = []string{"get", "delete"}
	if rs = next.rights(ws[:1]); rs[0].Measured != "" || len(rs[0].Problems) != 1 {
		t.Errorf("it didn't notice the change: %+v", rs)
	}

	for _, bad := range []string{"", "hello\nworld", strings.Repeat("{}\n", 9)} {
		if _, err := ReadAudit(strings.NewReader(bad)); err == nil {
			t.Errorf("%q counts as a log", bad)
		}
	}
}

func appOf(ns, name, account string) Workload {
	return Workload{Namespace: ns, Kind: "Deployment", Name: name, Pod: map[string]any{"spec": map[string]any{"serviceAccountName": account, "containers": []any{map[string]any{"image": "x/" + name}}}}}
}

func TestAtRest(t *testing.T) {
	t.Parallel()
	line := func(resource, kind, prefix string, n int) string {
		return fmt.Sprintf("apiserver_storage_transformation_operations_total{resource=%q,status=\"OK\",transformation_type=%q,transformer_prefix=%q} %d\n", resource, kind, prefix, n)
	}
	const enc = "k8s:enc:aescbc:v1:k:"
	for _, x := range []struct {
		name, text   string
		state, plain int
	}{
		{"no encryption", "# HELP x\nother 1\n", atRestPlain, 0},
		{"another kind only", line("configmaps", "from_storage", enc, 3), atRestPlain, 0},
		{"all", line("secrets", "from_storage", enc, 12) + line("secrets", "to_storage", enc, 1e6), atRestAll, 0},
		{"with the name of the key", line("secrets", "from_storage", "aescbckey:", 17) + line("secrets", "from_storage", "k8s:enc:aescbc:v1:", 17), atRestAll, 0},
		{"read, and nothing written yet", line("secrets", "from_storage", enc, 12), atRestAll, 0},
		{"old ones left", line("secrets", "from_storage", "identity", 4) + line("secrets", "to_storage", enc, 1), atRestNew, 4},
		{"switched off again", line("secrets", "from_storage", enc, 4) + line("secrets", "to_storage", "", 2), atRestPlain, 2},
		{"switched on while it ran", line("secrets", "to_storage", enc, 4) + line("secrets", "to_storage", "", 2), atRestNew, 2},
		{"an old version", `apiserver_storage_transformation_operations_total{status="OK",transformation_type="to_storage",transformer_prefix="k8s:enc:aescbc:v1:"} 4` + "\n", atRestUnknown, 0},
	} {
		if state, plain := readAtRest(strings.NewReader(x.text)); state != x.state || plain != x.plain {
			t.Errorf("%s: %d %d", x.name, state, plain)
		}
	}
}
