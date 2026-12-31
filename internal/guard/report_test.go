package guard

import (
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// What we try and what we count must be the same thing. And each pod may only be dangerous in one way,
// or a refusal would prove something else.
func TestDangers(t *testing.T) {
	t.Parallel()
	spec := func(m map[string]any) (s corev1.PodSpec) {
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(m, &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	also := map[string]string{"5.2.2": "5.2.6", "5.2.8": "5.2.9"} // these can't be told apart
	for _, d := range dangers {
		if d.has(spec(compliantPod())) {
			t.Errorf("%s: the harmless pod isn't harmless", d.id)
		}
		m := compliantPod()
		d.add(m, m["containers"].([]any)[0].(map[string]any))
		s := spec(m)
		if !d.has(s) {
			t.Errorf("%s: we don't see what we made", d.id)
		}
		for _, o := range dangers {
			if o.id != d.id && o.has(s) && also[d.id] != o.id && also[o.id] != d.id {
				t.Errorf("%s: it's also dangerous as in %s", d.id, o.id)
			}
		}
	}
}

func TestJudgeDanger(t *testing.T) {
	t.Parallel()
	d := dangers[0]
	at := func(ns string, refused, untested bool) Attempt {
		return Attempt{Control: d.id, Namespace: ns, Refused: refused, Untested: untested}
	}
	yes := true
	good := corev1.PodSpec{Containers: []corev1.Container{{}}}
	bad := corev1.PodSpec{Containers: []corev1.Container{{SecurityContext: &corev1.SecurityContext{Privileged: &yes}}}}
	for _, x := range []struct {
		name string
		spec corev1.PodSpec
		l    []Attempt
		want string
	}{
		{"refused everywhere", good, []Attempt{at("a", true, false), at("b", true, false)}, Met},
		{"refused, but one still runs", bad, []Attempt{at("a", true, false)}, Partly},
		{"refused in one place", good, []Attempt{at("a", true, false), at("b", false, false)}, Partly},
		{"refused, and one place couldn't be tried", good, []Attempt{at("a", true, false), at("b", false, true)}, Partly},
		{"nobody refuses, and nobody does it", good, []Attempt{at("a", false, false)}, NotMet},
		{"nothing could be tried", good, []Attempt{at("a", false, true)}, Unknown},
		{"no apps", good, nil, Unknown},
	} {
		if c := judgeDanger(d, []Workload{{Namespace: "a", Name: "web"}}, []corev1.PodSpec{x.spec}, x.l); c.Status != x.want {
			t.Errorf("%s: %s, not %s. %v", x.name, c.Status, x.want, c.Facts)
		}
	}
}

func TestHolders(t *testing.T) {
	t.Parallel()
	bind := func(name, role string, own bool, l ...rbacv1.Subject) rbacv1.ClusterRoleBinding {
		b := rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name}, RoleRef: rbacv1.RoleRef{Kind: "ClusterRole", Name: role}, Subjects: l}
		if own {
			b.Labels = map[string]string{"kubernetes.io/bootstrapping": "rbac-defaults"}
		}
		return b
	}
	app := rbacv1.Subject{Kind: "ServiceAccount", Namespace: "shop", Name: "web"}
	g := &grants{roles: map[string][]rbacv1.PolicyRule{
		"all":      {{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}},
		"shop/see": {{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}},
	}, wide: []rbacv1.ClusterRoleBinding{bind("kubernetes", "all", true, rbacv1.Subject{Kind: "Group", Name: "system:masters"}), bind("mine", "all", false, app, rbacv1.Subject{Kind: "Group", Name: "ops"})},
		local: []rbacv1.RoleBinding{{ObjectMeta: metav1.ObjectMeta{Namespace: "shop"}, RoleRef: rbacv1.RoleRef{Kind: "Role", Name: "see"}, Subjects: []rbacv1.Subject{app, {Kind: "ServiceAccount", Name: "other"}}}}}
	own, people := g.holders(powers[0].forGranted())
	if strings.Join(own, " ") != "shop/other shop/web" || strings.Join(people, " ") != "group ops" {
		t.Errorf("got %v and %v", own, people)
	}
	own, _ = g.holders(func(x granted) bool { return x.place == "" && everything(x.rule) })
	if strings.Join(own, " ") != "shop/web" {
		t.Errorf("cluster admins: %v", own)
	}
}

// The report must never promise more than we know, and names from the cluster stay names.
func TestReportPage(t *testing.T) {
	t.Parallel()
	d := &Diamond{Level: LevelZeroTrust}
	for _, f := range facets {
		x := f.Facet
		x.Level = LevelZeroTrust
		d.Facets = append(d.Facets, x)
	}
	r := &Report{Cluster: "<script>alert(1)</script>", Facets: d.Facets, Spaces: []string{"shop"}, History: []Shift{{Facet: "network", From: unseen, To: 1}, {Facet: "network", From: 1, To: 3, Why: []string{"<b>all closed"}}}, Attempts: []Attempt{{Control: "5.2.2", Refused: true, Said: strings.Repeat("ü", 900)}}}
	for _, m := range mapped {
		s := m.answer(d)
		for _, c := range s.Controls {
			if c.Status == Met {
				t.Errorf("%s %s: a full diamond doesn't meet it, it supports it", s.ID, c.ID)
			}
			if c.Left == "" {
				t.Errorf("%s %s: say what is still to look at", s.ID, c.ID)
			}
		}
		r.Standards = append(r.Standards, s)
	}
	b, err := r.Page()
	if err != nil {
		t.Fatal(err)
	}
	p := string(b)
	if strings.Contains(p, "<script>") || !strings.Contains(p, "Supported at zero trust") || strings.Contains(p, "ZgotmplZ") {
		t.Error("the page is wrong")
	}
	if !strings.Contains(p, "<td>First look</td><td>Baseline</td>") || !strings.Contains(p, "<td>Baseline</td><td>Zero trust</td><td>&lt;b&gt;all closed") {
		t.Error("the history is wrong")
	}
	for _, s := range []string{"compliant", "certified"} {
		if strings.Contains(strings.ToLower(p), s) {
			t.Errorf("it says %q", s)
		}
	}
}
