package guard

import (
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// surveyOf makes a small shop: web faces the outside, api uses db, and agent has its node. Everyone can connect to everyone.
func surveyOf(t *testing.T) (*survey, *cloudFacts) {
	t.Helper()
	s := &survey{net: newNetwork(), rules: rulesFrom(t)}
	for _, x := range []struct {
		name, ns string
		r        Reach
	}{
		{"web", "front", Reach{Outside: "People reach it by an Ingress."}},
		{"api", "back", Reach{Kubernetes: []string{"Read the secrets in back"}}},
		{"db", "back", Reach{}},
		{"agent", "other", Reach{Node: "It's privileged.", Cloud: true}},
	} {
		w := Workload{Namespace: x.ns, Kind: "Deployment", Name: x.name, Selector: map[string]string{"app": x.name}, Labels: map[string]string{"app": x.name},
			Pod: map[string]any{"spec": map[string]any{"serviceAccountName": x.name, "containers": []any{map[string]any{"name": "c", "image": "x"}}}}}
		s.ws, s.all = append(s.ws, w), append(s.all, x.r)
		s.nets = append(s.nets, &podNet{id: w.id(), ns: x.ns, labels: labels.Set{"app": x.name}})
	}
	for i := range s.ws {
		var l []int32
		for j := range s.ws {
			if i != j {
				l = append(l, int32(j))
			}
		}
		s.next = append(s.next, l)
	}
	s.net.services["back/api"] = corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "back", Name: "api"}, Spec: corev1.ServiceSpec{Selector: map[string]string{"app": "api"}}}
	s.net.uses["back/api"] = []use{{from: "front", why: "web has its address."}}
	s.net.pieces = []Piece{
		{ID: "back/Deployment/db", Name: "db", Product: "PostgreSQL", Kind: database, Where: "app", Users: []User{{App: "back/Deployment/api"}}},
		{ID: "other/Deployment/agent", Name: "agent", Product: "Trivy", Kind: security, Where: "app"}, // that keeps nothing of theirs
		{ID: "orders.example.com", Name: "orders.example.com", Product: "MySQL", Kind: database, Where: "outside", Users: []User{{App: "back/Deployment/api"}}},
	}
	return s, &cloudFacts{name: amazon, users: map[string][]Workload{}}
}

func TestPaths(t *testing.T) {
	t.Parallel()
	s, f := surveyOf(t)
	p := s.paths("", f)
	find := func(kind, end string) Path {
		t.Helper()
		for _, x := range p.Found {
			if x.Prize == kind && x.Steps[len(x.Steps)-1].App == end {
				return x
			}
		}
		t.Fatalf("no way to %s at %s: %+v", kind, end, p.Found)
		return Path{}
	}
	if p.Of != 5 || len(p.Found) != 5 || p.Found[0].Prize != prizeNode {
		t.Errorf("%d: %+v", p.Of, p.Found)
	}
	// db is one connection away from web. But by api it takes the same number of holes, and then no more.
	if x := find(prizeData, "back/Deployment/db"); x.Holes != 2 {
		t.Errorf("%+v", x)
	}
	if x := find(prizeRights, "back/Deployment/api"); len(x.Steps) != 2 || !x.Steps[1].Need || !strings.Contains(x.Steps[1].How, "any port. web has its address.") || x.Steps[0].How != "People reach it by an Ingress." {
		t.Errorf("%+v", x)
	}
	if x := find(prizeNode, "other/Deployment/agent"); x.Steps[1].Need || x.Holes != 2 {
		t.Errorf("nothing needs that connection: %+v", x)
	}
	if x := find(prizeData, "back/Deployment/api"); !strings.Contains(x.Text, "outside the cluster") {
		t.Errorf("%+v", x)
	}
	// Without the connections that nobody needs, the agent is out of reach, with its node and its cloud credentials.
	if len(p.Cuts) != 4 || p.Cuts[0] != (Cut{"connections", 3}) || !slices.Contains(p.Cuts, Cut{prizeNode, 4}) {
		t.Errorf("%+v", p.Cuts)
	}

	// Without that shortcut, the way to the database leads through the app that has the password.
	s.next[0] = []int32{1}
	if p = s.paths("", f); len(p.Found) != 5 {
		t.Fatalf("%+v", p.Found)
	}
	if x := find(prizeData, "back/Deployment/db"); len(x.Steps) != 3 || x.Holes != 2 || x.Steps[2].Hole {
		t.Errorf("%+v", x)
	}
	if l := strings.Join(p.lines(), "\n"); !strings.Contains(l, "outside, then front/Deployment/web, then back/Deployment/api, then back/Deployment/db. There they have data") {
		t.Error(l)
	}

	// From inside another app, and with nothing open at all.
	if p = s.paths("other/Deployment/agent", f); p.From == "" || !slices.ContainsFunc(p.Found, func(x Path) bool {
		return x.Prize == prizeNode && x.Holes == 1 && strings.Contains(x.Steps[0].How, "already")
	}) {
		t.Errorf("%+v", p)
	}
	s.all[0].Outside = ""
	if p = s.paths("gone", f); p.From != "" || p.Of != 0 || len(p.Cuts) != 0 {
		t.Errorf("%+v", p)
	}
}
