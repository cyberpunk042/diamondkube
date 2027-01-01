package guard

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// movable is a setup from a test cluster, with one of everything that an answer can name.
func movable() *Record {
	r := exportRecord()
	r.Answers = Choices{Profile: Staging, Strictness: Enforce, Runtime: RuntimeBlock, Network: NetworkApp, Mesh: MeshApp, Images: ImagesOff, Exploited: ExploitedNow, Trial: true, Lock: LockOn,
		AuditNamespaces: []string{"batch", "gone"}, System: []string{"kube-system"}, Refused: []string{"batch/Longhorn"}, Outside: []string{"batch"},
		Sites:            map[string][]string{"shop-staging/Deployment/web": {"api.example.com", "10.1.2.3:5432"}},
		KubernetesRanges: []string{"10.0.4.0/24"},
		Links:            []Link{{From: "shop-staging/Deployment/web", To: "batch/Deployment/worker", Port: 80}, {From: "gone", To: "batch/Deployment/worker", Port: 80}, {From: Anyone, To: "shop-staging/Deployment/web", Port: 8080}},
		Ways: []Way{{Door: gatewayDoor + "shop-staging/main", Host: "shop.test.example.com", To: "shop-staging/Deployment/web", Port: 8080},
			{Door: ingressDoor + "nginx", Host: "old.example.com", To: "batch/Deployment/worker", Port: 80}},
		Exceptions: []Exception{{Namespace: "batch", Account: "default", Images: []string{"acme/worker"}, Rules: []string{"no-root"}, Why: "It needs root for now"},
			{Namespace: "batch", Account: "other", Images: []string{"acme/worker"}, Rules: []string{"no-root"}, Why: "Nobody here has this account"},
			{Namespace: "batch", Account: "default", Images: []string{"acme/worker"}, Rules: []string{"no-privileged"}, Why: "It was only for a while", Until: "2020-01-01"}},
	}
	return r
}

func production() *here {
	w := func(ns, name, image string) Workload {
		return Workload{Namespace: ns, Kind: "Deployment", Name: name, Pod: map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "a", "image": image}}}}}
	}
	return &here{spaces: map[string]bool{"shop-prod": true, "batch": true, "extra": true, "kube-system": true},
		ws:     []Workload{w("shop-prod", "web", "acme/web:1"), w("batch", "worker", "acme/worker:1"), w("extra", "tool", "acme/tool:1")},
		keeper: true, mesh: true, scanner: true, lock: true, doors: map[string]bool{gatewayDoor + "shop-prod/main": true}, now: time.Now()}
}

func stateOf(t *testing.T, m *Moved, part string) MoveItem {
	t.Helper()
	i := slices.IndexFunc(m.Items, func(i MoveItem) bool { return strings.Contains(i.ID, part) })
	if i < 0 {
		t.Fatalf("no answer about %q in %+v", part, m.Items)
	}
	return m.Items[i]
}

func TestMove(t *testing.T) {
	t.Parallel()
	m, err := move(movable(), production(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for part, want := range map[string]string{
		"batch only gets reports": MoveFits, "gone only gets reports": MoveMissing, "kube-system": MoveFits, "Longhorn in batch": MoveFits, "Every app in batch may connect to anything": MoveFits,
		"api.example.com": MoveMissing, "may move to 10.0.4.0/24": MoveAsk, "Every app in gone may": MoveMissing, "account default in batch, with acme/worker: apps don't run as root": MoveFits, "account other": MoveMissing,
		"Until 2020-01-01": MoveMissing, "old.example.com": MoveMissing, "Running apps": MoveFits,
	} {
		if i := stateOf(t, m, part); i.State != want || i.On != (want == MoveFits) || want == MoveMissing && i.Why == "" {
			t.Errorf("%s: %+v, want %s", part, i, want)
		}
	}
	// Nothing about a namespace that isn't here may come along: whoever makes it would get what the rule opens.
	a := m.Answers
	if len(a.Sites)+len(a.Links)+len(a.Ways)+len(a.KubernetesRanges) != 0 || !slices.Equal(a.AuditNamespaces, []string{"batch"}) || len(a.Exceptions) != 1 || !a.Trial || a.Mesh != MeshApp {
		t.Errorf("%+v", a)
	}
	if len(m.Spaces) != 2 || m.Spaces[1].Name != "shop-staging" || m.Spaces[1].Like != "shop-prod" || m.Spaces[1].As != "" || m.Spaces[0].Like != "" {
		t.Errorf("%+v", m.Spaces)
	}
	if !slices.Equal(m.New, []string{"extra", "shop-prod"}) {
		t.Error("new here:", m.New)
	}
	if strings.Contains(strings.Join(m.Here, " "), "batch") {
		t.Error("a namespace that the setup knows can't be another one of it:", m.Here)
	}
}

func TestMoveWithAnotherName(t *testing.T) {
	t.Parallel()
	r, names := movable(), map[string]string{"shop-staging": "shop-prod"}
	m, err := move(r, production(), names, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := m.Answers
	if got := a.Sites["shop-prod/Deployment/web"]; len(a.Sites) != 1 || !slices.Equal(got, []string{"api.example.com"}) {
		t.Error("a name follows, an address waits for you:", a.Sites)
	}
	if len(a.Links) != 2 || a.Links[0].From != "shop-prod/Deployment/web" || a.Links[1].To != "shop-prod/Deployment/web" || len(a.Ways) != 0 {
		t.Errorf("%+v %+v", a.Links, a.Ways)
	}
	if !slices.Equal(m.New, []string{"extra"}) || m.Spaces[1].As != "shop-prod" {
		t.Error(m.New, m.Spaces)
	}
	picked := map[string]bool{stateOf(t, m, "10.1.2.3").ID: true, stateOf(t, m, "shop.test.example.com").ID: true, stateOf(t, m, "anything outside").ID: false, stateOf(t, m, "old.example.com").ID: true}
	if m, err = move(r, production(), names, picked); err != nil {
		t.Fatal(err)
	}
	a = m.Answers
	if len(a.Sites["shop-prod/Deployment/web"]) != 2 || len(a.Outside) != 0 {
		t.Errorf("what you picked counts: %+v", a)
	}
	if len(a.Ways) != 1 || a.Ways[0].Door != gatewayDoor+"shop-prod/main" || a.Ways[0].To != "shop-prod/Deployment/web" {
		t.Errorf("the gateway's namespace has the other name too, and what's missing can't be picked: %+v", a.Ways)
	}
	if r.Answers.Links[0].From != "shop-staging/Deployment/web" || r.Answers.Outside == nil {
		t.Error("the opened setup itself must stay as it was")
	}
	for _, bad := range []map[string]string{{"shop-staging": "nowhere"}, {"shop-staging": "kube-system"}, {"batch": "extra"}, {"unknown": "extra"}} {
		if _, err := move(r, production(), bad, nil); err == nil {
			t.Error("this should be refused:", bad)
		}
	}
}

// Every field of the setup must show up in the comparison, or something could come along unseen.
func TestEveryAnswerMoves(t *testing.T) {
	t.Parallel()
	// Shown together with the places that have to be signed.
	with := map[string]string{"SignKey": "SignedPlaces", "SignGitHub": "SignedPlaces", "SignCert": "SignedPlaces"}
	full := movable().Answers
	full.ScanFirst = ScanFirstOn
	full.Images, full.SignedPlaces, full.SignGitHub = ImagesKnown, []string{"ghcr.io/acme/"}, "acme/shop"
	full.SignFrom, full.Proofs = "refs/heads/main", []string{ProofBuild}
	full.Sandboxes = []string{"gvisor"}
	full.Name = "acme-guard"
	shown := func(c Choices) (s string) {
		for _, x := range c.levels() {
			s += x.title + x.value + "\n"
		}
		for _, o := range c.openings() {
			s += o.id() + "\n"
		}
		return s
	}
	v := reflect.TypeFor[Choices]()
	for i := range v.NumField() {
		c, name := full, v.Field(i).Name
		if with[name] != "" {
			continue
		}
		reflect.ValueOf(&c).Elem().Field(i).SetZero()
		if shown(c) == shown(full) {
			t.Errorf("nobody would see %s of a setup from another cluster", name)
		}
	}
}

func TestMoveWithoutTheTools(t *testing.T) {
	t.Parallel()
	h := production()
	h.keeper, h.mesh, h.scanner, h.lock, h.noTrial = false, false, false, false, errors.New("no Calico")
	m, err := move(movable(), h, nil, map[string]bool{"Running apps": true})
	if err != nil {
		t.Fatal(err)
	}
	if a := m.Answers; a.Runtime != RuntimeOff || a.Mesh != MeshOff || a.Exploited != ExploitedOff || a.Lock != LockOff || a.Trial || a.Network != NetworkApp {
		t.Errorf("%+v", a)
	}
	for _, what := range []string{"Running apps", "Service identity", "Exploited images", "Network rules", "When Kyverno is off"} {
		if i := stateOf(t, m, what); i.State != MoveMissing || i.On || i.Why == "" {
			t.Errorf("%+v", i)
		}
	}
}

func TestAlike(t *testing.T) {
	t.Parallel()
	all := Choices{Links: []Link{{From: "a-test", To: "a-test/Deployment/web", Port: 1}}}.openings()
	apps := map[string]bool{"a-prod/Deployment/web": true, "b/Deployment/web": true, "a-qa/Deployment/other": true}
	for want, here := range map[string][]string{"a-prod": {"a-prod", "a-qa", "b"}, "b": {"a-qa", "b"}, "": {"a-qa"}} {
		if like, _ := alike("a-test", all, here, apps); like != want {
			t.Errorf("%v: %q, want %q", here, like, want)
		}
	}
	if like, _ := alike("test", nil, []string{"prod"}, nil); like != "" {
		t.Error("two names that only say what the cluster is for prove nothing:", like)
	}
}

func TestCompare(t *testing.T) {
	t.Parallel()
	a, b := movable(), movable()
	if l := Compare(a, b); len(l) != 0 || !strings.Contains(CompareText("a", "b", l), "same answers") {
		t.Error(l)
	}
	b.Answers.Strictness, b.Answers.Outside = Progressive, nil
	b.Answers.AuditNamespaces = []string{"batch", "new"}
	s := CompareText("staging", "production", Compare(a, b))
	for _, want := range []string{"Strictness:\n  staging: Block now\n  production: Step by step\n", "Only in staging:\n  - gone only gets", "  - Every app in batch may connect to anything", "Only in production:\n  - new only gets"} {
		if !strings.Contains(s, want) {
			t.Errorf("%q isn't in:\n%s", want, s)
		}
	}
}
