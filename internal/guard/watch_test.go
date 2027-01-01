package guard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"
	"sigs.k8s.io/yaml"

	mail "github.com/cyberpunk042/diamondkube/internal/alert"
)

func emptyNotes() *Notes {
	n := &Notes{}
	n.fill()
	return n
}

func gone(names ...string) *Review {
	v := &Review{Checked: 5}
	for _, n := range names {
		o := &unstructured.Unstructured{Object: map[string]any{"kind": "NetworkPolicy"}}
		o.SetName(n)
		v.Notices = append(v.Notices, Notice{Level: Broken, Title: "Closed by default", Detail: "The policy " + n + " is missing.", policy: o})
	}
	v.quick = len(v.Notices)
	return v
}

func titles(n *Notes) (out []string) {
	for _, m := range n.Waiting {
		out = append(out, m.Title)
	}
	n.Waiting = nil
	return out
}

func want(t *testing.T, n *Notes, w ...string) {
	t.Helper()
	if got := titles(n); strings.Join(got, "|") != strings.Join(w, "|") {
		t.Errorf("got %q, want %q", got, w)
	}
}

func TestOneMessagePerProblem(t *testing.T) {
	t.Parallel()
	n, now := emptyNotes(), time.Now()
	tick := func(v *Review) { now = now.Add(time.Minute); n.learn(now, "prod", v) }
	tick(gone())
	want(t, n)
	for range 100 {
		tick(gone("a"))
	}
	want(t, n, "1 protection stopped working on prod")
	tick(gone("a", "b", "c")) // two more, in one message
	if m := n.Waiting[0]; len(m.Items) != 2 || !strings.Contains(m.Next, "-restore") {
		t.Errorf("%+v", m)
	}
	want(t, n, "2 protections stopped working on prod")
	tick(gone())
	want(t, n, "Working again on prod")
	tick(gone("a"))
	want(t, n, "1 protection stopped working on prod")
	tick(gone())
	want(t, n, "Working again on prod")
	tick(gone("a"))
	if !strings.Contains(n.Waiting[0].Next, "keeps coming back") {
		t.Error(n.Waiting[0].Next)
	}
	want(t, n, "1 protection stopped working on prod")
	for range 20 { // something that flaps must not keep people awake
		tick(gone())
		titles(n)
		tick(gone("a"))
		want(t, n)
	}
	tick(gone())
	now = now.Add(25 * time.Hour)
	tick(gone())
	titles(n)
	tick(gone("a"))
	want(t, n, "1 protection stopped working on prod")
}

func TestQuickCheckForgetsNothing(t *testing.T) {
	t.Parallel()
	n, now := emptyNotes(), time.Now()
	v := gone()
	v.full = true
	v.add(Broken, "Only the full check sees this", "x")
	v.add(Warning, "A new app isn't covered", "x")
	v.add(Tip, "Tip", "x")
	n.learn(now, "prod", v)
	want(t, n, "1 protection stopped working on prod")
	n.learn(now.Add(time.Minute), "prod", gone())
	want(t, n)
	if n.Tips != 1 {
		t.Error("the quick check doesn't look for tips")
	}
	v = gone()
	v.full = true
	n.learn(now.Add(2*time.Minute), "prod", v)
	want(t, n, "Working again on prod")
}

func TestFailedChecks(t *testing.T) {
	t.Parallel()
	n, now := emptyNotes(), time.Now()
	n.failed(now, "prod", errors.New("no answer"))
	n.failed(now, "prod", errors.New("no answer"))
	n.learn(now, "prod", gone())
	want(t, n)
	for range 10 {
		n.failed(now, "prod", errors.New("no answer"))
	}
	want(t, n, "DiamondKube can't check prod")
	n.summarize(now, "prod", false)
	want(t, n, "Unknown: prod can't be checked right now")
	n.learn(now, "prod", gone())
	want(t, n, "DiamondKube can check prod again")
}

func TestAttacks(t *testing.T) {
	t.Parallel()
	n, now := emptyNotes(), time.Now()
	hit := func(action, guard, ns string) alert {
		return alert{NamespaceName: ns, PolicyName: "diamondkube-" + guard + "-deployment-checkout-api", Action: action, ProcessName: "/bin/busybox", Resource: "/bin/sh -c password=hush"}
	}
	real := func(alert) bool { return false }
	ours := func(alert) bool { return true }
	n.attacked(now, "prod", []alert{hit("Block", "no-shell", "payments")}, ours)
	want(t, n) // our own test wakes nobody
	var many []alert
	for range 1000 {
		many = append(many, hit("Block", "no-shell", "payments"))
	}
	n.attacked(now, "prod", many, real) // and doesn't hide a real attack
	n.attacked(now, "prod", many, real)
	n.attacked(now, "prod", []alert{hit("Audit", "no-shell", "batch"), hit("Allow", "no-shell", "x"), {PolicyName: "other", Action: "Block"}}, real)
	if len(n.Waiting) != 1 || len(n.Waiting[0].Items) != 1 || n.Waiting[0].Items[0].Title != "checkout-api in payments: open a shell" {
		t.Fatalf("%+v", n.Waiting)
	}
	want(t, n, "Blocked on prod: 1 attempt")
	n.summarize(now, "prod", false)
	text := n.Waiting[0].Text()
	for _, s := range []string{"stopped it 2000 times", "only watches this, and saw it 1 time.", "During DiamondKube's own test."} {
		if !strings.Contains(text, s) {
			t.Errorf("%q isn't in %s", s, text)
		}
	}
	if strings.Contains(text, "hush") {
		t.Error("a command line can hold a password")
	}
	n.Waiting = nil
	n.summarize(now, "prod", false)
	if text := n.Waiting[0].Text(); strings.Contains(text, "checkout-api") {
		t.Error("the same attacks again: " + text)
	}
	n.Waiting = nil
	n.attacked(now.Add(23*time.Hour), "prod", many[:1], real)
	want(t, n)
	n.attacked(now.Add(48*time.Hour), "prod", many[:1], real)
	want(t, n, "Blocked on prod: 1 attempt")
	for i := range 2 * maxAttacks {
		n.attacked(now, "prod", []alert{hit("Block", "no-shell", fmt.Sprint(i))}, real)
	}
	if len(n.Attacks) != maxAttacks || len(n.Waiting) != maxWaiting {
		t.Errorf("an attacker can fill the notes: %d %d", len(n.Attacks), len(n.Waiting))
	}
}

func TestOldAttacksAreNoNews(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 29, 0, 54, 49, 0, time.UTC)
	got := after([]alert{{ProcessName: "old", UpdatedTime: "2026-12-29T00:54:40.5Z"}, {ProcessName: "new", UpdatedTime: "2026-12-29T00:54:49.7Z"}, {ProcessName: "no time"}}, start)
	if len(got) != 2 || got[0].ProcessName != "new" || got[1].ProcessName != "no time" {
		t.Errorf("%+v", got)
	}
}

func TestDue(t *testing.T) {
	t.Parallel()
	paris, err := time.LoadLocation("Europe/Paris")
	if err != nil {
		t.Fatal(err)
	}
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, paris) }
	for _, x := range []struct {
		now, last time.Time
		want      bool
	}{
		{at(10, 7, 59), at(9, 8, 0), false}, {at(10, 8, 0), at(9, 8, 0), true}, {at(10, 8, 1), at(10, 8, 0), false},
		{at(10, 7, 0), at(8, 9, 0), true}, {at(10, 12, 0), at(10, 11, 0), false},
	} {
		if got := due(x.now, x.last, 8*time.Hour); got != x.want {
			t.Errorf("%s after %s: %t", x.now, x.last, got)
		}
	}
	// Clocks go forward on this day. 02:30 doesn't exist, and must still come once.
	spring := time.Date(2026, 3, 29, 12, 0, 0, 0, paris)
	if !due(spring, spring.Add(-24*time.Hour), 150*time.Minute) || due(spring.Add(time.Hour), spring, 150*time.Minute) {
		t.Error("the summary must come once on the day that the clocks change")
	}
}

type fake struct {
	name string
	err  error
	got  []string
}

func (f *fake) Name() string { return f.name }
func (f *fake) Send(_ context.Context, m mail.Message) error {
	if f.err == nil {
		f.got = append(f.got, m.ID)
	}
	return f.err
}

func TestDeliver(t *testing.T) {
	t.Parallel()
	good, bad := &fake{name: "Slack"}, &fake{name: "Email", err: errors.New("down")}
	at := filepath.Join(t.TempDir(), "notes.json")
	start := func() *Watcher {
		w := &Watcher{Name: "prod", Keep: NotesFile(at), Tell: []mail.Sender{good, bad}, Log: func(string) {}, waits: map[string]*wait{}}
		if err := w.open(t.Context()); err != nil {
			t.Fatal(err)
		}
		return w
	}
	w := start()
	w.notes.say(time.Now(), "One", nil, "")
	w.deliver(t.Context())
	w.deliver(t.Context())
	if len(good.got) != 1 || len(w.notes.Waiting) != 1 {
		t.Fatalf("%v %v", good.got, w.notes.Waiting)
	}
	w = start() // a restart must not repeat it, or forget the other
	bad.err = nil
	w.deliver(t.Context())
	if len(good.got) != 1 || len(bad.got) != 1 || bad.got[0] != good.got[0] || len(w.notes.Waiting) != 0 {
		t.Errorf("%v %v %v", good.got, bad.got, w.notes.Waiting)
	}
	bad.err = &mail.Problem{What: "no", Useless: true}
	w.notes.say(time.Now(), "Two", nil, "")
	w.deliver(t.Context())
	if len(w.notes.Waiting) != 0 {
		t.Error("a message that's refused for good must not block the next ones")
	}
	if err := os.WriteFile(at, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.open(t.Context()); err == nil {
		t.Error("damaged notes were accepted")
	}
}

func TestWatcherMetrics(t *testing.T) {
	t.Parallel()
	w := &Watcher{notes: emptyNotes()}
	get := func(p string) (int, string) {
		r := httptest.NewRecorder()
		w.ServeHTTP(r, httptest.NewRequest("GET", p, nil))
		return r.Code, r.Body.String()
	}
	if c, _ := get("/metrics"); c != 503 {
		t.Error(c)
	}
	if c, _ := get("/healthz"); c != 200 {
		t.Error("it's only starting")
	}
	w.notes.learn(time.Unix(100, 0), "prod", gone("a"))
	w.notes.attacked(time.Unix(50, 0), "prod", []alert{{NamespaceName: "pay\"ments", PolicyName: "diamondkube-no-shell-deployment-x", Action: "Block"}}, func(alert) bool { return false })
	w.measure()
	_, s := get("/metrics")
	for _, x := range []string{"\ndiamondkube_last_check_timestamp_seconds 100\n", `diamondkube_problems{level="broken"} 1`, `{app="x in pay\"ments",attack="Open a shell",stopped="true"} 50`} {
		if !strings.Contains(s, x) {
			t.Errorf("%q isn't in %s", x, s)
		}
	}
	w.turned.Store(time.Now().Add(-time.Hour).Unix())
	if c, _ := get("/healthz"); c != 500 {
		t.Error("it's stuck")
	}
}

// The watcher has the rights that the README explains, and no more.
func TestWatcherManifest(t *testing.T) {
	t.Parallel()
	parts, err := watcherParts("example.org/x@sha256:1", "prod --test", WatcherWish{Daily: "08:00", Zone: "Europe/Paris"})
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile("../../docs/check-access.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var documented any
	for d := range strings.SplitSeq(string(b), "\n---\n") {
		var o map[string]any
		if err := yaml.Unmarshal([]byte(d), &o); err != nil {
			t.Fatal(err)
		}
		if o["kind"] == "ClusterRole" {
			documented = o["rules"]
		}
	}
	for _, o := range parts {
		if _, ok := watcherKinds[o.GetKind()]; !ok || o.GetLabels()[managedByLabel] != managedBy {
			t.Error(o.GetKind(), o.GetLabels())
		}
		switch o.GetKind() {
		case "ClusterRole":
			x, _ := json.Marshal(o.Object["rules"])
			y, _ := json.Marshal(documented)
			if string(x) != string(y) {
				t.Error("the watcher's rights differ from docs/check-access.yaml")
			}
		case "Deployment":
			pod, _, _ := unstructured.NestedMap(o.Object, "spec", "template")
			for _, f := range findings(t, pod) {
				t.Error("the watcher breaks our own rule: " + f)
			}
		}
	}
}

func findings(t *testing.T, pod map[string]any) (out []string) {
	t.Helper()
	ws := []Workload{{Namespace: WatcherSpace, Kind: "Deployment", Name: "w", Pod: pod}}
	p, err := BuildPlan(ws, Choices{Profile: Production, Strictness: Enforce}, Facts{})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range p.Results {
		for _, f := range r.Findings {
			out = append(out, f.Rule+" "+f.Detail)
		}
	}
	return out
}

func TestKnownPlacesLetTheWatcherIn(t *testing.T) {
	t.Parallel()
	content := "@sha256:" + strings.Repeat("a", 64)
	exact := watcherImage + ":4f85f3b47f25" + content
	for image, ok := range map[string]bool{exact: true, watcherImage + ":v0.1.0" + content: true, watcherImage + ":v0.2.0-rc.1" + content: true,
		watcherImage + ":4f85f3b47f25": false, watcherImage + ":v0.1.0": false, watcherImage + ":latest" + content: false, "ghcr.io/cyberpunk042/other@sha256:" + strings.Repeat("a", 64): false, "evil.example/" + exact: false} {
		why := knownImages(Choices{}, ImageFacts{}).check(map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "a", "image": image}}}})
		if (why == "") != ok {
			t.Errorf("%s: %q", image, why)
		}
	}
}

func TestPick(t *testing.T) {
	t.Parallel()
	spaces := map[string]map[string]string{WatcherSpace: {"kubernetes.io/metadata.name": WatcherSpace}, "mon": {"team": "ops"}}
	any := &metav1.LabelSelector{}
	for _, x := range []struct {
		name       string
		sel, space *metav1.LabelSelector
		ns         string
	}{
		{"all", any, any, WatcherSpace},
		{"none", nil, any, ""},
		{"a label", &metav1.LabelSelector{MatchLabels: map[string]string{"release": "kps"}}, any, WatcherSpace},
		{"only its own namespace", any, nil, "mon"},
		{"namespaces with a label", any, &metav1.LabelSelector{MatchLabels: map[string]string{"team": "ops"}}, "mon"},
		{"no namespace we can use", any, &metav1.LabelSelector{MatchLabels: map[string]string{"team": "web"}}, ""},
		{"one of", &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "a", Operator: "In", Values: []string{"1", "2"}}, {Key: "b", Operator: "Exists"}}}, any, WatcherSpace},
		{"not ours", &metav1.LabelSelector{MatchLabels: map[string]string{managedByLabel: "Helm"}}, any, ""},
	} {
		if p, ok := pick(x.sel, x.space, "mon", spaces); ok != (x.ns != "") || ok && p.namespace != x.ns {
			t.Errorf("%s: %+v %t", x.name, p, ok)
		}
	}
}

func TestImageTag(t *testing.T) {
	t.Parallel()
	const c = "4f85f3b47f25c03269f84af775641f3bb25bf47c"
	set := func(kv ...string) *debug.BuildInfo {
		i := &debug.BuildInfo{}
		for k := 0; k < len(kv); k += 2 {
			i.Settings = append(i.Settings, debug.BuildSetting{Key: kv[k], Value: kv[k+1]})
		}
		return i
	}
	pseudo := &debug.BuildInfo{}
	pseudo.Main.Version = "v0.0.0-20261228120000-4f85f3b47f25"
	installed := func(version string) *debug.BuildInfo {
		i := &debug.BuildInfo{}
		i.Main.Version = version
		return i
	}
	for _, x := range []struct {
		from *debug.BuildInfo
		want string
	}{
		{set("vcs.revision", c), c[:12]}, {set("vcs.revision", c, "vcs.modified", "true"), ""}, {nil, ""}, {pseudo, c[:12]},
		{installed("v0.1.0"), "v0.1.0"}, {installed("v0.2.0-rc.1"), "v0.2.0-rc.1"}, {installed("v0.1.1-0.20261230120000-4f85f3b47f25"), c[:12]},
		{installed("(devel)"), ""}, {installed("v0.1.0+dirty"), ""},
	} {
		if got := imageTag(x.from); got != x.want {
			t.Errorf("%q, want %q", got, x.want)
		} else if image := watcherImage + ":" + got + "@sha256:" + strings.Repeat("a", 64); got != "" && !regexp.MustCompile("^"+watcherPattern+"$").MatchString(image) {
			t.Errorf("our own rule would refuse %s", image)
		}
	}
}

func TestPauseWatcherAndRenew(t *testing.T) {
	t.Parallel()
	setup := func(data map[string]string) *corev1.ConfigMap {
		return &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: WatcherSetup, Namespace: WatcherSpace},
			Data:       data,
		}
	}
	readPause := func(t *testing.T, kube *kubefake.Clientset) time.Time {
		t.Helper()
		cm, err := kube.CoreV1().ConfigMaps(WatcherSpace).Get(t.Context(), WatcherSetup, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		got, err := time.Parse(time.RFC3339, cm.Data[changingKey])
		if err != nil {
			t.Fatalf("pause timestamp %q: %v", cm.Data[changingKey], err)
		}
		return got
	}

	t.Run("pause renew and end", func(t *testing.T) {
		kube := kubefake.NewClientset(setup(map[string]string{setupKey: "version: 1\n"}))
		c := &Cluster{kube: kube}
		before, end, err := c.PauseWatcher(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if string(before) != "version: 1\n" {
			t.Fatalf("before = %q", string(before))
		}
		first := readPause(t, kube)
		if wait := time.Until(first); wait < watcherPauseDuration-time.Minute || wait > watcherPauseDuration+time.Minute {
			t.Fatalf("initial pause = %v, want ~%v", wait, watcherPauseDuration)
		}

		// Simulate an apply that ran long enough that the pause is nearly gone or just expired.
		for _, offset := range []time.Duration{time.Minute, -30 * time.Second} {
			cm, err := kube.CoreV1().ConfigMaps(WatcherSpace).Get(t.Context(), WatcherSetup, metav1.GetOptions{})
			if err != nil {
				t.Fatal(err)
			}
			cm.Data[changingKey] = soon(offset)
			if _, err := kube.CoreV1().ConfigMaps(WatcherSpace).Update(t.Context(), cm, metav1.UpdateOptions{}); err != nil {
				t.Fatal(err)
			}
			if err := c.renewWatcherPause(t.Context()); err != nil {
				t.Fatalf("renew with offset %v: %v", offset, err)
			}
			renewed := readPause(t, kube)
			if wait := time.Until(renewed); wait < watcherPauseDuration-time.Minute || wait > watcherPauseDuration+time.Minute {
				t.Fatalf("renewed pause with offset %v = %v, want ~%v", offset, wait, watcherPauseDuration)
			}
		}

		if err := end(nil); err != nil {
			t.Fatal(err)
		}
		cm, err := kube.CoreV1().ConfigMaps(WatcherSpace).Get(t.Context(), WatcherSetup, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if cm.Data[changingKey] != "" {
			t.Fatalf("end did not clear pause: %q", cm.Data[changingKey])
		}
	})

	t.Run("no-op when absent unpaused malformed or stale", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			cm   *corev1.ConfigMap
		}{
			{name: "no watcher"},
			{name: "not paused", cm: setup(map[string]string{setupKey: "version: 1\n"})},
			{name: "malformed", cm: setup(map[string]string{changingKey: "not-a-time"})},
			{name: "stale", cm: setup(map[string]string{changingKey: soon(-2 * time.Hour)})},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var objs []runtime.Object
				if tc.cm != nil {
					objs = append(objs, tc.cm)
				}
				kube := kubefake.NewClientset(objs...)
				if err := (&Cluster{kube: kube}).renewWatcherPause(t.Context()); err != nil {
					t.Fatal(err)
				}
				for _, a := range kube.Actions() {
					if a.GetVerb() == "patch" {
						t.Fatalf("unexpected patch: %v", a)
					}
				}
			})
		}
	})

	t.Run("patch failure is returned", func(t *testing.T) {
		kube := kubefake.NewClientset(setup(map[string]string{changingKey: soon(time.Minute)}))
		want := errors.New("patch denied")
		kube.PrependReactor("patch", "configmaps", func(clienttesting.Action) (bool, runtime.Object, error) {
			return true, nil, want
		})
		if err := (&Cluster{kube: kube}).renewWatcherPause(t.Context()); !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	})
}
