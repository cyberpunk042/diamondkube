package guard

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// labelled is an app with these labels, that every guard can block.
func labelled(ns, name string, selector map[string]string) Workload {
	w := app(nil)
	w.Namespace, w.Name, w.Selector = ns, name, selector
	return w
}

func tracingPlan(t *testing.T, c Choices, seen Seen, ws ...Workload) (*Plan, []*unstructured.Unstructured) {
	t.Helper()
	c.Profile, c.Strictness = Production, AuditOnly
	p, err := BuildPlan(ws, c, Facts{Keeper: tetragon, Seen: seen})
	if err != nil {
		t.Fatal(err)
	}
	return p, slices.DeleteFunc(slices.Clone(p.policies), func(o *unstructured.Unstructured) bool { return keeperOf(o) == nil })
}

// Every node loads the policies of all apps, and can only refuse calls in a few of them.
func TestTetragonSharesPolicies(t *testing.T) {
	t.Parallel()
	var ws []Workload
	for i := range 50 {
		ws = append(ws, labelled("shop", fmt.Sprintf("app%d", i), map[string]string{"app": fmt.Sprintf("app%d", i)}))
	}
	shell := labelled("shop", "script", map[string]string{"app": "script"})
	shell.Pod["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["command"] = []any{"/bin/sh", "/run.sh"}
	helm := labelled("shop", "db", map[string]string{"app.kubernetes.io/name": "db", "app.kubernetes.io/instance": "main"})
	other := labelled("other", "app0", map[string]string{"app": "app0"})
	ws = append(ws, shell, helm, other)
	p, ps := tracingPlan(t, Choices{Runtime: RuntimeBlock}, nil, ws...)
	// In shop, one for programs and one for credentials, for each kind of label. The script's own shell needs two more.
	if len(ps) != 2+2+2+2 {
		t.Fatalf("%d policies", len(ps))
	}
	on := map[string]bool{}
	for _, o := range ps {
		for g, blocks := range tracingGuards(o, ws) {
			if _, twice := on[g]; twice {
				t.Errorf("%s is in two policies", g)
			}
			on[g] = blocks
		}
		if n := len(o.GetName()); n > 63 {
			t.Errorf("%s is long", o.GetName())
		}
	}
	for i, r := range p.Results {
		for _, g := range r.Runtime {
			blocks, there := on[r.Namespace+"/"+guardName(guardByID(g.Guard), ws[i])]
			if !there || blocks != (g.Mode == RuntimeBlock) {
				t.Errorf("%s in %s: %s should be %s, there: %v, blocks: %v", r.Name, r.Namespace, g.Guard, g.Mode, there, blocks)
			}
		}
	}
	if g := on["shop/"+guardName(guardByID("no-shell"), shell)]; g {
		t.Error("it would stop an app that starts with a shell")
	}

	// The same apps in another order give the same policies, and a new app keeps their names.
	slices.Reverse(ws)
	if _, again := tracingPlan(t, Choices{Runtime: RuntimeBlock}, nil, ws...); !same(objects(ps), objects(again)) {
		t.Error("the order of the apps matters")
	}
	_, more := tracingPlan(t, Choices{Runtime: RuntimeBlock}, nil, append(ws, labelled("shop", "new", map[string]string{"app": "new"}))...)
	if len(more) != len(ps) || slices.ContainsFunc(more, func(o *unstructured.Unstructured) bool {
		return !slices.ContainsFunc(ps, func(x *unstructured.Unstructured) bool { return key(x) == key(o) })
	}) {
		t.Error("a new app changed the names of the policies")
	}
}

func objects(ps []*unstructured.Unstructured) (out []any) {
	for _, o := range ps {
		out = append(out, o.Object)
	}
	return out
}

func TestTetragonKnowsItsLimit(t *testing.T) {
	t.Parallel()
	var ws []Workload
	for i := range maxRefusing + 3 {
		ws = append(ws, labelled(fmt.Sprintf("team%02d", i), "web", map[string]string{"app": "web"}))
	}
	p, ps := tracingPlan(t, Choices{Runtime: RuntimeBlock}, nil, ws...)
	refusing, watched := 0, 0
	for _, o := range ps {
		if strings.Contains(fmt.Sprint(o.Object["spec"]), refuseCall) {
			refusing++
		}
	}
	for _, r := range p.Results {
		if g := r.Runtime[0]; g.Mode == RuntimeWatch && strings.Contains(g.Why, "The kernel") {
			watched++
		}
		if r.Runtime[1].Mode != RuntimeBlock {
			t.Errorf("%s: programs have no such limit: %+v", r.Namespace, r.Runtime[1])
		}
	}
	if refusing != maxRefusing || watched != 3 {
		t.Errorf("%d policies refuse calls, and %d apps are only watched", refusing, watched)
	}
}

// Nothing in a policy that only watches may be able to stop anything.
func TestTetragonOnlyWatches(t *testing.T) {
	t.Parallel()
	_, ps := tracingPlan(t, Choices{Runtime: RuntimeWatch}, nil, labelled("shop", "web", map[string]string{"app": "web"}))
	if len(ps) != 2 {
		t.Fatalf("%d policies", len(ps))
	}
	for _, o := range ps {
		if s := fmt.Sprint(o.Object); strings.Contains(s, stopProgram) || strings.Contains(s, refuseCall) {
			t.Errorf("it can stop something: %s", s)
		}
	}
}

// These lines are what Tetragon 1.8.0 wrote, shortened.
const tetragonLog = `{"process_exec":{"process":{"binary":"/bin/sh"}}, "time":"2026-12-29T20:57:40Z"}
{"process_kprobe":{"process":{"binary":"/usr/bin/head", "pod":{"namespace":"shop", "name":"web-6cd4bccf7c-7vx5b", "workload":"web", "workload_kind":"Deployment"}}, "function_name":"security_file_open", "args":[{"file_arg":{"path":"/run/secrets/kubernetes.io/serviceaccount/..2026_12_29/token", "permission":"-rw-r--r--"}}], "action":"KPROBE_ACTION_OVERRIDE", "policy_name":"diamondkube-credentials-block-1", "return_action":"KPROBE_ACTION_POST"}, "node_name":"one", "time":"2026-12-29T20:57:41.376309499Z"}
{"process_kprobe":{"process":{"binary":"/usr/local/bin/python", "pod":{"namespace":"shop", "name":"web-6cd4bccf7c-7vx5b", "workload":"web", "workload_kind":"Deployment"}}, "function_name":"security_bprm_check", "args":[{"linux_binprm_arg":{"path":"/usr/bin/dash", "permission":"-rwxr-xr-x"}}], "action":"KPROBE_ACTION_SIGKILL", "policy_name":"diamondkube-programs-block-1"}, "time":"2026-12-29T20:57:42Z"}
{"process_kprobe":{"process":{"binary":"/bin/server", "pod":{"namespace":"shop", "name":"db-0", "workload":"db", "workload_kind":"StatefulSet"}}, "function_name":"security_bprm_check", "args":[{"linux_binprm_arg":{"path":"/tmp/tool"}}], "action":"KPROBE_ACTION_POST", "policy_name":"diamondkube-programs-watch-1"}, "time":"2026-12-29T20:57:43Z"}
{"process_kprobe":{"process":{"binary":"/bin/server", "pod":{"namespace":"shop", "name":"db-0"}}, "function_name":"security_bprm_check", "args":[{"linux_binprm_arg":{"path":"/tmp/diamondkube-test"}}], "action":"KPROBE_ACTION_SIGKILL", "policy_name":"somebody-elses"}, "time":"2026-12-29T20:57:44Z"}
{"process_kprobe":{"process":{"binary":"/usr/local/sbin/runc", "flags":"execve"}, "function_name":"security_bprm_check", "args":[{"linux_binprm_arg":{"path":"/usr/bin/dash"}}], "data":[{"string_arg":"cri-containerd-4004e44cc003c7f93b5d5f941eacb188143a576653ea1bdd61fc730e35cdc951.scope"}], "action":"KPROBE_ACTION_SIGKILL", "policy_name":"diamondkube-programs-block-1"}, "time":"2026-12-29T20:57:45Z"}
{"process_kprobe":{"process":{"binary":"/usr/local/sbin/runc"}, "function_name":"security_bprm_check", "args":[{"linux_binprm_arg":{"path":"/usr/bin/dash"}}], "data":[{"string_arg":""}], "action":"KPROBE_ACTION_SIGKILL", "policy_name":"diamondkube-programs-block-1"}, "time":"2026-12-29T20:57:46Z"}
{"cut off`

func TestReadsTetragonsEvents(t *testing.T) {
	t.Parallel()
	l, err := readTetragon([]byte(tetragonLog), func(id string) Workload {
		if id == "4004e44cc003c7f93b5d5f941eacb188143a576653ea1bdd61fc730e35cdc951" {
			return Workload{Namespace: "pay", Kind: "Deployment", Name: "api"}
		}
		return Workload{}
	}, policyPrefix)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range l {
		got = append(got, strings.Join([]string{a.by, a.NamespaceName, a.PolicyName, a.Action, a.ProcessName}, " "))
	}
	want := []string{
		"Tetragon shop diamondkube-no-credentials-deployment-web Block /usr/bin/head",
		"Tetragon shop diamondkube-no-shell-deployment-web Block /usr/bin/dash",
		"Tetragon shop diamondkube-no-dropped-tools-statefulset-db Audit /tmp/tool",
		"Tetragon pay diamondkube-no-shell-deployment-api Block /usr/bin/dash", // came in through kubectl exec
	}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	if g, app := guardOf(l[1].PolicyName); g == nil || g.ID != "no-shell" || app != "web" {
		t.Errorf("the watcher wouldn't recognise it: %v %s", g, app)
	}
}

func TestTetragonWritesItsLog(t *testing.T) {
	t.Parallel()
	const kprobe = `{"event_set":["PROCESS_KPROBE"]}`
	for _, x := range []struct {
		allow, deny, file string
		want              bool
	}{
		{kprobe, `{"health_check":true}`, "tetragon.log", true},
		{"", "", "tetragon.log", true},
		{kprobe, `{"health_check":true}`, "", false},
		{`{"event_set":["PROCESS_EXEC"]}`, "", "tetragon.log", false},
		{"", "{\"health_check\":true}\n{\"namespace\":[\"\", \"cilium\", \"kube-system\"]}", "tetragon.log", false}, // the chart's own settings
	} {
		if got := exportsOurs(map[string]string{"export-allowlist": x.allow, "export-denylist": x.deny, "export-filename": x.file}); got != x.want {
			t.Errorf("%+v: %v", x, got)
		}
	}
}

// The cluster takes a policy that Tetragon can't load. That must never look like protection.
func TestTetragonSaysWhatItLoaded(t *testing.T) {
	t.Parallel()
	policy := func(name string) *unstructured.Unstructured {
		o := &unstructured.Unstructured{Object: map[string]any{}}
		o.SetNamespace("shop")
		o.SetName(name)
		o.SetCreationTimestamp(metav1.NewTime(time.Date(2026, 12, 29, 21, 0, 0, 0, time.UTC)))
		return o
	}
	ps := []*unstructured.Unstructured{policy("good"), policy("bad"), policy("slow"), policy("unknown")}
	wrong, waiting, err := loadedPolicies([]byte(`{"policies":[{"name":"good","namespace":"shop","state":"TP_STATE_ENABLED"},
		{"name":"bad","namespace":"elsewhere","state":"TP_STATE_ENABLED"},{"name":"bad","namespace":"shop","state":"TP_STATE_LOAD_ERROR","error":"argument list too long"},
		{"name":"slow","namespace":"shop","state":"TP_STATE_LOADING"}]}`), ps)
	if err != nil || len(wrong) != 1 || !strings.HasPrefix(wrong[0], "shop/bad: argument") || !slices.Equal(waiting, []string{"shop/slow", "shop/unknown"}) {
		t.Errorf("wrong %q, waiting %q, %v", wrong, waiting, err)
	}
	if tetragonHelp(wrong[0]) == "" {
		t.Error("nobody understands that error")
	}

	line := func(at, name string) string {
		return at + ` level=error msg="` + tetragonFailed + `" name=` + name + ` namespace=shop error="can't load it"` + "\n"
	}
	log := line("2026-12-29T20:59:00Z", "good") + "2026-12-29T21:00:01Z level=info msg=fine\n" + line("2026-12-29T21:00:02.5Z", "bad")
	if got := failedPolicies([]byte(log), ps); !slices.Equal(got, []string{"shop/bad: can't load it"}) {
		t.Errorf("from the log: %q", got) // good was mended since that line
	}
}

func TestCheckComparesTetragonsApps(t *testing.T) {
	t.Parallel()
	web, db := labelled("shop", "web", map[string]string{"app": "web"}), labelled("shop", "db", map[string]string{"app": "db"})
	c := Choices{Runtime: RuntimeBlock}
	_, ps := tracingPlan(t, c, nil, web)
	saved := map[string]*unstructured.Unstructured{}
	for _, o := range ps {
		saved[key(o)] = o
	}
	look := func(ws []Workload, seen Seen) string {
		p, _ := tracingPlan(t, c, seen, ws...)
		v := &Review{}
		reviewApps(v, p, ws, saved, saved, map[string]bool{})
		var out []string
		for _, n := range v.Notices {
			if !strings.Contains(n.Title, "another rule") { // this test saved only some
				out = append(out, n.Title)
			}
		}
		return strings.Join(out, "; ")
	}
	if got := look([]Workload{web}, nil); got != "" {
		t.Errorf("nothing changed: %s", got)
	}
	if got := look([]Workload{web, db}, nil); got != "db in shop isn't limited while it runs" {
		t.Errorf("a new app: %s", got)
	}
	if got := look([]Workload{web}, Seen{"shop/" + guardName(guardByID("no-shell"), web): "It did."}); got != "web in shop may need something you block" {
		t.Errorf("it used a shell: %s", got)
	}
	title, there := describer([]Workload{web})(ps[0])
	if !there || !strings.HasPrefix(title, "web in shop: ") {
		t.Errorf("%s, %v", title, there)
	}
	if _, there := describer([]Workload{db})(ps[0]); there {
		t.Error("the app is gone")
	}
}
