package guard

import (
	"slices"
	"strings"
	"testing"
	"time"

	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/cyberpunk042/diamondkube/internal/traffic"
)

func shopApp(kind, name string, ports ...int32) Workload {
	var l []any
	for _, p := range ports {
		l = append(l, map[string]any{"containerPort": int64(p)})
	}
	return Workload{Namespace: "shop", Kind: kind, Name: name, Selector: map[string]string{"app": name}, Labels: map[string]string{"app": name},
		Pod: map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "c", "image": "example.com/" + name + ":1", "ports": l}}}}}
}

func TestLearned(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ws := []Workload{shopApp("Deployment", "web"), shopApp("Deployment", "api", 8080), shopApp("Deployment", "ledger", 7070, 7071), shopApp("Deployment", "quiet"),
		shopApp("CronJob", "nightly"), shopApp("CronJob", "yearly"), shopApp("Deployment", "traefik")}
	ws[6].Pod["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["image"] = "docker.io/library/traefik:v3"
	n := newNetwork()
	n.services["shop/api"] = corev1.Service{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "api"},
		Spec: corev1.ServiceSpec{ClusterIPs: []string{"10.43.0.9"}, Selector: map[string]string{"app": "api"}, Ports: []corev1.ServicePort{{Port: 80, TargetPort: intstr.FromInt32(8080)}}}}
	n.callers["shop/api"] = map[string]string{"shop/Deployment/web": "web mentions it.", "shop/Deployment/quiet": "quiet mentions it.", "shop/CronJob/yearly": "yearly mentions it."}
	pods := []corev1.Pod{{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: "api-1", Labels: map[string]string{"app": "api"}}}}

	r, _ := traffic.NewRecorder("Cilium", nil)
	for i := range 73 {
		r.Tell(traffic.Report{From: start, Upto: start.Add(time.Duration(i) * time.Minute)})
	}
	app := func(s string) traffic.Side {
		return traffic.Side{Namespace: "shop", Labels: map[string]string{"app": s, "version": "2"}}
	}
	out := func(ip string, names ...string) traffic.Side {
		return traffic.Side{Place: traffic.Outside, Address: ip, Names: names}
	}
	at := func(min int, from, to traffic.Side, port int32, refused bool) {
		r.Tell(traffic.Report{Flow: &traffic.Flow{At: start.Add(time.Duration(min) * time.Minute), From: from, To: to, Port: port, Refused: refused}})
	}
	at(1, app("web"), app("api"), 8080, false)     // in the settings
	at(1, app("web"), app("ledger"), 7070, true)   // refused first
	at(2, app("web"), app("ledger"), 7070, false)  // and then opened
	at(2, app("ledger"), app("web"), 9000, false)  // worked first
	at(3, app("ledger"), app("web"), 9000, true)   // and then refused
	at(3, app("api"), app("ledger"), 15008, false) // in the mesh
	at(3, app("nightly"), app("api"), 15008, false)
	at(3, app("traefik"), app("web"), 80, false) // a tool that may
	at(3, app("web"), out("192.0.2.7", "pay.example.com"), 443, false)
	at(3, app("web"), out("2001:db8::1", "db.example.com"), 5432, true)
	at(3, app("web"), out("10.43.0.9"), 80, false)                                                                                   // a service's own address
	at(3, traffic.Side{Namespace: "shop", Labels: map[string]string{"app": "gone"}}, app("api"), 8080, false)                        // not there any more
	at(3, app("web"), traffic.Side{Namespace: "kube-system", Labels: map[string]string{"k8s-app": "kube-dns"}}, 53, false)           // everyone may
	at(3, app("web"), traffic.Side{Namespace: "kube-system", Kind: "Deployment", Name: "metrics", Labels: app("x").Labels}, 1, true) // no rule of ours
	r.Tell(traffic.Report{Flow: &traffic.Flow{At: start, From: app("web"), To: app("ledger"), Port: 514, UDP: true}})
	at(3, app("api"), out("10.42.0.148"), 60316, true) // a pod that's gone
	notes, _ := r.Bytes()
	b, err := traffic.Read(notes)
	if err != nil {
		t.Fatal(err)
	}

	crons, jobs := []batchv1.CronJob{}, []batchv1.Job{}
	for _, name := range []string{"nightly", "yearly"} {
		crons = append(crons, batchv1.CronJob{ObjectMeta: metav1.ObjectMeta{Namespace: "shop", Name: name, UID: "id-" + "x"}, Spec: batchv1.CronJobSpec{Schedule: "0 0 1 1 *"}})
	}
	crons[0].UID, crons[1].UID = "nightly", "yearly"
	yes := true
	for i, from := range []int{10, 200} { // the second ran while nobody listened
		s, e := metav1.NewTime(start.Add(time.Duration(from)*time.Minute)), metav1.NewTime(start.Add(time.Duration(from+5)*time.Minute))
		jobs = append(jobs, batchv1.Job{ObjectMeta: metav1.ObjectMeta{OwnerReferences: []metav1.OwnerReference{{UID: crons[i].UID, Controller: &yes}}}, Status: batchv1.JobStatus{StartTime: &s, CompletionTime: &e}})
	}
	l := &Learned{}
	l.compare(b, n, ws, pods, crons, jobs, podRanges([]corev1.Node{{Spec: corev1.NodeSpec{PodCIDRs: []string{"10.42.0.0/24", "nonsense"}}}}))

	var got []string
	for _, x := range l.Links {
		s := x.words()
		if x.Refused {
			s += " refused"
		}
		got = append(got, s)
	}
	want := []string{"nightly in shop to api in shop, port 8080", "api in shop to ledger in shop, port 0", "ledger in shop to web in shop, port 9000 refused", "web in shop to ledger in shop, port 7070"}
	if slices.Sort(got); !slices.Equal(got, slices.Sorted(slices.Values(want))) {
		t.Errorf("got %q", got)
	}
	if i := slices.IndexFunc(l.Links, func(x SeenLink) bool { return x.Port == 0 }); i < 0 || !slices.Equal(l.Links[i].Ports, []int32{7070, 7071}) {
		t.Errorf("the mesh hides the port, so it should offer the two that the app names: %+v", l.Links)
	}
	if l.Known != 2 {
		t.Errorf("it knows %d connections", l.Known)
	}
	if len(l.Places) != 2 || l.Places[0].Site != "192.0.2.7:443" || l.Places[0].Names[0] != "pay.example.com" || l.Places[1].Site != "[2001:db8::1]:5432" || l.Places[1].Names[0] != "db.example.com:5432" || !l.Places[1].Refused {
		t.Errorf("got %+v", l.Places)
	}
	if len(l.NotRun) != 1 || l.NotRun[0].App != "shop/CronJob/yearly" {
		t.Errorf("got %+v", l.NotRun)
	}
	if !slices.Equal(l.Silent, []string{"shop/Deployment/quiet"}) {
		t.Errorf("got %+v", l.Silent)
	}
	if len(l.Unused) != 1 || l.Unused[0].From != "shop/Deployment/quiet" { // the job didn't run, so we can't say that of it
		t.Errorf("got %+v", l.Unused)
	}
	if len(l.Other) != 2 || !strings.Contains(l.Other[0], "port 514 of UDP") || !strings.Contains(l.Other[1], "metrics in kube-system") {
		t.Errorf("got %q", l.Other)
	}
	if l.Heard != 1.2 || l.Missed != 0 {
		t.Errorf("heard %v, missed %v", l.Heard, l.Missed)
	}
}

func TestAppAt(t *testing.T) {
	t.Parallel()
	ws := []Workload{shopApp("Deployment", "api"), shopApp("Deployment", "api-old"), {Namespace: "shop", Kind: "Deployment", Name: "api-blue", Selector: map[string]string{"app": "api", "color": "blue"}}}
	for _, x := range []struct {
		s    traffic.Side
		want string
	}{
		{traffic.Side{Namespace: "shop", Kind: "Deployment", Name: "api-old"}, "shop/Deployment/api-old"},
		{traffic.Side{Namespace: "shop", Labels: map[string]string{"app": "api"}}, "shop/Deployment/api"},
		{traffic.Side{Namespace: "shop", Labels: map[string]string{"app": "api", "color": "blue"}}, "shop/Deployment/api-blue"},
		{traffic.Side{Namespace: "shop", Pod: "api-old-5c8b9"}, "shop/Deployment/api-old"},
		{traffic.Side{Namespace: "other", Labels: map[string]string{"app": "api"}}, ""},
		{traffic.Side{Namespace: "shop", Pod: "apis"}, ""},
	} {
		if got := appAt(x.s, ws); got != x.want {
			t.Errorf("%+v is %q, want %q", x.s, got, x.want)
		}
	}
}

// The learner may write its own notes, and nothing else.
func TestLearnerRights(t *testing.T) {
	t.Parallel()
	ps, err := learnerParts("example.com/x@sha256:0", "hubble-relay.kube-system.svc:80")
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range ps {
		switch o.GetKind() {
		case "ClusterRole", "ClusterRoleBinding":
			t.Error("it has rights in the whole cluster")
		case "Role":
			r := o.Object["rules"].([]any)
			if len(r) != 1 || str(r[0].(map[string]any), "resourceNames") != "" || r[0].(map[string]any)["resourceNames"].([]any)[0] != TrafficNotes {
				t.Errorf("got %v", r)
			}
		case "Deployment":
			w := written(o.Object["spec"].(map[string]any)["template"].(map[string]any))
			if !strings.Contains(w, "hubble-relay.kube-system.svc:80") {
				t.Errorf("its settings must name the relay, or our own network rules cut it off: %s", w)
			}
		}
	}
}

// The learner's embedded manifest is only read at install time, so a
// container-less Deployment there used to panic instead of erroring.
func TestLearnerPartsRejectsContainerlessDeployment(t *testing.T) {
	// No t.Parallel: it swaps the package-level learnerYAML.
	saved := learnerYAML
	learnerYAML = []byte("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: x\nspec:\n  template:\n    spec: {}\n")
	defer func() { learnerYAML = saved }()
	if _, err := learnerParts("example.com/x:1", "relay:80"); err == nil || !strings.Contains(err.Error(), "no container") {
		t.Errorf("expected a no-container error, got %v", err)
	}
}
