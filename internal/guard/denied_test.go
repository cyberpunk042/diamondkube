package guard

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cyberpunk042/diamondkube/internal/traffic"
)

// A real line of ztunnel and of Linkerd's proxy, with other addresses.
func TestReadProxies(t *testing.T) {
	t.Parallel()
	refused := `error	access	connection complete	src.addr=10.244.1.7:41234 src.workload="nosy-5d9f-abcde" src.namespace="shop" src.identity="spiffe://cluster.local/ns/shop/sa/default" dst.addr=10.244.2.9:15008 dst.hbone_addr=10.244.2.9:5432 dst.workload="db-0" dst.namespace="data" direction="inbound" bytes_sent=0 bytes_recv=0 duration="0ms" error="connection closed due to policy rejection: allow policies exist, but none allowed"`
	k, ok := readZtunnel(refused)
	if !ok || k.from.Address != "10.244.1.7" || k.to.Address != "10.244.2.9" || k.port != 5432 || k.by != "Istio" {
		t.Errorf("%v %+v", ok, k)
	}
	json := `{"level":"error","time":"2026-12-31T10:00:00Z","scope":"access","message":"connection complete","src.addr":"10.244.1.7:41234","dst.addr":"[fd00::9]:5432","direction":"inbound","error":"connection closed due to policy rejection: explicitly denied by: data/x"}`
	if k, ok = readZtunnel(json); !ok || k.to.Address != "fd00::9" || k.port != 5432 {
		t.Errorf("%v %+v", ok, k)
	}
	for _, other := range []string{
		strings.Replace(refused, "connection closed due to policy rejection: allow policies exist, but none allowed", "connection failed: refused", 1),
		strings.ReplaceAll(refused, "10.244.1.7:41234", "nowhere"), "", "policy rejection",
	} {
		if _, ok := readZtunnel(other); ok {
			t.Error(other)
		}
	}
	for line, want := range map[string]string{
		`[  12.345s]  INFO ThreadId(01) inbound:server{port=8080}:http{client.addr=10.42.0.5:4711}: linkerd_app_inbound::policy::http: Request denied server.group=policy.linkerd.io server.kind=server server.name=api route.name=default client.tls=None(NoClientHello) client.ip=10.42.0.5`: "10.42.0.5 8080 true",
		"[  12.345s] \x1b[32m INFO\x1b[0m ThreadId(01) \x1b[1minbound\x1b[0m:\x1b[1mserver\x1b[0m\x1b[1m{\x1b[0m\x1b[3mport\x1b[0m\x1b[2m=\x1b[0m9000\x1b[1m}\x1b[0m: linkerd_app_inbound::policy::tcp: Connection denied server.name=db tls=None(NoClientHello) client=10.42.0.6:4711":        "10.42.0.6 9000 true",
		`linkerd_app_inbound::policy::http: Request allowed client.ip=10.42.0.5`: " 0 false",
		`policy: Request denied without anyone`:                                  " 0 false",
		`policy: Request denied client.ip=::::`:                                  " 0 false",
	} {
		from, port, ok := readLinkerd(line)
		if got := fmt.Sprintf("%s %d %t", from, port, ok); got != want {
			t.Errorf("%q: %s", line, got)
		}
	}
}

func TestRefusedConnections(t *testing.T) {
	t.Parallel()
	n, start := emptyNotes(), time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	at := func(m int) time.Time { return start.Add(time.Duration(m) * time.Minute) }
	knock := func(m int, from, to string) {
		n.knocked(at(m), []knocked{{at: at(m), from: from, to: to, by: "Cilium"}})
	}

	knock(0, "web in shop", "db in data, port 5432")
	n.callers(at(0), "prod")
	if len(n.Waiting) != 0 {
		t.Fatal("more of them often follow, so it should wait for a moment")
	}
	knock(0, "api in shop", "db in data, port 5432")
	knock(0, "api in shop", "mail.example.com, port 25")
	n.knocked(at(0), []knocked{{at: at(0), from: "visitors from outside", to: "web in shop, port 80", by: "Cilium", quiet: true}})
	n.callers(at(1), "prod")
	said := n.Waiting
	want(t, n, "Refused on prod: connections of 2 apps")
	if x := said[0].Items; x[0].Title != "api in shop may not reach 2 places" || x[1].Title != "web in shop may not reach db in data, port 5432" || !strings.Contains(x[1].Detail, "Cilium refused it") {
		t.Errorf("%+v", x)
	}

	// The same again is no news, and a new pair waits for an hour.
	for m := 2; m < 60; m++ {
		knock(m, "web in shop", "db in data, port 5432")
		knock(m, "web in shop", "cache in data, port 6379")
		n.callers(at(m), "prod")
	}
	want(t, n)
	n.callers(at(61), "prod")
	said = n.Waiting
	want(t, n, "Refused on prod: connections of 1 app")
	if x := said[0].Items; len(x) != 1 || x[0].Title != "web in shop may not reach cache in data, port 6379" {
		t.Errorf("%+v", x)
	}

	// Someone who tries every door is one message, and not one for each.
	for i := range 40 {
		knock(130, "api in shop", fmt.Sprintf("app%d in other, port 80", i))
	}
	n.callers(at(132), "prod")
	knock(200, "api in shop", "app99 in other, port 80")
	n.callers(at(300), "prod")
	said = n.Waiting
	want(t, n, "Refused on prod: connections of 1 app")
	if x := said[0].Items[0]; x.Title != "api in shop looks around" {
		t.Errorf("%+v", x)
	}

	n.summarize(at(400), "prod", false)
	all := n.Waiting[0].Text()
	for _, x := range []string{"Connections of api in shop", "Refused 43 times", "Connections of visitors from outside", "Connections of web in shop"} {
		if !strings.Contains(all, x) {
			t.Errorf("%q isn't in %s", x, all)
		}
	}
	n.summarize(at(400+25*60), "prod", false)
	if len(n.Callers) != 0 || strings.Contains(n.Waiting[1].Text(), "Connections of") {
		t.Errorf("it's over: %+v", n.Callers)
	}
	for i := range maxCallers + 5 {
		knock(5000, fmt.Sprint("a", i), "b")
	}
	if len(n.Callers) != maxCallers {
		t.Error(len(n.Callers))
	}
}

func TestPhonebook(t *testing.T) {
	t.Parallel()
	pod := func(ns, name, ip string, phase corev1.PodPhase, l map[string]string) *corev1.Pod {
		return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: l}, Status: corev1.PodStatus{Phase: phase, PodIPs: []corev1.PodIP{{IP: ip}}}}
	}
	web, api := shopApp("Deployment", "web", 80), shopApp("Deployment", "api", 8080)
	b := &phonebook{ws: []Workload{web, api}, services: map[string]string{"10.96.0.9": "db in data"}, nodes: map[string]bool{"192.168.0.2": true},
		pods: map[string]*corev1.Pod{"10.0.0.1": pod(web.Namespace, "web-1", "10.0.0.1", corev1.PodRunning, web.Labels), "10.0.0.7": pod(web.Namespace, testPrefix+"x", "10.0.0.7", corev1.PodRunning, nil)}}
	ip := func(a string) traffic.Side { return traffic.Side{Address: a} }
	app := func(w Workload) traffic.Side { return traffic.Side{Namespace: w.Namespace, Labels: w.Labels} }
	l := b.of([]knock{
		{from: ip("10.0.0.1"), to: app(api), port: 8080},
		{from: app(web), to: traffic.Side{Place: traffic.Outside, Address: "1.1.1.1", Names: []string{"one.example."}}, port: 443},
		{from: app(web), to: traffic.Side{Place: traffic.Outside, Address: "1.1.1.1"}, port: 53, udp: true},
		{from: app(web), to: ip("10.96.0.9"), port: tunnelPort},
		{from: app(web), to: ip("10.0.0.1"), port: 80}, // to itself
		{from: traffic.Side{Place: traffic.Outside, Address: "9.9.9.9"}, to: app(web), port: 80},
		{from: ip("192.168.0.2"), to: app(web), port: 80},
		{from: ip("10.0.0.99"), to: app(web), port: 80},
		{from: ip("10.0.0.7"), to: app(web), port: 80},
		{from: traffic.Side{Namespace: "old", Pod: "gone-1"}, to: app(web), port: 80},
	})
	var got []string
	for _, k := range l {
		got = append(got, fmt.Sprintf("%s > %s %t", k.from, k.to, k.quiet))
	}
	at := " in " + web.Namespace
	if w := []string{"web" + at + " > api" + at + ", port 8080 false", "web" + at + " > one.example, port 443 false", "web" + at + " > 1.1.1.1, port 53 of UDP false", "web" + at + " > db in data false",
		"visitors from outside > web" + at + ", port 80 true", "a node > web" + at + ", port 80 true", "someone we can't name > web" + at + ", port 80 true",
		"DiamondKube's own tests > web" + at + ", port 80 true", "gone-1 in old > web" + at + ", port 80 false"}; !slices.Equal(got, w) {
		t.Errorf("got  %q\nwant %q", got, w)
	}
}

func TestKnocks(t *testing.T) {
	t.Parallel()
	k := &knocks{}
	if first := k.since(); !k.since().Equal(first) {
		t.Error("after a failure it forgets what was refused since the start")
	}
	if time.Since(k.since()) > time.Minute {
		t.Error("what came before isn't news")
	}
	for range maxKnocks + 10 {
		k.tell("Cilium", traffic.Report{Flow: &traffic.Flow{Refused: true}, Upto: time.Unix(100, 0)})
	}
	k.tell("Cilium", traffic.Report{Flow: &traffic.Flow{}})
	l, hears := k.take()
	if len(l) != maxKnocks || hears != "Cilium" || !k.since().Equal(time.Unix(100, 0)) {
		t.Error(len(l), hears, k.since())
	}
	k.silent()
	if l, hears = k.take(); len(l) != 0 || hears != "" {
		t.Error(l, hears)
	}
}
