//go:build cluster

package guard

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// A cluster whose network is Calico, made by demo/calico.sh. First the limits are tried out: every
// connection still works, and Calico says which ones it would have refused. Then they're real.
func TestCalicoOnTheCluster(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_CALICO") == "" {
		t.Skip("needs demo/calico.sh")
	}
	c, ctx := testCluster(t)
	t.Cleanup(func() { _ = c.removeTests(ctx) })
	ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkDeny, Trial: true}
	p, _, _ := apply(t, c, ctx, ch)
	for _, n := range p.Network {
		t.Logf("%s: deny %v %s, separate %v %s", n.Namespace, n.Deny, n.DenyWhy, n.Separate, n.SeparateWhy)
	}

	space := func(labels map[string]string) string {
		t.Helper()
		n, err := c.kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: testPrefix, Labels: labels}}, metav1.CreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return n.Name
	}
	pod := func(ns string, listen bool) *corev1.Pod {
		t.Helper()
		f := c.prober
		if listen {
			f = c.listener
		}
		x, err := f(ctx, ns)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	free := space(map[string]string{managedByLabel: managedBy})
	stranger, answers := pod(free, false), pod(free, true)
	shop, err := c.kube.CoreV1().Pods("payments").List(ctx, metav1.ListOptions{LabelSelector: "app=checkout-api"})
	if err != nil || len(shop.Items) == 0 {
		t.Fatal("no checkout: ", err)
	}
	checkout := shop.Items[0].Status.PodIP
	reaches := func(from *corev1.Pod, ip string, port int32) bool {
		t.Helper()
		ok, err := c.connects(ctx, from, ip, port)
		if !ok && !isRefusal(err) {
			t.Fatal(err)
		}
		return ok
	}
	// closes waits, because a rule takes a moment to reach the node.
	closes := func(what string, from *corev1.Pod, ip string, port int32) {
		t.Helper()
		for range 15 {
			if !reaches(from, ip, port) {
				return
			}
			time.Sleep(2 * time.Second)
		}
		t.Errorf("%s: it still connects", what)
	}

	// The trial refuses nothing.
	time.Sleep(5 * time.Second)
	if !reaches(stranger, checkout, 8080) {
		t.Error("a trial refused a connection")
	}
	if len(mustProve(t, c)) != 0 {
		t.Error("there's nothing to prove in a trial")
	}

	// Calico itself says what it would have refused. It reports within half a minute.
	type policy struct {
		Kind, Name, Action string
		Trigger            *policy
	}
	var flows struct {
		Items []struct {
			Source   string `json:"source_namespace"`
			Dest     string `json:"dest_namespace"`
			Policies struct{ Pending []policy }
		}
	}
	// This is the command that the wizard shows.
	command := strings.Fields(p.Whisker)
	if len(command) == 0 {
		t.Fatal("the preview doesn't say how to open Calico's page")
	}
	var said bytes.Buffer
	page := exec.Command(command[0], append([]string{"--kubeconfig", os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG")}, command[1:]...)...)
	page.Stdout, page.Stderr = &said, &said
	if err := page.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = page.Process.Kill(); _ = page.Wait() }()
	// Calico signs this page itself, as a person's browser would warn.
	browser := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	var seen string
	refused := false
	for end := time.Now().Add(2 * time.Minute); !refused && time.Now().Before(end); time.Sleep(5 * time.Second) {
		reaches(stranger, checkout, 8080)
		answer, err := browser.Get(p.WhiskerAt + "/whisker-backend/flows")
		if err != nil {
			seen = err.Error()
			continue
		}
		b, err := io.ReadAll(answer.Body)
		answer.Body.Close()
		if err != nil || answer.StatusCode != http.StatusOK {
			seen = fmt.Sprintf("%s %v %.300s", answer.Status, err, b)
			continue
		}
		if err := json.Unmarshal(b, &flows); err != nil {
			t.Fatalf("%v: %.500s", err, b)
		}
		seen = fmt.Sprintf("%d flows: %.1500s", len(flows.Items), b)
		for _, f := range flows.Items {
			if f.Source != free || f.Dest != "payments" {
				continue
			}
			for _, x := range f.Policies.Pending {
				if x.Action == "Deny" {
					t.Logf("Calico would refuse it: %+v %+v", x, x.Trigger)
					refused = true
				}
			}
		}
	}
	if !refused {
		t.Errorf("Calico didn't say that it would refuse this: %s\n%s", seen, said.String())
	}

	// Now for real. The trial has to go first, which is what Undo does.
	if err := c.Restore(ctx, nil); err != nil {
		t.Fatal(err)
	}
	ch.Trial = false
	ws, err := c.Workloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f, err := c.Facts(ctx, ws, ch)
	if err != nil {
		t.Fatal(err)
	}
	if p, err = BuildPlan(ws, ch, f); err != nil {
		t.Fatal(err)
	}
	if p.Global != "Calico" {
		t.Error("Calico's rule for the whole cluster isn't used")
	}
	_, r, err := c.Apply(ctx, ch, p.Digest, func(e Event) { t.Log(e.Message) })
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range mustProve(t, c) {
		t.Logf("%s/%s: %s: %s: %s", x.Namespace, x.App, x.Rule, x.Outcome, x.Detail)
		if !slices.Contains([]string{"blocked", "absent", "not-tested"}, x.Outcome) {
			t.Errorf("%s %s: %s", x.Namespace, x.Rule, x.Outcome)
		}
	}
	v, err := readOnly(t, c).Review(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if s := v.Text("test"); len(v.Notices) > 0 {
		t.Error(s)
	}
	d, err := c.Diamond(ctx, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range d.Facets {
		if x.ID == "network" {
			t.Logf("level %d, unknown %q, %+v", x.Level, x.Unknown, x.Facts)
			if x.Unknown != "" || !strings.Contains(fmt.Sprint(x.Facts), "Calico also refuses everything that no rule allows") {
				t.Error("the diamond doesn't know our own rule")
			}
		}
	}
	if ch.Trial = true; true {
		f, err := c.Facts(ctx, ws, ch)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := BuildPlan(ws, ch, f); err == nil || !strings.Contains(err.Error(), "already on") {
			t.Errorf("a trial would take the real limits off: %v", err)
		}
	}

	// Someone deletes every rule in payments. On its own, that would open it to everyone.
	free = space(map[string]string{managedByLabel: managedBy}) // the proofs removed the first ones
	stranger, answers = pod(free, false), pod(free, true)
	kubectl(t, "", "delete", "networkpolicies", "--all", "-n", "payments")
	inside := pod("payments", false)
	closes("into payments without its rules", stranger, checkout, 8080)
	closes("out of payments without its rules", inside, answers.Status.PodIP, testPort)

	// Kyverno is down, so nothing adds rules to a new namespace. It's closed anyway.
	kubectl(t, "", "scale", "-n", "kyverno", "deployment/kyverno-background-controller", "--replicas=0")
	defer kubectl(t, "", "scale", "-n", "kyverno", "deployment/kyverno-background-controller", "--replicas=1")
	kubectl(t, "", "wait", "-n", "kyverno", "--for=delete", "pod", "-l", "app.kubernetes.io/component=background-controller", "--timeout=90s")
	fresh := space(map[string]string{testLabel: "yes"})
	from := pod(fresh, false)
	if l, err := c.kube.NetworkingV1().NetworkPolicies(fresh).List(ctx, metav1.ListOptions{}); err != nil || len(l.Items) > 0 {
		t.Errorf("this proves nothing, because the namespace has rules: %v %v", len(l.Items), err)
	}
	closes("out of a new namespace without Kyverno", from, answers.Status.PodIP, testPort)
	if !reaches(stranger, answers.Status.PodIP, testPort) {
		t.Error("nothing answers there any more, so the last tests prove nothing")
	}
}

func mustProve(t *testing.T, c *Cluster) []Proof {
	t.Helper()
	ps, err := c.ProveNetwork(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return ps
}

// So many namespaces stay open that their names don't fit in one of Calico's selectors. Those in the
// other one must stay open too.
func TestCalicoOnTheClusterWithManyOpen(t *testing.T) {
	if os.Getenv("DIAMONDKUBE_TEST_CALICO") == "" {
		t.Skip("needs demo/calico.sh")
	}
	c, ctx := testCluster(t)
	ch := Choices{Profile: Production, Strictness: AuditOnly, Network: NetworkDeny}
	for i := range 25 {
		ch.AuditNamespaces = append(ch.AuditNamespaces, fmt.Sprintf("z-a-team-with-a-name-%02d", i))
	}
	for _, ns := range ch.AuditNamespaces {
		kubectl(t, "", "create", "namespace", ns)
	}
	t.Cleanup(func() {
		_ = c.Restore(context.Background(), nil)
		_ = c.removeTests(context.Background())
		kubectl(t, "", append([]string{"delete", "namespace", "--wait=false"}, ch.AuditNamespaces...)...)
	})
	free, err := c.kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{GenerateName: testPrefix, Labels: map[string]string{managedByLabel: managedBy}}}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := c.prober(ctx, free.Name)
	if err != nil {
		t.Fatal(err)
	}
	last, err := c.listener(ctx, ch.AuditNamespaces[24])
	if err != nil {
		t.Fatal(err)
	}
	shop, err := c.kube.CoreV1().Pods("payments").List(ctx, metav1.ListOptions{LabelSelector: "app=checkout-api"})
	if err != nil || len(shop.Items) == 0 {
		t.Fatal("no checkout: ", err)
	}
	p, _, _ := apply(t, c, ctx, ch)
	i := slices.IndexFunc(p.policies, func(o *unstructured.Unstructured) bool { return o.GetName() == refuseIn })
	if i < 0 || !strings.Contains(str(p.policies[i].Object, "spec", "selector"), ch.AuditNamespaces[24]) {
		t.Fatalf("the names should have needed both selectors: %q", p.GlobalWhy)
	}
	eventually(t, "the shop closes", func() (bool, string) {
		ok, _ := c.connects(ctx, stranger, shop.Items[0].Status.PodIP, 8080)
		return !ok, "still open"
	})
	eventually(t, "a namespace that should stay open is reachable", func() (bool, string) {
		ok, err := c.connects(ctx, stranger, last.Status.PodIP, testPort)
		return ok, fmt.Sprint(err)
	})
}
