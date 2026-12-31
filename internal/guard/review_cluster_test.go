//go:build cluster

package guard

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
)

func kubectl(t *testing.T, stdin string, args ...string) {
	t.Helper()
	bin := os.Getenv("KUBECTL")
	if bin == "" {
		bin = "kubectl"
	}
	cmd := exec.Command(bin, append([]string{"--kubeconfig", os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG")}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("kubectl %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

// readOnly returns the same cluster, seen by the account in docs/check-access.yaml.
func readOnly(t *testing.T, c *Cluster) *Cluster {
	t.Helper()
	kubectl(t, "", "apply", "-f", "../../docs/check-access.yaml")
	// A test may ask for it twice
	t.Cleanup(func() { kubectl(t, "", "delete", "--ignore-not-found", "-f", "../../docs/check-access.yaml") })
	return asAccount(c, "diamondkube-check", "diamondkube-check")
}

// asAccount returns the same cluster, seen by a service account.
func asAccount(c *Cluster, ns, name string) *Cluster {
	cfg := rest.CopyConfig(c.cfg)
	cfg.Impersonate = rest.ImpersonationConfig{UserName: "system:serviceaccount:" + ns + ":" + name,
		Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"}}
	return &Cluster{Context: "test", cfg: cfg, kube: kubernetes.NewForConfigOrDie(cfg), dyn: dynamic.NewForConfigOrDie(cfg)}
}

// saved writes and reads the file, as a person would.
func saved(t *testing.T, c *Cluster, ctx context.Context, ch Choices) *Record {
	t.Helper()
	ws, err := c.Workloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f, err := c.Facts(ctx, ws, ch)
	if err != nil {
		t.Fatal(err)
	}
	p, err := BuildPlan(ws, ch, f)
	if err != nil {
		t.Fatal(err)
	}
	_, r, err := c.Apply(ctx, ch, p.Digest, func(Event) {})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "diamondkube.yaml")
	if err := r.Save(path); err != nil {
		t.Fatal(err)
	}
	if r, err = LoadRecord(path); err != nil {
		t.Fatal(err)
	}
	return r
}

// refunds is an app that follows every rule.
const refunds = `{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "refunds", "namespace": "refunds"},
  "spec": {"replicas": 0, "selector": {"matchLabels": {"app": "refunds"}}, "template": {"metadata": {"labels": {"app": "refunds"}}, "spec": {"containers": [{
    "name": "refunds", "image": "registry.k8s.io/pause:3.10", "command": ["/pause"],
    "securityContext": {"runAsNonRoot": true, "runAsUser": 10001, "allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true}}]}}}}`

func TestReview(t *testing.T) {
	c, ctx := testCluster(t)
	look := readOnly(t, c)
	ch := Choices{Profile: Production, Strictness: Progressive, Network: NetworkSeparate, Images: ImagesKnown, Lock: LockOn}
	r := saved(t, c, ctx, ch)
	if err := look.kube.CoreV1().Pods("default").Delete(ctx, "x", metav1.DeleteOptions{}); err == nil || !strings.Contains(err.Error(), "forbidden") {
		t.Fatalf("the check's account can delete: %v", err)
	}
	review := func() *Review {
		t.Helper()
		v, err := look.Review(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := review(); len(v.Notices) > 0 {
		t.Fatalf("nothing changed, but it says:\n%s", v.Text("test"))
	}

	merge := func(gvr string, args ...string) func() {
		return func() { kubectl(t, "", append([]string{"patch", gvr, "--type=merge", "-p"}, args...)...) }
	}
	for _, x := range []struct {
		name    string
		do      func()
		level   string
		want    string
		restore bool // putting back the saved policies solves it
		undo    func()
	}{
		{"a deleted rule", func() {
			kubectl(t, "", "delete", "validatingpolicies.policies.kyverno.io", "diamondkube-no-privileged")
		}, Broken, "diamondkube-no-privileged is missing", true, nil},
		{"a rule that only reports", merge("validatingpolicies.policies.kyverno.io/diamondkube-no-host-files", `{"spec":{"validationActions":["Audit"]}}`), Broken, `was "Deny" and is now "Audit"`, true, nil},
		{"Kubernetes' own copy that no longer refuses", merge("validatingadmissionpolicybindings/diamondkube-no-root", `{"spec":{"validationActions":["Warn"]}}`), Broken, `was "Deny" and is now "Warn"`, true, nil},
		{"a rule switched off by an extra condition", merge("validatingpolicies.policies.kyverno.io/diamondkube-no-privileged", `{"spec":{"matchConditions":[{"name":"never","expression":"false"}]}}`), Broken, "spec.matchConditions was added", true, nil},
		{"a deleted network policy", func() {
			kubectl(t, "", "delete", "networkpolicy", "-n", "payments", separatePolicy)
		}, Broken, "payments: other namespaces can't connect", true, nil},
		{"a loose network policy from someone else", func() {
			_, err := c.kube.NetworkingV1().NetworkPolicies("payments").Create(ctx, &networkingv1.NetworkPolicy{
				ObjectMeta: metav1.ObjectMeta{Name: "debug-allow-all"}, Spec: networkingv1.NetworkPolicySpec{Ingress: []networkingv1.NetworkPolicyIngressRule{{}}}}, metav1.CreateOptions{})
			if err != nil {
				t.Fatal(err)
			}
		}, Broken, "debug-allow-all lets them in again", false, func() { kubectl(t, "", "delete", "networkpolicy", "-n", "payments", "debug-allow-all") }},
		{"a policy without our mark", func() {
			kubectl(t, "", "label", "networkpolicy", "-n", "payments", cloudPolicy, managedByLabel+"-")
		}, Broken, "no longer has the label", false, func() {
			kubectl(t, "", "label", "networkpolicy", "-n", "payments", cloudPolicy, managedByLabel+"="+managedBy)
		}},
		{"a new app in a new namespace", func() {
			kubectl(t, "", "create", "namespace", "refunds")
			kubectl(t, refunds, "apply", "-f", "-")
		}, Warning, "refunds has no network limits", false, func() { kubectl(t, "", "delete", "namespace", "refunds") }},
	} {
		t.Run(x.name, func(t *testing.T) {
			x.do()
			v := review()
			t.Logf("\n%s", v.Text("test"))
			found := false
			for _, n := range v.Notices {
				found = found || (n.Level == x.level && strings.Contains(n.Title+" "+n.Detail, x.want))
			}
			if !found {
				t.Errorf("it didn't notice. Want %q", x.want)
			}
			if x.level == Warning && v.Count(Broken) > 0 {
				t.Error("a new app isn't broken protection")
			}
			if x.undo != nil {
				x.undo()
			}
			if x.restore {
				if err := c.PutBack(ctx, v, func(string) {}); err != nil {
					t.Fatal(err)
				}
			}
			if v := review(); len(v.Notices) > 0 {
				t.Errorf("after putting it back:\n%s", v.Text("test"))
			}
		})
	}

	// A condition added by someone else really switches the rule off, and applying again fixes it.
	t.Run("applying again removes what others added", func(t *testing.T) {
		patch := []byte(`{"spec":{"matchConditions":[{"name":"never","expression":"false"}]}}`)
		if _, err := c.dyn.Resource(policyGVR).Patch(ctx, "diamondkube-no-privileged", types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
			t.Fatal(err)
		}
		apply(t, c, ctx, ch)
		if v := review(); len(v.Notices) > 0 {
			t.Errorf("it's still there:\n%s", v.Text("test"))
		}
	})

	// Kyverno ignores exceptions unless they are turned on.
	exception := `{"apiVersion": "policies.kyverno.io/v1", "kind": "PolicyException", "metadata": {"name": "hole", "namespace": "payments"},
  "spec": {"policyRefs": [{"kind": "ValidatingPolicy", "name": "diamondkube-no-host-access"}],
           "matchConditions": [{"name": "all", "expression": "true"}]}}`
	kubectl(t, exception, "apply", "-f", "-")
	t.Cleanup(func() {
		kubectl(t, "", "delete", "-n", "payments", "policyexceptions.policies.kyverno.io", "hole", "--ignore-not-found")
	})
	bad := attackPod(Rules[1])
	works := false
	for range 10 { // Kyverno needs a moment to load it
		if works = c.tryPod(ctx, "payments", bad) == nil; works {
			break
		}
		time.Sleep(time.Second)
	}
	if says := review().Count(Broken) > 0; says != works {
		t.Errorf("an exception lets an unsafe pod in: %v, but the check says %v", works, says)
	}
	t.Logf("exceptions work here: %v", works)

	r.Cluster = "another"
	if _, err := look.Review(ctx, r); err != ErrOtherCluster {
		t.Errorf("another cluster's file was accepted: %v", err)
	}
}
