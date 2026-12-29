//go:build cluster

package guard

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

const robotYAML = `
apiVersion: v1
kind: Namespace
metadata: {name: rights-test}
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: robot, namespace: rights-test}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: settings, namespace: rights-test}
data: {a: b}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: robot, namespace: rights-test}
spec:
  selector: {matchLabels: {app: robot}}
  template:
    metadata: {labels: {app: robot}}
    spec:
      serviceAccountName: robot
      terminationGracePeriodSeconds: 0
      containers: [{name: c, image: docker.io/rancher/mirrored-library-busybox:1.38.0, command: [sleep, "100000"]}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: rights-test}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: edit}
subjects: [{kind: ServiceAccount, name: robot, namespace: rights-test}]
`

// An app gets far too much. After comparing it with the real audit log, it keeps what it used, and
// nothing else.
func TestRightsOnTheCluster(t *testing.T) {
	log := os.Getenv("DIAMONDKUBE_TEST_AUDIT") // a command that prints the log
	if log == "" {
		t.Skip("set DIAMONDKUBE_TEST_AUDIT to a command that prints the cluster's audit log")
	}
	c, ctx := testCluster(t)
	defer kubectl(t, "", "delete", "namespace", "rights-test", "--wait=false")
	defer kubectl(t, "", "delete", "clusterrole,clusterrolebinding", "rights-test", "rights-test-robot-used", "--ignore-not-found")
	kubectl(t, robotYAML, "apply", "-f", "-")

	token, err := c.kube.CoreV1().ServiceAccounts("rights-test").CreateToken(ctx, "robot", &authv1.TokenRequest{}, metav1.CreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := clientcmd.BuildConfigFromFlags("", os.Getenv("DIAMONDKUBE_TEST_KUBECONFIG"))
	if err != nil {
		t.Fatal(err)
	}
	cfg = rest.AnonymousClientConfig(cfg)
	cfg.BearerToken = token.Status.Token
	robot, err := kubernetes.NewForConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	works := func() error {
		if _, err := robot.CoreV1().Pods("").List(ctx, metav1.ListOptions{}); err != nil {
			return err
		}
		if _, err := robot.CoreV1().ConfigMaps("rights-test").Get(ctx, "settings", metav1.GetOptions{}); err != nil {
			return err
		}
		return nil
	}
	if err := works(); err != nil {
		t.Fatal(err)
	}
	if _, err := robot.CoreV1().Nodes().List(ctx, metav1.ListOptions{}); !apierrors.IsForbidden(err) {
		t.Fatal("this one should be refused, and so isn't a use:", err)
	}
	mine := func(rs []Rights) Rights {
		i := slices.IndexFunc(rs, func(r Rights) bool { return r.Namespace == "rights-test" })
		if i < 0 {
			t.Fatal("it doesn't list the robot")
		}
		return rs[i]
	}
	var r Rights
	eventually(t, "the log shows what it did", func() (bool, string) {
		cmd := exec.Command("sh", "-c", log)
		out, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		a, err := c.CompareAudit(ctx, out)
		if err != nil {
			t.Fatal(err)
		}
		_ = cmd.Wait()
		r = mine(a.Rights)
		return len(r.Uses) == 2, strings.Join(r.Uses, "; ")
	})
	t.Logf("%s\n%s\n%s", strings.Join(r.Uses, "\n"), r.YAML, strings.Join(r.Then, "\n"))
	if len(r.Dangerous) == 0 || len(r.Unused) == 0 || r.Measured != "" {
		t.Errorf("%+v", r)
	}

	// Do what it says.
	kubectl(t, r.YAML, "apply", "-f", "-")
	for _, x := range r.Then {
		kubectl(t, "", strings.Fields(strings.TrimPrefix(x, "kubectl "))...)
	}
	eventually(t, "it still does its work", func() (bool, string) {
		if err := works(); err != nil {
			return false, err.Error()
		}
		return true, ""
	})
	for name, f := range map[string]func() error{
		"read a secret": func() error {
			_, err := robot.CoreV1().Secrets("rights-test").List(ctx, metav1.ListOptions{})
			return err
		},
		"read another config map": func() error {
			_, err := robot.CoreV1().ConfigMaps("rights-test").Get(ctx, "kube-root-ca.crt", metav1.GetOptions{})
			return err
		},
		"start a pod": func() error {
			_, err := robot.CoreV1().Pods("rights-test").Create(ctx, &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: "x"}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "x", Image: "x:1"}}}}, metav1.CreateOptions{DryRun: []string{"All"}})
			return err
		},
	} {
		if err := f(); !apierrors.IsForbidden(err) {
			t.Errorf("it can still %s: %v", name, err)
		}
	}
	rs, err := c.Rights(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if r = mine(rs); r.Measured == "" || len(r.Problems)+len(r.Dangerous) > 0 {
		b, _ := json.Marshal(r)
		t.Errorf("zero trust still finds something: %s", b)
	}
}

// How secrets are stored, as the cluster itself reports it. The environment says what's true.
func TestAtRestOnTheCluster(t *testing.T) {
	want := map[string]int{"no": atRestPlain, "new": atRestNew, "all": atRestAll}[os.Getenv("DIAMONDKUBE_TEST_ENCRYPTED")]
	if want == 0 {
		t.Skip("set DIAMONDKUBE_TEST_ENCRYPTED to no, new or all")
	}
	c, ctx := testCluster(t)
	kubectl(t, "", "create", "secret", "generic", "at-rest", "-n", "default", "--from-literal=a=b")
	defer kubectl(t, "", "delete", "secret", "at-rest", "-n", "default")
	state, plain, err := c.secretsAtRest(context.WithoutCancel(ctx))
	if err != nil || state != want {
		t.Errorf("%d, not %d (%d read as plain text): %v", state, want, plain, err)
	}
}
