//go:build cluster

package guard

import (
	"os"
	"slices"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// What the makers of these tools publish, on a cluster that refuses everything else. The tools are
// put where no node matches, so nothing of them runs: only the cluster's answer matters here.
func TestNodeToolsMayStart(t *testing.T) {
	folder := os.Getenv("DIAMONDKUBE_TEST_MANIFESTS")
	if folder == "" {
		t.Skip("needs demo/node-tools.sh")
	}
	c, ctx := testCluster(t)
	_, objects := published(t, folder)
	made := map[string]bool{}
	for _, o := range objects {
		ns := o.GetNamespace()
		if !made[ns] {
			made[ns] = true
			_, err := c.kube.CoreV1().Namespaces().Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns}}, metav1.CreateOptions{})
			if err == nil {
				t.Cleanup(func() { kubectl(t, "", "delete", "namespace", ns, "--timeout=60s") }) // and wait, for the next test
			} else if !apierrors.IsAlreadyExists(err) {
				t.Fatal(err)
			}
		}
		spec, _, _ := unstructured.NestedMap(o.Object, "spec", "template", "spec")
		if a := str(spec, "serviceAccountName"); a != "" && !made[ns+"/"+a] {
			made[ns+"/"+a] = true
			if _, err := c.kube.CoreV1().ServiceAccounts(ns).Create(ctx, &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: a}}, metav1.CreateOptions{}); err != nil && !apierrors.IsAlreadyExists(err) {
				t.Fatal(err)
			}
		}
		delete(spec, "priorityClassName")
		spec["nodeSelector"] = map[string]any{"diamondkube.io/no-such-node": "true"}
		_ = unstructured.SetNestedMap(o.Object, spec, "spec", "template", "spec")
		o.SetOwnerReferences(nil)
		gvr := schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: strings.ToLower(o.GetKind()) + "s"}
		if _, err := c.dyn.Resource(gvr).Namespace(ns).Create(ctx, &o, metav1.CreateOptions{}); err != nil {
			t.Fatalf("%s: %v", o.GetName(), err)
		}
	}

	p, ws, _ := apply(t, c, ctx, Choices{Profile: Production, Strictness: Enforce})
	seen := 0
	for i, w := range ws {
		if !made[w.Namespace] {
			continue
		}
		seen++
		err := c.tryPod(ctx, w.Namespace, w.Pod["spec"].(map[string]any))
		t.Logf("%s/%s: refused %v, allowed %d rules", w.Namespace, w.Name, err != nil, len(p.Results[i].Allowed))
		if (err != nil) != p.Results[i].Blocked {
			t.Errorf("%s/%s: the preview says blocked=%v, the cluster: %v", w.Namespace, w.Name, p.Results[i].Blocked, err)
		}
		if nodeToolOf(w) != nil && err != nil {
			t.Errorf("%s/%s can't start: %v", w.Namespace, w.Name, err)
		}
	}
	if seen < len(objects) {
		t.Errorf("only saw %d of %d", seen, len(objects))
	}

	ps, err := c.Prove(ctx)
	if err != nil {
		t.Fatal(err)
	}
	misused := 0
	for _, x := range ps {
		if strings.HasPrefix(x.Name, "Misuse") {
			misused++
			t.Logf("%s in %s: %s: %s", x.Name, x.Namespace, x.Outcome, x.Detail)
			if x.Outcome != "blocked" {
				t.Errorf("%s in %s: %s", x.Name, x.Namespace, x.Outcome)
			}
		}
	}
	accounts := map[string]bool{}
	for _, x := range p.Exceptions {
		accounts[x.Namespace+"/"+x.Account] = true
	}
	if misused != len(accounts) {
		t.Errorf("tried %d of %d exceptions", misused, len(accounts))
	}

	d, err := c.Diamond(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(d.Facets, func(f Facet) bool { return f.ID == "starting" })
	for _, f := range d.Facets[i].Facts {
		t.Log(f.Kind, f.Text)
	}
	t.Log(d.Facets[i].Next)
}
