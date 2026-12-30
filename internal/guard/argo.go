package guard

import (
	"context"
	"fmt"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Argo CD keeps a cluster the way a Git repository says. It can do that for our rules too. Then someone
// who deletes one gets it back within minutes.

const (
	argoCD   = "Argo CD"
	argoFile = "argocd/application.yaml"
	argoWave = "argocd.argoproj.io/sync-wave"
	// noRepo stands where only you can know the address.
	noRepo = "https://git.example.com/CHANGE-THIS.git"
)

var argoGVR = schema.GroupVersionResource{Group: "argoproj.io", Version: "v1alpha1", Resource: "applications"}

// argoOwn recognises the network rules that Argo CD brings along: one for each of its parts, and only
// about who may connect to it. They are strict, and fit its version, so we keep them and add what they
// don't have: a limit on what it connects to.
func argoOwn(p *networkingv1.NetworkPolicy) bool {
	return p.Labels["app.kubernetes.io/part-of"] == "argocd" && strings.HasPrefix(p.Name, "argocd-") && strings.HasSuffix(p.Name, "network-policy") &&
		slices.Equal(p.Spec.PolicyTypes, []networkingv1.PolicyType{networkingv1.PolicyTypeIngress}) && len(p.Spec.Egress) == 0 &&
		len(p.Spec.PodSelector.MatchExpressions) == 0 && len(p.Spec.PodSelector.MatchLabels) == 1 && p.Spec.PodSelector.MatchLabels[partName] != ""
}

const partName = "app.kubernetes.io/name"

// argoPart returns the part of Argo CD that a rule is for, if it's one of Argo CD's own rules.
func argoPart(o unstructured.Unstructured) string {
	p := &networkingv1.NetworkPolicy{}
	if o.GetAPIVersion() != networkGVR.GroupVersion().String() || runtime.DefaultUnstructuredConverter.FromUnstructured(o.Object, p) != nil || !argoOwn(p) {
		return ""
	}
	return p.Spec.PodSelector.MatchLabels[partName]
}

// besides is like sameNamespace, but leaves out the parts that have stricter rules of their own.
func besides(ns string, parts map[string][]string) *unstructured.Unstructured {
	o := sameNamespace(ns)
	if len(parts) == 0 {
		return o
	}
	var not []any
	for _, k := range slices.Sorted(maps.Keys(parts)) {
		not = append(not, except(k, parts[k]))
	}
	o.Object["spec"].(map[string]any)["podSelector"] = map[string]any{"matchExpressions": not}
	return o
}

// except is the part of a rule that leaves out the pods with one of these labels.
func except(label string, values []string) map[string]any {
	var names []any
	for _, v := range slices.Compact(slices.Sorted(slices.Values(values))) {
		names = append(names, v)
	}
	return map[string]any{"key": label, "operator": "NotIn", "values": names}
}

// guard notes that a part of a tool has a rule of its own.
func (n *Network) guard(ns, label, part string) {
	if n.guarded[ns] == nil {
		n.guarded[ns] = map[string][]string{}
	}
	n.guarded[ns][label] = append(n.guarded[ns][label], part)
}

// closes tells whether a rule refuses something by itself. Argo CD must add those last.
func closes(o *unstructured.Unstructured) bool {
	switch o.GetKind() {
	case "NetworkPolicy", "AuthorizationPolicy", "PeerAuthentication":
		return slices.Contains([]string{denyPolicy, separatePolicy, cloudPolicy, noCalls, strictPolicy}, o.GetName())
	case "GlobalNetworkPolicy", "CiliumClusterwideNetworkPolicy", "GeneratingPolicy", "Server": // it refuses whoever isn't allowed
		return true
	}
	return false
}

// argoHome finds the namespace where Argo CD runs, or "".
func (c *Cluster) argoHome(ctx context.Context) (string, error) {
	if !c.serves(argoGVR) {
		return "", nil
	}
	l, err := c.kube.AppsV1().Deployments("").List(ctx, metav1.ListOptions{})
	if err != nil {
		return "", fmt.Errorf("list deployments: %w", err)
	}
	for _, d := range l.Items {
		for _, x := range d.Spec.Template.Spec.Containers {
			if fromImage(x.Image, []string{"argoproj/argocd"}) {
				return d.Namespace, nil
			}
		}
	}
	return "", nil
}

// gitPlace is the Git repository that a folder is in, and where the folder is in it.
type gitPlace struct{ address, folder string }

var gitAddress = regexp.MustCompile(`^(https?://|ssh://|[A-Za-z0-9_.-]+@[A-Za-z0-9.-]+:)[^\s'"]+$`)

// repositoryOf only asks Git on your computer. An address can hold a password, which we leave out.
func repositoryOf(ctx context.Context, dir string) gitPlace {
	at, err := filepath.Abs(dir)
	if err != nil {
		return gitPlace{noRepo, "."}
	}
	rest := ""
	for { // the folder may not be there yet
		if s, err := os.Stat(at); err == nil && s.IsDir() {
			break
		}
		if filepath.Dir(at) == at {
			return gitPlace{noRepo, "."}
		}
		rest, at = filepath.Join(filepath.Base(at), rest), filepath.Dir(at)
	}
	git := func(args ...string) string {
		b, err := exec.CommandContext(ctx, "git", append([]string{"-C", at}, args...)...).Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	top := git("rev-parse", "--show-toplevel")
	if top == "" {
		return gitPlace{noRepo, "."}
	}
	r := gitPlace{address: git("config", "--get", "remote.origin.url"), folder: filepath.ToSlash(filepath.Clean(filepath.Join(git("rev-parse", "--show-prefix"), rest)))}
	if u, err := url.Parse(r.address); err == nil && u.Host != "" {
		// Any scheme can carry a credential in its userinfo, so drop it
		// whatever the scheme is: the address is written into the cluster.
		u.User = nil
		r.address = u.String()
	}
	if !gitAddress.MatchString(r.address) {
		r.address = noRepo
	}
	return r
}

// argoApplication tells Argo CD to keep the exported rules in the cluster.
func argoApplication(home string, r gitPlace) map[string]any {
	return map[string]any{
		"apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
		"metadata": map[string]any{"name": "diamondkube", "namespace": home,
			// Kyverno and Kubernetes fill in defaults. This way, those don't count as a change.
			"annotations": map[string]any{"argocd.argoproj.io/compare-options": "ServerSideDiff=true"}},
		"spec": map[string]any{
			"project":     "default",
			"source":      map[string]any{"repoURL": r.address, "targetRevision": "HEAD", "path": r.folder},
			"destination": map[string]any{"server": "https://kubernetes.default.svc"},
			"syncPolicy": map[string]any{
				"automated":   map[string]any{"prune": true, "selfHeal": true},
				"syncOptions": []any{"ServerSideApply=true"},
			},
		},
	}
}
