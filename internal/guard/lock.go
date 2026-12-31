package guard

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Whoever switches Kyverno off also takes away its gate, and then any pod may start. Kubernetes can check
// pods by itself, with a ValidatingAdmissionPolicy. So the same rules can be there twice: once for Kyverno,
// and once for Kubernetes, which nobody can switch off without the right to change that very policy.

// Answers to: what if Kyverno is switched off?
const (
	LockOff = "Off"
	LockOn  = "On"
)

var (
	lockGVR     = schema.GroupVersionResource{Group: "admissionregistration.k8s.io", Version: "v1", Resource: "validatingadmissionpolicies"}
	lockBindGVR = schema.GroupVersionResource{Group: "admissionregistration.k8s.io", Version: "v1", Resource: "validatingadmissionpolicybindings"}
)

const (
	lockKind     = "ValidatingAdmissionPolicy"
	lockBindKind = "ValidatingAdmissionPolicyBinding"
)

// isLock tells whether Kubernetes itself follows this policy.
func isLock(o *unstructured.Unstructured) bool {
	return o.GetKind() == lockKind || o.GetKind() == lockBindKind
}

// secondLock writes the rules that block again, for Kubernetes. It can't do the two that need more than the
// pod itself: signatures, and the list of images that attackers know how to break into. A rule that only
// reports stays with Kyverno too, which writes its findings down.
func secondLock(ps []*unstructured.Unstructured) (out []*unstructured.Unstructured) {
	for _, o := range ps {
		spec, _ := o.Object["spec"].(map[string]any)
		if o.GetKind() != "ValidatingPolicy" || !blocks(o) || spec["variables"] != nil {
			continue
		}
		meta := func() map[string]any {
			return map[string]any{"name": o.GetName(), "labels": map[string]any{managedByLabel: managedBy},
				"annotations": map[string]any{"policies.kyverno.io/title": o.GetAnnotations()["policies.kyverno.io/title"]}}
		}
		match := runtime.DeepCopyJSON(spec["matchConstraints"].(map[string]any))
		// The API server fills these in. With them here, a look back finds no difference.
		match["matchPolicy"], match["objectSelector"] = "Equivalent", map[string]any{}
		for _, r := range match["resourceRules"].([]any) {
			r.(map[string]any)["scope"] = "*"
		}
		var checks []any
		for _, v := range spec["validations"].([]any) {
			v := v.(map[string]any)
			checks = append(checks, map[string]any{"message": v["message"],
				"expression": strings.Replace(v["expression"].(string), unchanged, "(oldObject != null && object.spec == oldObject.spec)", 1)})
		}
		out = append(out,
			&unstructured.Unstructured{Object: map[string]any{"apiVersion": lockGVR.GroupVersion().String(), "kind": lockKind, "metadata": meta(),
				"spec": map[string]any{"failurePolicy": spec["failurePolicy"], "matchConstraints": match, "validations": checks}}},
			&unstructured.Unstructured{Object: map[string]any{"apiVersion": lockGVR.GroupVersion().String(), "kind": lockBindKind, "metadata": meta(),
				"spec": map[string]any{"policyName": o.GetName(), "validationActions": []any{"Deny"}}}})
	}
	return out
}

// tryDeployment asks what would happen to a Deployment with this pod. Our second lock only looks at pods, so a
// refusal here is Kyverno's. Nothing is stored.
func (c *Cluster) tryDeployment(ctx context.Context, ns string, spec map[string]any, more ...map[string]string) error {
	labels := map[string]any{"app": "diamondkube-test"}
	for _, l := range more {
		maps.Copy(labels, anyMap(l))
	}
	o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "diamondkube-test", "namespace": ns},
		"spec": map[string]any{"selector": map[string]any{"matchLabels": labels}, "template": map[string]any{"metadata": map[string]any{"labels": labels}, "spec": spec}}}}
	_, err := c.dyn.Resource(schema.GroupVersionResource{Group: "apps", Version: "v1", Resource: "deployments"}).Namespace(ns).
		Create(ctx, o, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
	return err
}

// alsoBreaks tells whether a pod that Kubernetes' copy of another rule refused breaks this rule too. Kubernetes only
// names one of the rules that a pod breaks. Kyverno names all of them.
func (c *Cluster) alsoBreaks(ctx context.Context, ns string, spec map[string]any, rule string, refused error) bool {
	if !strings.Contains(refused.Error(), lockKind+" '"+policyPrefix) {
		return false
	}
	err := c.tryDeployment(ctx, ns, spec)
	return err != nil && strings.Contains(err.Error(), policyPrefix+rule)
}

// locked says how many of our rules Kubernetes itself follows.
func locked(ps []*unstructured.Unstructured) int {
	return len(slices.DeleteFunc(slices.Clone(ps), func(o *unstructured.Unstructured) bool {
		return o.GetKind() != lockBindKind || strings.HasSuffix(o.GetName(), "-debug")
	}))
}

// lockReadable says what to do when an account may not read Kubernetes' own policies. Without this, they'd seem gone.
func (c *Cluster) lockReadable(ctx context.Context) error {
	for _, gvr := range []schema.GroupVersionResource{lockGVR, lockBindGVR} {
		if _, err := c.dyn.Resource(gvr).List(ctx, metav1.ListOptions{Limit: 1}); err != nil {
			return fmt.Errorf("read the rules that Kubernetes itself follows. If this is an account for the check or the watcher, give it its permissions again: %w", err)
		}
	}
	return nil
}
