package guard

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Calico adds two things to Kubernetes' own network rules.
//
// A rule for the whole cluster. Calico reads it after all others, so what they allow stays
// allowed. It closes what they don't mention: a namespace whose rules someone deletes, or a new
// one while Kyverno is down. It never names the cluster's own namespaces.
//
// And rules that are only tried out. Calico reports what they would refuse, and refuses nothing.

const (
	refuseIn  = policyPrefix + "refuse-in"
	refuseOut = policyPrefix + "refuse-out"
)

var (
	calicoGVR       = schema.GroupVersionResource{Group: "projectcalico.org", Version: "v3", Resource: "globalnetworkpolicies"}
	calicoStagedGVR = schema.GroupVersionResource{Group: "projectcalico.org", Version: "v3", Resource: "stagedglobalnetworkpolicies"}
	stagedGVR       = schema.GroupVersionResource{Group: "projectcalico.org", Version: "v3", Resource: "stagedkubernetesnetworkpolicies"}
	// How Calico keeps its rules inside older installations. Its makers ask others not to write there.
	calicoStoreGVR = schema.GroupVersionResource{Group: "crd.projectcalico.org", Version: "v1", Resource: "globalnetworkpolicies"}
)

// calicoReads returns where to read a kind of Calico's rules, if this cluster has them.
func (c *Cluster) calicoReads(resource string) (schema.GroupVersionResource, bool) {
	for _, gvr := range []schema.GroupVersionResource{calicoGVR, calicoStoreGVR} {
		if gvr.Resource = resource; c.serves(gvr) {
			return gvr, true
		}
	}
	return schema.GroupVersionResource{}, false
}

// calicoOwn reports whether a rule is one that Calico makes for itself, or a copy of an ordinary one.
func calicoOwn(o unstructured.Unstructured) bool {
	if !strings.HasSuffix(o.GroupVersionKind().Group, "projectcalico.org") {
		return false
	}
	tier := str(o.Object, "spec", "tier")
	return tier == "calico-system" || tier == "allow-tigera" ||
		slices.ContainsFunc([]string{"knp.", "kanp.", "kbanp.", "kcnp."}, func(p string) bool { return strings.HasPrefix(o.GetName(), p) })
}

// refuseRest makes the rules for the whole cluster. They follow what each namespace gets, so a
// namespace that has to stay open stays open.
func refuseRest(spaces []NamespaceNetwork) ([]*unstructured.Unstructured, string) {
	full := false
	rule := func(name, kind, direction string, closed func(NamespaceNetwork) bool) *unstructured.Unstructured {
		// The usual homes of tools can appear later, and must work while they're being installed.
		open := append(slices.Clone(clusterSpaces), "openshift")
		open = append(open, toolSpaces...)
		for _, n := range spaces {
			if closed(n) {
				open = slices.DeleteFunc(open, func(s string) bool { return s == n.Namespace })
			} else {
				open = append(open, n.Namespace)
			}
		}
		slices.Sort(open)
		open = slices.DeleteFunc(slices.Compact(open), func(s string) bool { // these are covered below
			return slices.ContainsFunc(clusterPrefixes, func(p string) bool { return strings.HasPrefix(s, p) })
		})
		const ns = "kubernetes.io/metadata.name"
		selector := ""
		for _, p := range clusterPrefixes {
			selector += ` && !(` + ns + ` starts with "` + p + `")`
		}
		selector += ` && !(` + ns + ` starts with "` + testPrefix + `" && ` + managedByLabel + ` == "` + managedBy + `")`
		// Calico takes 1024 bytes in each of its two selectors. The pods' one also knows their namespace.
		// It leaves out the nodes themselves.
		rest, pods := open, "projectcalico.org/orchestrator == 'k8s'"
		names := func(label string, size int) string {
			n := 0
			for n < len(rest) && len(notIn(label, rest[:n+1]))+size <= calicoLongest {
				n++
			}
			var l []string
			l, rest = rest[:n], rest[n:]
			return notIn(label, l)
		}
		selector = names(ns, len(selector)) + selector
		if len(rest) > 0 {
			pods += " && "
			pods += names("projectcalico.org/namespace", len(pods))
		}
		full = full || len(rest) > 0
		return &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": calicoGVR.GroupVersion().String(), "kind": "GlobalNetworkPolicy",
			"metadata": map[string]any{"name": name, "labels": map[string]any{managedByLabel: managedBy},
				"annotations": map[string]any{"policies.kyverno.io/title": kind}},
			// Without an order, Calico reads it last.
			"spec": map[string]any{"tier": "default", "selector": pods,
				"namespaceSelector": selector, "types": []any{direction}},
		}}
	}
	ps := []*unstructured.Unstructured{
		rule(refuseIn, "Incoming connections are refused in every app namespace", "Ingress", func(n NamespaceNetwork) bool { return n.Separate }),
		rule(refuseOut, "Outgoing connections are refused in every app namespace", "Egress", func(n NamespaceNetwork) bool { return n.Deny }),
	}
	if full {
		return nil, "Calico could also hold one rule for the whole cluster. But so many namespaces stay open here that their names don't fit in it."
	}
	return ps, ""
}

const calicoLongest = 1024 // bytes in a selector

// notIn is a condition in Calico's own language.
func notIn(label string, names []string) string {
	return label + ` not in {"` + strings.Join(names, `", "`) + `"}`
}

// tryOut turns network rules into ones that Calico only reports on.
func tryOut(ps []*unstructured.Unstructured) []*unstructured.Unstructured {
	out := []*unstructured.Unstructured{}
	for _, o := range ps {
		o = o.DeepCopy()
		switch o.GetKind() {
		case "NetworkPolicy":
			o.SetAPIVersion(stagedGVR.GroupVersion().String())
			o.SetKind("StagedKubernetesNetworkPolicy")
		case "GlobalNetworkPolicy":
			o.SetKind("StagedGlobalNetworkPolicy")
		default:
			out = append(out, o)
			continue
		}
		_ = unstructured.SetNestedField(o.Object, "Set", "spec", "stagedAction")
		out = append(out, o)
	}
	return out
}

// whisker tells how to open Calico's page, which shows the connections and what a trial would have
// refused. Its port differs between versions. Both are empty if the page is off.
func (n *Network) whisker() (command, address string) {
	s, ok := n.services["calico-system/whisker"]
	if !ok || len(s.Spec.Ports) == 0 {
		return "", ""
	}
	at, scheme := s.Spec.Ports[0].Port, "http"
	if at == 8443 {
		scheme = "https"
	}
	return fmt.Sprintf("kubectl port-forward -n calico-system service/whisker %d:%d", at, at), fmt.Sprintf("%s://localhost:%d", scheme, at)
}

// mayTryOut says why network rules can't only be tried out here. It's nil if they can.
func (n *Network) mayTryOut() error {
	switch {
	case !n.calicoTrial:
		return errors.New("trying network rules out needs Calico 3.30 or later, with its projectcalico.org/v3 API")
	case n.active:
		return errors.New("your network rules are already on, and a trial would take them off. Remove them in step 1 first, or turn the trial off")
	}
	return nil
}
