package play

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
)

// mayNot returns why a request isn't allowed. Whoever tries the demo is the cluster's admin, and only someone who
// acts as another account is limited.
func (c *Cluster) mayNot(a asked, found bool, r *http.Request) error {
	who := r.Header.Get("Impersonate-User")
	if who == "" || !found || a.Kind == "SelfSubjectAccessReview" {
		return nil
	}
	verb := map[string]string{http.MethodGet: "get", http.MethodPost: "create", http.MethodPut: "update", http.MethodPatch: "patch", http.MethodDelete: "delete"}[r.Method]
	if verb == "get" && a.name == "" {
		verb = "list"
	}
	what := a.Resource
	if a.sub != "" {
		what += "/" + a.sub
	}
	if c.may(who, verb, a.Group, what, a.ns, a.name) {
		return nil
	}
	return apierrors.NewForbidden(a.GroupResource(), a.name, fmt.Errorf("user %q cannot %s resource %q in API group %q", who, verb, what, a.Group))
}

// may tells whether an account has a permission, from the roles that it's bound to.
func (c *Cluster) may(who, verb, group, resource, ns, name string) bool {
	if who == "" {
		return true
	}
	const rbac = "rbac.authorization.k8s.io/"
	account := strings.Split(strings.TrimPrefix(who, "system:serviceaccount:"), ":")
	bound := func(b object) bool {
		return slices.ContainsFunc(list(at(b, "subjects")), func(s any) bool {
			return text(s, "kind") == "User" && text(s, "name") == who ||
				text(s, "kind") == "ServiceAccount" && len(account) == 2 && text(s, "namespace") == account[0] && text(s, "name") == account[1]
		})
	}
	gives := func(b object) bool {
		role := c.objects[rbac+"clusterroles"]["/"+text(b, "roleRef", "name")]
		if text(b, "roleRef", "kind") == "Role" {
			role = c.objects[rbac+"roles"][text(b, "metadata", "namespace")+"/"+text(b, "roleRef", "name")]
		}
		has := func(v any, s string) bool {
			l := list(v)
			return slices.Contains(l, any(s)) || slices.Contains(l, any("*"))
		}
		return slices.ContainsFunc(list(at(role, "rules")), func(r any) bool {
			names := list(at(r, "resourceNames"))
			// A name-restricted rule cannot authorize a collection request or creation.
			return (len(names) == 0 || verb != "create" && name != "" && slices.Contains(names, any(name))) &&
				has(at(r, "verbs"), verb) && has(at(r, "apiGroups"), group) && has(at(r, "resources"), resource)
		})
	}
	return slices.ContainsFunc(c.all(rbac+"clusterrolebindings"), func(b object) bool { return bound(b) && gives(b) }) ||
		slices.ContainsFunc(c.all(rbac+"rolebindings"), func(b object) bool {
			return text(b, "metadata", "namespace") == ns && bound(b) && gives(b)
		})
}
