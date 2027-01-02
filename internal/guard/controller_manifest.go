package guard

import (
	"cmp"
	"errors"
	"fmt"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// ControllerManifestConfig configures a least-privilege, observe-only Deployment
// running `diamondkube reconcile -every`. All RBAC verbs are strictly read-only.
type ControllerManifestConfig struct {
	Namespace            string
	Name                 string
	Image                string
	Interval             time.Duration
	Brand                string
	EnableLeaderElection bool
	EnableWatch          bool
}

// RenderControllerManifest emits a hardened, read-only multi-document YAML manifest
// (Namespace, ServiceAccount, ClusterRole, ClusterRoleBinding, Deployment) compatible
// with DiamondKube's own restricted Pod Security admission rules.
func RenderControllerManifest(cfg ControllerManifestConfig) (string, error) {
	if strings.TrimSpace(cfg.Image) == "" {
		return "", errors.New("controller manifest requires an explicit container image (prefer a pinned digest)")
	}
	if cfg.Interval < 0 {
		return "", errors.New("controller manifest interval must be positive")
	}
	if cfg.Interval == 0 {
		cfg.Interval = defaultControllerInterval
	}
	brand := cmp.Or(strings.TrimSpace(cfg.Brand), brandDefault)
	ns := cmp.Or(strings.TrimSpace(cfg.Namespace), brand)
	name := cmp.Or(strings.TrimSpace(cfg.Name), brandedName("diamondkube-reconciler", brand))
	labels := map[string]any{
		"app.kubernetes.io/name": name,
		managedByLabel:           managedBy,
	}
	args := []any{
		"reconcile",
		"-every", cfg.Interval.String(),
		"-health-listen", ":9464",
	}
	policyVerbs := []any{"get", "list"}
	if cfg.EnableWatch {
		args = append(args, "-watch")
		policyVerbs = append(policyVerbs, "watch")
	}
	rules := []any{
		map[string]any{
			"apiGroups": []any{""},
			"resources": []any{"namespaces", "pods", "services", "configmaps"},
			"verbs":     []any{"get", "list"},
		},
		map[string]any{
			"apiGroups": []any{"apps", "batch"},
			"resources": []any{"deployments", "statefulsets", "daemonsets", "jobs", "cronjobs"},
			"verbs":     []any{"get", "list"},
		},
		map[string]any{
			"apiGroups": []any{"networking.k8s.io", "policies.kyverno.io", "admissionregistration.k8s.io", "cilium.io", "projectcalico.org", "security.istio.io", "policy.linkerd.io", "security.kubearmor.com"},
			"resources": []any{"networkpolicies", "validatingpolicies", "imagevalidatingpolicies", "generatingpolicies", "validatingadmissionpolicies", "validatingadmissionpolicybindings", "ciliumnetworkpolicies", "ciliumclusterwidenetworkpolicies", "globalnetworkpolicies", "authorizationpolicies", "peerauthentications", "servers", "meshtlsauthentications", "kubearmorpolicies", "kubearmorclusterpolicies", "tracingpolicies", "tracingpoliciesnamespaced"},
			"verbs":     policyVerbs,
		},
	}
	var leaderDocs []map[string]any
	if cfg.EnableLeaderElection {
		args = append(args, "-leader-elect")
		leaderDocs = []map[string]any{
			{
				"apiVersion": "rbac.authorization.k8s.io/v1",
				"kind":       "Role",
				"metadata":   map[string]any{"name": name + "-leader", "namespace": ns, "labels": labels},
				// Namespace-scoped Lease rights only: never grants access to kube-system/diamondkube-mutation.
				"rules": []any{
					map[string]any{
						"apiGroups": []any{"coordination.k8s.io"},
						"resources": []any{"leases"},
						"verbs":     []any{"get", "create", "update", "delete"},
					},
				},
			},
			{
				"apiVersion": "rbac.authorization.k8s.io/v1",
				"kind":       "RoleBinding",
				"metadata":   map[string]any{"name": name + "-leader", "namespace": ns, "labels": labels},
				"roleRef": map[string]any{
					"apiGroup": "rbac.authorization.k8s.io",
					"kind":     "Role",
					"name":     name + "-leader",
				},
				"subjects": []any{
					map[string]any{"kind": "ServiceAccount", "name": name, "namespace": ns},
				},
			},
		}
	}
	docs := []map[string]any{
		{
			"apiVersion": "v1",
			"kind":       "Namespace",
			"metadata": map[string]any{
				"name":   ns,
				"labels": map[string]any{managedByLabel: managedBy},
			},
		},
		{
			"apiVersion": "v1",
			"kind":       "ServiceAccount",
			"metadata":   map[string]any{"name": name, "namespace": ns, "labels": labels},
		},
		{
			"apiVersion": "rbac.authorization.k8s.io/v1",
			"kind":       "ClusterRole",
			"metadata":   map[string]any{"name": name, "labels": labels},
			// Strictly read-only ClusterRole: zero create, update, patch or delete verbs.
			// Leader election uses a separate namespace-scoped Role for Leases only.
			"rules": rules,
		},
		{
			"apiVersion": "rbac.authorization.k8s.io/v1",
			"kind":       "ClusterRoleBinding",
			"metadata":   map[string]any{"name": name, "labels": labels},
			"roleRef": map[string]any{
				"apiGroup": "rbac.authorization.k8s.io",
				"kind":     "ClusterRole",
				"name":     name,
			},
			"subjects": []any{
				map[string]any{"kind": "ServiceAccount", "name": name, "namespace": ns},
			},
		},
		{
			"apiVersion": "apps/v1",
			"kind":       "Deployment",
			"metadata":   map[string]any{"name": name, "namespace": ns, "labels": labels},
			"spec": map[string]any{
				"replicas": 1,
				"selector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": name}},
				"template": map[string]any{
					"metadata": map[string]any{"labels": labels},
					"spec": map[string]any{
						"serviceAccountName": name,
						"securityContext": map[string]any{
							"runAsNonRoot":   true,
							"runAsUser":      65532,
							"seccompProfile": map[string]any{"type": "RuntimeDefault"},
						},
						"containers": []any{
							map[string]any{
								"name":  "reconciler",
								"image": cfg.Image,
								"args":  args,
								"ports": []any{map[string]any{"name": "health", "containerPort": 9464}},
								"securityContext": map[string]any{
									"allowPrivilegeEscalation": false,
									"readOnlyRootFilesystem":   true,
									"runAsNonRoot":             true,
									"capabilities":             map[string]any{"drop": []any{"ALL"}},
								},
								"resources": map[string]any{
									"requests": map[string]any{"cpu": "50m", "memory": "64Mi"},
									"limits":   map[string]any{"cpu": "250m", "memory": "256Mi"},
								},
								"readinessProbe": map[string]any{
									"httpGet":             map[string]any{"path": "/healthz", "port": "health"},
									"initialDelaySeconds": 10,
									"periodSeconds":       30,
								},
								"livenessProbe": map[string]any{
									"httpGet":             map[string]any{"path": "/healthz", "port": "health"},
									"initialDelaySeconds": 30,
									"periodSeconds":       60,
								},
							},
						},
					},
				},
			},
		},
	}
	docs = append(docs, leaderDocs...)
	var out strings.Builder
	for i, doc := range docs {
		if i > 0 {
			out.WriteString("---\n")
		}
		b, err := yaml.Marshal(doc)
		if err != nil {
			return "", fmt.Errorf("marshal %s: %w", doc["kind"], err)
		}
		out.Write(b)
	}
	return out.String(), nil
}
