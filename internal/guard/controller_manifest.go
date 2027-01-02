package guard

import (
	"cmp"
	"errors"
	"fmt"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/util/validation"
	"slices"
	"strings"
	"time"

	"sigs.k8s.io/yaml"
)

// ControllerManifestConfig configures a least-privilege, observe-only Deployment
// running `diamondkube reconcile -every`. Policy RBAC is strictly read-only; optional leadership uses a separate Lease Role.
type ControllerManifestConfig struct {
	Namespace            string
	Name                 string
	Image                string
	Interval             time.Duration
	Brand                string
	EnableLeaderElection bool
	EnableWatch          bool
	ConfigSecret         string // existing Secret containing intent.yaml and optional diamondkube.yaml
	StatePVC             string // existing claim, or generate a dedicated claim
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
	secret := cmp.Or(cfg.ConfigSecret, name+"-config")
	claim := cmp.Or(cfg.StatePVC, name+"-state")
	for _, value := range []string{ns, name, brand} {
		if errs := validation.IsDNS1123Label(value); len(errs) > 0 {
			return "", fmt.Errorf("invalid controller name/namespace %q: %s", value, strings.Join(errs, "; "))
		}
	}
	for _, value := range []string{secret, claim} {
		if errs := validation.IsDNS1123Subdomain(value); len(errs) > 0 {
			return "", fmt.Errorf("invalid controller Secret/PVC name %q: %s", value, strings.Join(errs, "; "))
		}
	}
	if cfg.EnableLeaderElection && ns == "kube-system" {
		return "", errors.New("controller leadership must not use kube-system")
	}
	labels := map[string]any{
		"app.kubernetes.io/name": name,
		managedByLabel:           managedBy,
	}
	args := []any{
		"reconcile", "-in-cluster",
		"-intent", "/etc/diamondkube/intent.yaml",
		"-file", "/etc/diamondkube/diamondkube.yaml",
		"-state-file", "/var/lib/diamondkube/controller-state.json",
		"-evidence-dir", "/var/lib/diamondkube/evidence",

		"-every", cfg.Interval.String(),
		"-health-listen", ":9464",
	}

	if cfg.EnableWatch {
		args = append(args, "-watch")

	}
	// Keep policy groups and resources paired: no cross-group permission expansion.
	groups := map[string][]string{
		"":                             {"namespaces", "pods", "services", "configmaps", "nodes", "serviceaccounts"},
		"apps":                         {"deployments", "statefulsets", "daemonsets", "replicasets"},
		"batch":                        {"jobs", "cronjobs"},
		"rbac.authorization.k8s.io":    {"rolebindings", "clusterrolebindings"},
		"discovery.k8s.io":             {"endpointslices"},
		"networking.k8s.io":            {"ingressclasses"},
		"admissionregistration.k8s.io": {"validatingwebhookconfigurations", "mutatingwebhookconfigurations"},
		"apiregistration.k8s.io":       {"apiservices"},
		"networking.istio.io":          {"virtualservices", "gateways"},
		"monitoring.coreos.com":        {"servicemonitors", "podmonitors"},
		"projectcalico.org":            {"networkpolicies"},
		"gateway.networking.k8s.io":    {"gateways", "gatewayclasses", "grpcroutes"},
		"apiextensions.k8s.io":         {"customresourcedefinitions"},
		"policies.kyverno.io":          {"policyexceptions"},
		"crd.projectcalico.org":        {"globalnetworkpolicies", "networkpolicies"},
	}
	for _, gvr := range gvrs {
		groups[gvr.Group] = append(groups[gvr.Group], gvr.Resource)
	}
	for _, gvr := range []schema.GroupVersionResource{admitGVR, trivyGVR, kubescapeGVR, postgresGVR} {
		groups[gvr.Group] = append(groups[gvr.Group], gvr.Resource)
	}
	for _, setting := range toolSettings {
		groups[setting.gvr.Group] = append(groups[setting.gvr.Group], setting.gvr.Resource)
	}
	keys := make([]string, 0, len(groups))
	for group := range groups {
		keys = append(keys, group)
	}
	slices.Sort(keys)
	var rules []any
	for _, group := range keys {
		resources := groups[group]
		slices.Sort(resources)
		rules = append(rules, map[string]any{"apiGroups": []string{group}, "resources": slices.Compact(resources), "verbs": []string{"get", "list"}})
	}
	if cfg.EnableWatch {
		for _, target := range DefaultWatchTargets() {
			rules = append(rules, map[string]any{"apiGroups": []string{target.GVR.Group}, "resources": []string{target.GVR.Resource}, "verbs": []string{"watch"}})
		}
	}
	var leaderDocs []map[string]any
	if cfg.EnableLeaderElection {
		args = append(args, "-leader-elect", "-leader-namespace", ns)
		leaderDocs = []map[string]any{
			{
				"apiVersion": "rbac.authorization.k8s.io/v1",
				"kind":       "Role",
				"metadata":   map[string]any{"name": name + "-leader", "namespace": ns, "labels": labels},
				// Namespace-scoped Lease rights only: never grants access to kube-system/diamondkube-mutation.
				"rules": []any{
					map[string]any{
						"apiGroups":     []any{"coordination.k8s.io"},
						"resources":     []any{"leases"},
						"verbs":         []any{"get", "update", "delete"},
						"resourceNames": []string{LeaderLeaseName},
					},
					map[string]any{
						"apiGroups": []any{"coordination.k8s.io"},
						"resources": []any{"leases"},
						"verbs":     []any{"create"},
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
				"strategy": map[string]any{"type": "Recreate"},
				"selector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": name}},
				"template": map[string]any{
					"metadata": map[string]any{"labels": labels},
					"spec": map[string]any{
						"serviceAccountName":           name,
						"automountServiceAccountToken": true,
						"volumes": []any{
							map[string]any{"name": "config", "secret": map[string]any{"secretName": secret, "defaultMode": 288}},
							map[string]any{"name": "state", "persistentVolumeClaim": map[string]any{"claimName": claim}},
						},
						"securityContext": map[string]any{
							"runAsNonRoot":   true,
							"runAsUser":      65532,
							"runAsGroup":     65532,
							"fsGroup":        65532,
							"seccompProfile": map[string]any{"type": "RuntimeDefault"},
						},
						"containers": []any{
							map[string]any{
								"name":  "reconciler",
								"image": cfg.Image,
								"args":  args,
								"volumeMounts": []any{
									map[string]any{"name": "config", "mountPath": "/etc/diamondkube", "readOnly": true},
									map[string]any{"name": "state", "mountPath": "/var/lib/diamondkube"},
								},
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
								"startupProbe": map[string]any{"httpGet": map[string]any{"path": "/livez", "port": "health"}, "periodSeconds": 10, "failureThreshold": 30},
								"livenessProbe": map[string]any{
									"httpGet":             map[string]any{"path": "/livez", "port": "health"},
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
	if cfg.StatePVC == "" {
		docs = append(docs, map[string]any{
			"apiVersion": "v1", "kind": "PersistentVolumeClaim",
			"metadata": map[string]any{"name": claim, "namespace": ns, "labels": labels},
			"spec":     map[string]any{"accessModes": []string{"ReadWriteOnce"}, "resources": map[string]any{"requests": map[string]string{"storage": "1Gi"}}},
		})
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
