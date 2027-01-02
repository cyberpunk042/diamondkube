package guard

import (
	"strings"
	"testing"
	"time"
)

func TestRenderControllerManifest(t *testing.T) {
	t.Parallel()
	if _, err := RenderControllerManifest(ControllerManifestConfig{}); err == nil {
		t.Fatal("expected missing image error")
	}
	if _, err := RenderControllerManifest(ControllerManifestConfig{Image: "img:1", Interval: -time.Second}); err == nil {
		t.Fatal("expected negative interval error")
	}
	doc, err := RenderControllerManifest(ControllerManifestConfig{
		Image:    "ghcr.io/cyberpunk042/diamondkube:v0.1.0@sha256:" + strings.Repeat("a", 64),
		Interval: 2 * time.Minute,
		Brand:    "acme",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"kind: Namespace",
		"kind: ServiceAccount",
		"kind: ClusterRole",
		"kind: ClusterRoleBinding",
		"kind: Deployment",
		"kind: PersistentVolumeClaim",
		"- -in-cluster",
		"/etc/diamondkube/intent.yaml",
		"/etc/diamondkube/diamondkube.yaml",
		"/var/lib/diamondkube/controller-state.json",
		"/var/lib/diamondkube/evidence",
		"secretName: acme-reconciler-config",
		"claimName: acme-reconciler-state",
		"type: Recreate",
		"fsGroup: 65532",
		"path: /livez",
		"replicasets",
		"serviceaccounts",
		"name: acme-reconciler",
		"namespace: acme",
		"runAsNonRoot: true",
		"readOnlyRootFilesystem: true",
		"allowPrivilegeEscalation: false",
		"RuntimeDefault",
		"- 2m0s",
		":9464",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("manifest missing %q:\n%s", want, doc)
		}
	}
	// RBAC must stay strictly read-only.
	for _, verb := range []string{"- create", "- update", "- patch", "- delete", "- '*'", "- \"*\""} {
		if strings.Contains(doc, verb) {
			t.Errorf("observe-only manifest must not grant write verb %q:\n%s", verb, doc)
		}
	}

	// Leader election adds a namespace-scoped Role for leases without touching the ClusterRole.
	// Watch adds only the read-only watch verb on policy resources.
	leDoc, err := RenderControllerManifest(ControllerManifestConfig{
		Image:                "ghcr.io/cyberpunk042/diamondkube:v0.1.0",
		Brand:                "acme",
		EnableLeaderElection: true,
		EnableWatch:          true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"- -leader-elect", "- -watch", "- watch", "kind: Role\n", "kind: RoleBinding\n", "name: acme-reconciler-leader", "coordination.k8s.io", "- -leader-namespace", LeaderLeaseName} {
		if !strings.Contains(leDoc, want) {
			t.Errorf("leader-election+watch manifest missing %q:\n%s", want, leDoc)
		}
	}
	for _, verb := range []string{"- patch", "- \"*\"", "- '*'"} {
		if strings.Contains(leDoc, verb) {
			t.Errorf("manifest must not grant %q:\n%s", verb, leDoc)
		}
	}
}

func TestRenderControllerExistingInputs(t *testing.T) {
	doc, err := RenderControllerManifest(ControllerManifestConfig{Image: "img:1", ConfigSecret: "existing-config", StatePVC: "existing-state"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"secretName: existing-config", "claimName: existing-state"} {
		if !strings.Contains(doc, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, forbidden := range []string{"kind: PersistentVolumeClaim", "kind: Secret", "- secrets\n", "- nodes/proxy", "- pods/exec", "- pods/portforward", "- -apply"} {
		if strings.Contains(doc, forbidden) {
			t.Errorf("unexpected %s", forbidden)
		}
	}
	if _, err := RenderControllerManifest(ControllerManifestConfig{Image: "img:1", Namespace: "kube-system", EnableLeaderElection: true}); err == nil {
		t.Fatal("expected unsafe lease namespace rejection")
	}
}
