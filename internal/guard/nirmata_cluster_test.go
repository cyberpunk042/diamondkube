//go:build cluster

package guard

import (
	"strings"
	"testing"
	"time"
)

// With no Nirmata agent, step 2 must stay quiet about it, and the scan must not fail.
func TestNirmataCheckQuiet(t *testing.T) {
	c, ctx := testCluster(t)
	if c.remediator(ctx) {
		t.Skip("a Nirmata agent is set up on this cluster")
	}
	ws, err := c.Workloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if x := c.nirmataCheck(ctx, ws); x.Title != "" {
		t.Errorf("with no agent, step 2 should say nothing: %+v", x)
	}
	if agentRunning(ws) {
		t.Error("no agent runs here, yet its pods were found")
	}
	if _, err := c.Scan(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Check(ctx); err != nil {
		t.Fatal(err)
	}
}

// TestNirmataCheckSeesOne installs the Remediator kind with a throwaway CRD, then one
// Remediator, and checks that step 2 says what it is. No agent needs to run: the point is
// that DiamondKube recognises the setup, and warns while its pods are absent.
func TestNirmataCheckSeesOne(t *testing.T) {
	c, ctx := testCluster(t)
	const crd = `{"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": {"name": "remediators.serviceagents.nirmata.io"}, "spec": {"group": "serviceagents.nirmata.io", "names": {"kind": "Remediator", "listKind": "RemediatorList", "plural": "remediators", "singular": "remediator"}, "scope": "Namespaced", "versions": [{"name": "v1alpha1", "schema": {"openAPIV3Schema": {"type": "object", "properties": {"spec": {"type": "object", "x-kubernetes-preserve-unknown-fields": true}}}}, "served": true, "storage": true}]}}`
	kubectl(t, crd, "apply", "-f", "-")
	t.Cleanup(func() { kubectl(t, "", "delete", "-f", "-") })
	// The API server serves a new kind within seconds of its CRD.
	for range 30 {
		if c.serves(remediatorGVR) {
			break
		}
		time.Sleep(time.Second)
	}
	if !c.serves(remediatorGVR) {
		t.Skip("the API server hasn't served the new kind yet")
	}
	kubectl(t, `{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "nirmata"}}`, "apply", "-f", "-")
	t.Cleanup(func() { kubectl(t, "", "delete", "namespace", "nirmata", "--wait=false") })
	kubectl(t, `{"apiVersion": "serviceagents.nirmata.io/v1alpha1", "kind": "Remediator", "metadata": {"name": "test", "namespace": "nirmata"}, "spec": {"environment": {"type": "localCluster"}}}`, "apply", "-f", "-")
	t.Cleanup(func() { kubectl(t, "", "delete", "-n", "nirmata", "remediator", "test") })
	if !c.remediator(ctx) {
		t.Fatal("the Remediator is there, but remediator didn't see it")
	}
	ws, err := c.Workloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	x := c.nirmataCheck(ctx, ws)
	if x.Title == "" || !strings.Contains(x.Detail, "Nirmata") {
		t.Fatalf("step 2 doesn't mention the agent: %+v", x)
	}
	if x.Status != "warn" {
		t.Errorf("with no agent running, the status should be warn, got %s", x.Status)
	}
	if !strings.Contains(x.Help, "helm install nirmata-agent") {
		t.Errorf("the help has no install command: %s", x.Help)
	}
}
