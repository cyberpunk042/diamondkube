//go:build cluster

package guard

import (
	"slices"
	"strings"
	"testing"
)

// A setup from another cluster must lead to a plan that this one accepts, with the names from here.
func TestMoveOnTheCluster(t *testing.T) {
	c, ctx := testCluster(t)
	other := exportRecord()
	other.Policies[0]["metadata"].(map[string]any)["namespace"] = "payments-staging"
	other.Answers = Choices{Profile: Production, Strictness: Progressive, Runtime: RuntimeOff, Network: NetworkApp, Images: ImagesOff, AuditNamespaces: []string{"batch"},
		Links: []Link{{From: "frontend/Deployment/storefront", To: "payments-staging/Deployment/checkout-api", Port: 8443}, {From: "old-shop", To: "payments-staging/Deployment/checkout-api", Port: 8443}},
		Ways:  []Way{{Door: ingressDoor + "nowhere", Host: "shop.example.com", To: "frontend/Deployment/storefront", Port: 8080}}}
	if ok, err := c.Is(ctx, other); err != nil || ok {
		t.Fatal("it must count as another cluster's:", ok, err)
	}
	m, err := c.Move(ctx, other, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Answers.Links)+len(m.Answers.Ways) != 0 {
		t.Errorf("this isn't here: %+v", m.Answers)
	}
	i := slices.IndexFunc(m.Spaces, func(s MoveSpace) bool { return s.Name == "payments-staging" })
	if i < 0 || m.Spaces[i].Like != "payments" {
		t.Fatalf("it should recognise payments: %+v", m.Spaces)
	}
	if m, err = c.Move(ctx, other, map[string]string{"payments-staging": "payments"}, nil); err != nil {
		t.Fatal(err)
	}
	ws, err := c.Workloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f, err := c.Facts(ctx, ws, m.Answers)
	if err != nil {
		t.Fatal(err)
	}
	p, err := BuildPlan(ws, m.Answers, f)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Choices.Links) != 1 || p.Choices.Links[0].To != "payments/Deployment/checkout-api" || strings.Contains(p.YAML, "staging") || strings.Contains(p.YAML, "old-shop") {
		t.Errorf("%+v", p.Choices.Links)
	}
}
