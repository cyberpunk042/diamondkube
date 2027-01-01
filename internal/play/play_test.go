package play_test

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cyberpunk042/diamondkube/internal/guard"
	"github.com/cyberpunk042/diamondkube/internal/play"
)

// connect starts a pretend cluster, and connects to it the way DiamondKube does to a real one.
func connect(t *testing.T) (*guard.Cluster, context.Context) {
	t.Helper()
	c, err := play.New()
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(c)
	t.Cleanup(s.Close)
	file := filepath.Join(t.TempDir(), "kubeconfig")
	if err := os.WriteFile(file, play.Kubeconfig(s.URL), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := guard.Connect(file, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(stop)
	return g, ctx
}

// The demo starts with everything that the wizard needs, and with something to find.
func TestDemoCluster(t *testing.T) {
	t.Parallel()
	g, ctx := connect(t)
	items, err := g.Check(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(items, func(i guard.CheckItem) bool {
		return i.Title == "Mutation lock permissions" && i.Status == "pass"
	}) {
		t.Error("the wizard did not confirm mutation lock permissions")
	}
	for _, i := range items {
		if i.Status != "pass" && i.Title != "Policies of an old kind" { // see legacy_test.go
			t.Errorf("%s: %s: %s", i.Status, i.Title, i.Detail)
		}
	}
	o, err := g.Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if o.Workloads != 10 || o.Nodes != 3 || !o.Kyverno.Ready || !o.Keeper.Ready || o.Scanner == "" || len(o.Pieces) == 0 {
		t.Errorf("%+v", o)
	}
	v, err := g.Vulnerabilities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v.Apps[0].Name != "product-search" || v.Apps[0].Exploited == 0 {
		t.Errorf("the app that attackers can break into isn't first: %+v", v.Apps[0])
	}
	ai, err := g.AIApps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(ai.Apps, func(a guard.AIApp) bool { return a.Name == "helper" && a.Three }) || !slices.ContainsFunc(ai.Apps, func(a guard.AIApp) bool { return a.Name == "models" && len(a.Problems) == 1 }) {
		t.Errorf("the agent that holds a password, or the open model: %+v", ai.Apps)
	}
	// Its address is only in a secret, so no setting shows this connection.
	live, err := g.LiveConnections(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(live.Links, func(l guard.Link) bool {
		return strings.HasSuffix(l.From, "/checkout-api") && strings.HasSuffix(l.To, "/shop-db") && l.Port == 5432
	}) {
		t.Errorf("the hidden connection is missing: %+v", live)
	}
}

// The whole way: attacks get through, then the rules stop them, and Undo takes the rules away again.
func TestSetup(t *testing.T) {
	t.Parallel()
	g, ctx := connect(t)
	ch := guard.Choices{Profile: guard.Production, Strictness: guard.Progressive, Runtime: guard.RuntimeBlock, Network: guard.NetworkSeparate, ScanFirst: guard.ScanFirstOn, Lock: guard.LockOn}
	ws, err := g.Workloads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f, err := g.Facts(ctx, ws, ch)
	if err != nil {
		t.Fatal(err)
	}
	p, err := guard.BuildPlan(ws, ch, f)
	if err != nil {
		t.Fatal(err)
	}
	before, _, err := g.Apply(ctx, ch, p.Digest, func(guard.Event) {})
	if err != nil {
		t.Fatal(err)
	}
	for name, prove := range map[string]func(context.Context) ([]guard.Proof, error){"rules": g.Prove, "network": g.ProveNetwork, "runtime": g.ProveRuntime} {
		l, err := prove(ctx)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		blocked := 0
		for _, x := range l {
			switch x.Outcome {
			case "blocked":
				blocked++
			case "absent", "not-tested":
			default:
				t.Errorf("%s: %+v", name, x)
			}
		}
		if blocked < 5 {
			t.Errorf("%s: only %d attacks were blocked: %+v", name, blocked, l)
		}
	}
	if err := g.Restore(ctx, before); err != nil {
		t.Fatal(err)
	}
	if o, err := g.Scan(ctx); err != nil || o.Managed != 0 {
		t.Errorf("Undo left something behind: %+v, %v", o, err)
	}
}
