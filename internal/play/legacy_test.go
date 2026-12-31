package play_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/cyberpunk042/diamondkube/internal/guard"
)

// The demo has policies that its Kyverno doesn't run any more. Their new ones can be tried, put in, and taken out.
func TestDemoOldPolicies(t *testing.T) {
	t.Parallel()
	g, ctx := connect(t)
	line := func() guard.CheckItem {
		t.Helper()
		items, err := g.Check(ctx)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(items, func(i guard.CheckItem) bool { return i.Title == "Policies of an old kind" })
		if i < 0 {
			t.Fatal("step 2 doesn't mention them")
		}
		return items[i]
	}
	if x := line(); x.Status != "fail" || !strings.Contains(x.Detail, "3 policies") || !strings.Contains(x.Detail, "1 should block") {
		t.Errorf("%+v", x)
	}
	r, err := g.Retired(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Dead || r.Policies != 3 || r.Blocking != 1 || len(r.Rules) != 4 {
		t.Fatalf("%+v", r)
	}
	var ids []string
	for _, x := range r.Rules {
		if (len(x.New) == 0) != (x.Why != "") {
			t.Errorf("neither a policy nor a reason, or both: %+v", x)
		}
		for _, n := range x.New {
			ids = append(ids, x.ID)
			if n.State != "" || n.Looked != 10 || n.Unseen != "" || (x.Policy == "limit-memory") != (len(n.Refused) > 0) {
				t.Errorf("%+v", n)
			}
		}
	}
	if len(ids) != 3 {
		t.Fatal(ids)
	}
	if _, err := g.Replace(ctx, []string{"ClusterPolicy/add-team-label/add-team"}, true); err == nil {
		t.Error("there's no new policy for that rule")
	}
	state := func(r *guard.Retired) (out []string) {
		for _, x := range r.Rules {
			for _, n := range x.New {
				out = append(out, n.State+map[bool]string{true: " and acts"}[n.Acts])
			}
		}
		return out
	}
	for _, x := range []struct {
		report bool
		want   []string
		detail string
	}{
		{true, []string{"here", "here", "here"}, "2 policies"},                     // one that only reports doesn't replace one that blocked
		{false, []string{"here and acts", "here and acts", "here"}, "1 policy of"}, // the one that changes objects is left
	} {
		if r, err = g.Replace(ctx, ids, x.report); err != nil {
			t.Fatal(err)
		}
		if got := state(r); !slices.Equal(got, x.want) {
			t.Errorf("only to report %v: %q", x.report, got)
		}
		if l := line(); !strings.Contains(l.Detail, x.detail) {
			t.Errorf("%+v", l)
		}
	}
	if r, err = g.Unreplace(ctx, ids); err != nil {
		t.Fatal(err)
	}
	if got := state(r); !slices.Equal(got, []string{"", "", ""}) {
		t.Errorf("%q", got)
	}
}
