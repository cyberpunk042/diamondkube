//go:build cluster

package guard

import (
	"os"
	"testing"
)

// The same cluster, before and after its rules. What the report says must follow.
func TestReportOnTheCluster(t *testing.T) {
	c, ctx := testCluster(t)
	kubectl(t, "", "create", "namespace", "report-here")
	defer kubectl(t, "", "delete", "namespace", "report-here", "--wait=false")
	kubectl(t, `
apiVersion: v1
kind: Pod
metadata: {name: weak, namespace: report-here}
spec: {containers: [{name: c, image: "registry.k8s.io/pause:3.10", securityContext: {privileged: true}}]}
`, "apply", "-f", "-")
	look := func() map[string]Control {
		t.Helper()
		r, err := c.Report(ctx, false)
		if err != nil {
			t.Fatal(err)
		}
		if r.UID == "" || len(r.Attempts) != len(r.Spaces)*(len(dangers)+1) {
			t.Errorf("%d attempts in %d namespaces, of cluster %q", len(r.Attempts), len(r.Spaces), r.UID)
		}
		out := map[string]Control{}
		for _, s := range r.Standards {
			for _, x := range s.Controls {
				if _, twice := out[s.ID+" "+x.ID]; twice || x.Asks == "" || len(x.Facts) == 0 && x.Left == "" {
					t.Errorf("%s %s: twice, or empty", s.ID, x.ID)
				}
				out[s.ID+" "+x.ID] = x
			}
		}
		if n := len(out); n != 34+7+15 {
			t.Errorf("%d points", n)
		}
		if name := os.Getenv("DIAMONDKUBE_TEST_REPORT"); name != "" {
			b, err := r.Page()
			if err != nil {
				t.Fatal(err)
			}
			_ = os.WriteFile(name, b, 0o600)
		}
		return out
	}
	is := func(l map[string]Control, id, want string) {
		t.Helper()
		if x := l["cis "+id]; x.Status != want {
			t.Errorf("%s: %s, not %s. %v", id, x.Status, want, x.Facts)
		}
	}
	before := look()
	is(before, "5.2.2", NotMet)
	is(before, "5.2.1", NotMet)

	apply(t, c, ctx, Choices{Profile: Production, Strictness: Enforce})
	after := look()
	is(after, "5.2.1", Met)
	is(after, "5.2.2", Partly) // nobody can start one, but one still runs
	is(after, "5.2.3", Met)
	kubectl(t, "", "delete", "pod", "-n", "report-here", "weak", "--now")
	is(look(), "5.2.2", Met)
}
