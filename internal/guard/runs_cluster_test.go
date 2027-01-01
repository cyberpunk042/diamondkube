//go:build cluster

package guard

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// nightly has no labels on its pods, like many real ones. It makes one folder at once, and one only near its end.
const nightly = `{"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "jobs-test"}}
{"apiVersion": "batch/v1", "kind": "CronJob", "metadata": {"name": "nightly", "namespace": "jobs-test"}, "spec": {"schedule": "0 0 29 2 *",
  "jobTemplate": {"spec": {"backoffLimit": 0, "template": {"spec": {"restartPolicy": "Never", "containers": [{"name": "report", "image": "docker.io/rancher/mirrored-library-busybox:1.38.0",
    "command": ["sh", "-c", "set -e; mkdir -p /var/early/a; echo x > /var/early/a/1; sleep 8; mkdir -p /var/late/b; echo x > /var/late/b/2; sleep 8"]}]}}}}}}`

// Nobody can look inside a job that finished, so the fix has to come from a look while it runs.
func TestFixesForJobs(t *testing.T) {
	c, ctx := testCluster(t)
	kubectl(t, nightly, "apply", "-f", "-")
	t.Cleanup(func() { kubectl(t, "", "delete", "namespace", "jobs-test") })
	ch := Choices{Profile: Production, Strictness: Enforce}
	fix := func(jobs *Runs) (Fix, string) {
		t.Helper()
		l, err := c.Fixes(ctx, ch, jobs)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range l {
			if x.Name == "nightly" {
				s := ""
				for _, y := range x.Changes {
					s += y.Level + " " + y.Rule + ": " + y.Text + "\n"
				}
				return x, s
			}
		}
		t.Fatal("no fix for nightly")
		return Fix{}, ""
	}
	if x, s := fix(nil); !x.Waits || !strings.Contains(s, "isn't running right now") {
		t.Errorf("it never ran, so a look inside would help: %v\n%s", x.Waits, s)
	}

	r := &Runs{}
	begin, cancel := context.WithCancel(ctx)
	if err := c.WaitForRuns(begin, r, []string{"jobs-test/CronJob/nightly"}); err != nil {
		t.Fatal(err)
	}
	cancel() // the click that began it is over, but the waiting goes on
	t.Cleanup(r.Stop)
	kubectl(t, "", "create", "job", "-n", "jobs-test", "--from=cronjob/nightly", "nightly-look")
	var last JobRun
	for range 90 {
		l, _ := r.States()
		if l[0] != last {
			last = l[0]
			t.Logf("%s: %s", last.State, last.Text)
		}
		if last.State == runSeen || last.State == runMissed {
			break
		}
		time.Sleep(time.Second)
	}
	if last.State != runSeen || last.Schedule != "0 0 29 2 *" {
		t.Fatalf("%+v", last)
	}
	for range 20 { // it saw the only job, so it's done
		if _, until := r.States(); until == "" {
			break
		}
		time.Sleep(time.Second / 2)
	}
	if _, until := r.States(); until != "" {
		t.Error("it still waits, until", until)
	}

	x, s := fix(r)
	t.Logf("%s\n%s", s, x.Patch)
	for _, want := range []string{"mountPath: /var/early", "mountPath: /var/late", "mountPath: /tmp"} {
		if !strings.Contains(x.Patch, want) {
			t.Errorf("the patch has no %s", want)
		}
	}
	if x.Waits || len(x.Left) > 0 || x.Accepted != "yes" || !strings.Contains(s, "during a whole run") {
		t.Errorf("waits %v, left %v, accepted %s %s", x.Waits, x.Left, x.Accepted, x.Problem)
	}
	if x, s := fix(nil); !x.Waits || !strings.Contains(s, "isn't running right now") {
		t.Errorf("a finished pod shows nothing by itself: %v\n%s", x.Waits, s)
	}

	// The fixed job does all its work while the rules are on.
	dir := t.TempDir()
	files, err := SaveFixes(dir, []Fix{x})
	if err != nil {
		t.Fatal(err)
	}
	apply(t, c, ctx, ch)
	kubectl(t, "", "patch", "-n", "jobs-test", "cronjob", "nightly", "--patch-file", filepath.Join(dir, files[x.File]))
	kubectl(t, "", "create", "job", "-n", "jobs-test", "--from=cronjob/nightly", "nightly-fixed")
	kubectl(t, "", "wait", "-n", "jobs-test", "--for=condition=complete", "job/nightly-fixed", "--timeout=60s")
	if ws, err := c.Workloads(ctx); err != nil {
		t.Fatal(err)
	} else {
		for _, w := range ws {
			if w.Name == "nightly" && len(r.of(w)) > 0 {
				t.Error("what we saw was about the old version of the job")
			}
		}
	}
}
