package guard

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"k8s.io/client-go/util/exec"
	"sigs.k8s.io/yaml"
)

func TestWrittenTo(t *testing.T) {
	t.Parallel()
	// The image has files in these folders.
	old := func(dir string) bool {
		for _, f := range []string{"/app/app.py", "/etc/nginx/nginx.conf", "/var/lib/dpkg/status", "/usr/bin/python"} {
			if strings.HasPrefix(f, strings.TrimSuffix(dir, "/")+"/") {
				return true
			}
		}
		return false
	}
	mounts := []string{"/proc", "/dev", "/etc/hosts", "/run/secrets/kubernetes.io/serviceaccount", "/data/db"}
	for _, x := range []struct {
		files   string
		folders string
		stuck   string
	}{
		{"", "", ""},
		{"/tmp/cache/last /tmp/x", "/tmp", ""},
		{"/tmp/x /tmp/cache/a/b", "/tmp", ""},
		{"/etc/hosts /dev/x /proc/y /data/db/z", "", ""}, // mounts
		{"/var/cache/nginx/a/b /var/cache/nginx/c", "/var/cache/nginx", ""},
		{"/var/lib/app/state/x", "/var/lib/app", ""},
		{"/app/data.db", "", "/app/data.db"}, // next to the program
		{"/app/cache/x/y", "/app/cache", ""}, // below it, in a folder of its own
		{"/app/__pycache__/app.pyc /usr/lib/python/__pycache__/x.pyc", "", ""},
		{"/run/app.pid", "", "/run/app.pid"}, // the service account is mounted below /run
		{"/pid", "", "/pid"},
		{"/product_name /product_uuid /etc/mtab", "", ""}, // from the cluster
		{"/tmp2/a\x1b[31m/x", "", "/tmp2/a\x1b[31m/x"},
		{"/odd\x1b[31m/x", "", "/odd\x1b[31m/x"},
	} {
		folders, stuck := writtenTo(strings.Fields(x.files), mounts, old)
		if strings.Join(folders, " ") != x.folders || strings.Join(stuck, " ") != x.stuck {
			t.Errorf("%q: folders %q, stuck %q", x.files, folders, stuck)
		}
	}
}

func TestListensLow(t *testing.T) {
	t.Parallel()
	line := func(port, state string) string {
		return "  sl  local_address rem_address   st\n   0: 00000000:" + port + " 00000000:0000 " + state + " 00000000:00000000\n"
	}
	if !listensLow(line("0050", "0A")) || listensLow(line("1F90", "0A")) || listensLow(line("0050", "01")) || listensLow("") {
		t.Error("ports are misread")
	}
}

func brokenBy(t *testing.T, w Workload) []Finding {
	t.Helper()
	var out []Finding
	for _, r := range Rules {
		ok, err := r.Passes(w.Pod)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			out = append(out, Finding{Rule: r.ID})
		}
	}
	return out
}

func TestWriteFix(t *testing.T) {
	t.Parallel()
	const day = 24 * time.Hour
	digest := "sha256:" + strings.Repeat("a", 64)
	watched := func(l looked) evidence {
		l.ok = true
		return evidence{containers: map[string]looked{"a": l}, digests: map[string]string{}, running: map[string]bool{}}
	}
	for _, x := range []struct {
		name     string
		kind     string
		pod      string
		e        evidence
		left     string // rules
		contains []string
		not      []string
		text     string // one change must say this
		levels   string // rule=level, in order
	}{
		{"root, watched for long", "Deployment", `{containers: [{name: a, image: "x:1"}]}`,
			watched(looked{user: 0, ran: 3 * day, folders: []string{"/tmp", "/var/cache/app"}}), "",
			[]string{"runAsUser: 10001", "mountPath: /var/cache/app", "mountPath: /tmp", "readOnlyRootFilesystem: true", "allowPrivilegeEscalation: false"}, []string{"sysctls", "fsGroup", "image:"}, "",
			"no-root=check no-privilege-gain=ready read-only-files=ready"},
		{"not watched", "CronJob", `{containers: [{name: a, image: "x:1", securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false}}]}`,
			evidence{}, "", []string{"jobTemplate:", "mountPath: /tmp"}, []string{"runAs"}, "", "read-only-files=check"},
		{"a job that has run for days", "Job", `{containers: [{name: a, image: "x:1", securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false}}]}`,
			watched(looked{user: 1000, ran: 3 * day}), "", []string{"template:", "mountPath: /tmp"}, []string{"runAs"}, "nothing else it wrote in the 3 days", "read-only-files=ready"},
		{"a job that we watched for a whole run", "CronJob", `{containers: [{name: a, image: "x:1", securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false}}]}`,
			watched(looked{user: 1000, ran: time.Minute, folders: []string{"/var/report"}, run: "We looked inside 4 times during a whole run, which took 2 minutes"}), "", []string{"jobTemplate:", "mountPath: /var/report"}, []string{"runAs"}, "4 times during a whole run", "read-only-files=check"},
		{"the copy that a job used last", "CronJob", `{containers: [{name: a, image: "x:latest", securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true}}]}`,
			evidence{digests: map[string]string{"x:latest": digest}, running: map[string]bool{"x:latest": true}, past: true}, "", []string{"image: x@" + digest}, nil, "its last run used", "fixed-image-version=ready"},
		{"writes next to its program", "Deployment", `{containers: [{name: a, image: "x:1", securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false}}]}`,
			watched(looked{user: 5, ran: 3 * day, stuck: []string{"/app/db"}}), "read-only-files", nil, nil, "", "read-only-files=yours"},
		{"root, and writes where only root can", "Deployment", `{containers: [{name: a, image: "x:1", securityContext: {allowPrivilegeEscalation: false}}]}`,
			watched(looked{user: 0, ran: 3 * day, stuck: []string{"/etc/x"}}), "read-only-files", []string{"hostUsers: false"}, []string{"runAs"}, "", "no-root=check read-only-files=yours"},
		{"root, on nodes that are too old for users of its own", "Deployment", `{containers: [{name: a, image: "x:1", securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true}}]}`,
			evidence{containers: map[string]looked{"a": {ok: true, stuck: []string{"/etc/x"}}}, noOwnUsers: "the node n needs Linux 6.3 or later for it"}, "no-root", nil, nil, "It can't get users of its own instead: the node n needs Linux 6.3", "no-root=yours"},
		{"already an ordinary user", "Deployment", `{containers: [{name: a, image: "x:1", securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true}}]}`,
			watched(looked{user: 1000}), "", []string{"runAsUser: 1000", "runAsNonRoot: true"}, []string{"volumes"}, "", "no-root=ready"},
		{"a user with only a name", "Deployment", `{containers: [{name: a, image: "x:1", securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true}}]}`,
			evidence{containers: map[string]looked{"a": {user: -1}}, users: map[string]imageUser{"x:1": {true, "node"}}}, "no-root", nil, nil, "", "no-root=yours"},
		{"a low port and stored files", "StatefulSet", `{securityContext: {sysctls: [{name: net.core.somaxconn, value: "9"}]}, containers: [{name: a, image: "x:1", securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true}}], volumes: [{name: d, persistentVolumeClaim: {claimName: d}}]}`,
			watched(looked{user: 0, lowPort: true}), "", []string{"ip_unprivileged_port_start", "net.core.somaxconn", "fsGroup: 10001"}, nil, "", "no-root=check"},
		{"full control", "Deployment", `{containers: [{name: a, image: "x:1", securityContext: {privileged: true, runAsNonRoot: true, readOnlyRootFilesystem: true}}]}`,
			evidence{}, "no-privileged no-privilege-gain", nil, nil, "", "no-privileged=yours no-privilege-gain=yours"},
		{"extra rights", "Deployment", `{containers: [{name: a, image: "x:1", securityContext: {capabilities: {add: [NET_ADMIN]}, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true}}]}`,
			evidence{}, "", []string{"hostUsers: false"}, []string{"runAs", "securityContext"}, "only work for root. So it stays root, but only inside its own pod", "no-root=check"},
		{"latest, running", "Deployment", `{containers: [{name: a, image: "reg:5000/x", securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true}}]}`,
			evidence{digests: map[string]string{"reg:5000/x": digest}, running: map[string]bool{"reg:5000/x": true}}, "", []string{"image: reg:5000/x@" + digest}, nil, "", "fixed-image-version=ready"},
		{"latest, not found", "Deployment", `{containers: [{name: a, image: "x:latest", securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true}}]}`,
			evidence{}, "fixed-image-version", nil, nil, "", "fixed-image-version=yours"},
		{"the node's network and files", "CronJob", `{hostNetwork: true, containers: [{name: a, image: "x:latest", ports: [{containerPort: 80, hostPort: 80, protocol: TCP}], securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true}}], volumes: [{name: p, hostPath: {path: /proc}}]}`,
			evidence{digests: map[string]string{"x:latest": digest}}, "no-host-files", []string{"hostNetwork: null", "hostPort: null", "image: x@" + digest, "Still to solve by hand: no-host-files"}, []string{"hostPath"}, "",
			"no-host-access=check no-host-files=yours fixed-image-version=check"},
		{"an agent on every node", "DaemonSet", `{hostNetwork: true, containers: [{name: a, image: "x:1", securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true}}]}`,
			evidence{}, "no-host-access", nil, nil, "", "no-host-access=yours"},
		{"two containers and a start-up one", "Deployment", `{initContainers: [{name: i, image: "x:1"}], containers: [{name: a, image: "x:1", volumeMounts: [{name: t, mountPath: /tmp}]}, {name: b, image: "x:1"}], volumes: [{name: t, emptyDir: {}}]}`,
			evidence{containers: map[string]looked{"a": {ok: true, user: 0, ran: 3 * day, folders: []string{"/tmp/x"}}}}, "", []string{"initContainers:", "name: writable-tmp-i", "name: writable-tmp-b"}, []string{"writable-tmp-a", "writable-tmp-x"}, "", ""},
	} {
		t.Run(x.name, func(t *testing.T) {
			w := Workload{Namespace: "shop", Kind: x.kind, Name: "web", Pod: map[string]any{}}
			var spec map[string]any
			if err := yaml.UnmarshalStrict([]byte(x.pod), &spec); err != nil {
				t.Fatal(err)
			}
			w.Pod["spec"] = spec
			got, err := writeFix(w, brokenBy(t, w), Rules, x.e)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Join(got.Left, " ") != x.left {
				t.Errorf("left %v, want %q", got.Left, x.left)
			}
			for _, s := range x.contains {
				if !strings.Contains(got.Patch, s) {
					t.Errorf("no %q in:\n%s", s, got.Patch)
				}
			}
			for _, s := range x.not {
				if strings.Contains(got.Patch, s) {
					t.Errorf("unwanted %q in:\n%s", s, got.Patch)
				}
			}
			if (x.contains == nil) != (got.Patch == "") {
				t.Errorf("patch:\n%s", got.Patch)
			}
			var levels []string
			for _, c := range got.Changes {
				levels = append(levels, c.Rule+"="+c.Level)
				if x.text != "" && !strings.Contains(c.Text, x.text) {
					t.Errorf("no %q in the change for %s: %s", x.text, c.Rule, c.Text)
				}
			}
			if l := strings.Join(levels, " "); x.levels != "" && !sameSet(levels, strings.Fields(x.levels)) {
				t.Errorf("levels %s, want %s", l, x.levels)
			}
		})
	}

	w := Workload{Namespace: "db", Kind: "StatefulSet", Name: "pg", Operator: "Cluster", Pod: map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "a", "image": "x"}}}}}
	if got, err := writeFix(w, brokenBy(t, w), Rules, evidence{}); err != nil || got.Patch != "" || len(got.Left) == 0 {
		t.Errorf("an operator would undo this: %v %+v", err, got)
	}
}

func sameSet(a, b []string) bool {
	return slices.Equal(slices.Sorted(slices.Values(a)), slices.Sorted(slices.Values(b)))
}

func TestSaveFixes(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "fixes")
	x := []Fix{{File: "a.yaml", Patch: "# one\na: 1\n"}, {File: "none.yaml"}}
	save := func(want string) {
		t.Helper()
		got, err := SaveFixes(dir, x)
		if err != nil || len(got) != 1 || got["a.yaml"] != want {
			t.Errorf("%v %v, want %s", got, err, want)
		}
	}
	save("a.yaml")
	x[0].Patch = "# another comment\na: 1\n"
	save("a.yaml")
	x[0].Patch = "a: 2\n"
	save("a-2.yaml")
	save("a-2.yaml")
	if b, _ := os.ReadFile(filepath.Join(dir, "a.yaml")); string(b) != "# one\na: 1\n" {
		t.Errorf("the first file changed: %s", b)
	}
	if _, err := SaveFixes(dir, []Fix{{File: "../b.yaml", Patch: "a: 1\n"}}); err == nil {
		t.Error("it left its folder")
	}
}

// A job can end between two of our questions. A missing answer isn't "yes" or "no", so such a look must not count.
func TestLookCutShort(t *testing.T) {
	t.Parallel()
	const now = 1767225600
	gone := []error{errors.New("container not found"), exec.CodeExitError{Err: errors.New("killed"), Code: 137}}
	look := func(stopsAt int, gone error) (looked, int) {
		n := 0
		return lookWith(func(cmd ...string) execResult {
			if n++; n > stopsAt {
				return execResult{err: gone}
			}
			switch s := strings.Join(cmd, " "); {
			case s == "id -u":
				return execResult{out: "0\n"}
			case s == "date -u +%s":
				return execResult{out: strconv.Itoa(now) + "\n"}
			case s == "cat /proc/mounts":
				return execResult{out: "overlay / overlay rw 0 0\nproc /proc proc rw 0 0\n"}
			case strings.HasPrefix(s, "find / "):
				return execResult{out: "/var/early/a/1\n", err: exec.CodeExitError{Err: errors.New("a folder that it may not read"), Code: 1}}
			}
			return execResult{}
		}, time.Unix(now-18, 0), false), n
	}
	whole, all := look(1000, nil)
	if !whole.ok || whole.fullTmp || !slices.Equal(whole.folders, []string{"/var/early"}) || len(whole.stuck) > 0 {
		t.Fatalf("a whole look: %+v", whole)
	}
	for _, err := range gone {
		for i := range all {
			if x, _ := look(i, err); x.ok || x.fullTmp || len(x.stuck) > 0 || i > 0 && x.why == "" {
				t.Errorf("it ended after %d of %d answers (%v), and the look counts: %+v", i, all, err, x)
			}
		}
	}
}
