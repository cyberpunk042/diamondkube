package guard

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/random"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	kubefake "k8s.io/client-go/kubernetes/fake"
	"sigs.k8s.io/yaml"
)

func TestKEV(t *testing.T) {
	t.Parallel()
	k := builtInKEV()
	if e := k.List["CVE-2021-44228"]; len(k.List) < 1500 || e.Added != "2021-12-10" || !e.Ransom || !strings.Contains(e.Name, "Log4j") {
		t.Fatalf("the built-in list isn't right: %d entries, %+v", len(k.List), e)
	}
	answer, asked := "", 0
	s := &kevSource{list: &KEV{Released: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), List: map[string]Exploited{"CVE-2026-0001": {}, "CVE-2026-0002": {}}},
		fetch: func(context.Context, string) (io.ReadCloser, error) {
			if asked++; answer == "" {
				return nil, errors.New("no internet")
			}
			return io.NopCloser(strings.NewReader(answer)), nil
		}}
	entry := func(id string) string {
		return `{"cveID":"` + id + `","dateAdded":"2026-02-01","vulnerabilityName":"n","knownRansomwareCampaignUse":"Unknown"}`
	}
	for _, x := range []struct {
		answer string
		have   int
		why    string
	}{
		{"", 2, "no internet"},
		{"<html>", 2, "can't be used"},
		{`{"dateReleased":"2026-02-02T00:00:00Z","vulnerabilities":[` + entry("CVE-2026-0003") + `]}`, 2, "only 1 entries"},
		{`{"dateReleased":"2026-02-02T00:00:00Z","vulnerabilities":[` + entry("CVE-2026-0003; rm") + `]}`, 2, "doesn't look right"},
		{`{"dateReleased":"2025-02-02T00:00:00Z","vulnerabilities":[` + entry("CVE-2026-0003") + "," + entry("CVE-2026-0004") + "," + entry("CVE-2026-0005") + `]}`, 2, ""}, // an older one
		{`{"dateReleased":"2026-02-02T00:00:00Z","vulnerabilities":[` + entry("CVE-2026-0003") + "," + entry("CVE-2026-0004") + "," + entry("CVE-2026-0005") + `]}`, 3, ""},
	} {
		answer, s.next = x.answer, time.Time{}
		l, why := s.now(t.Context())
		if len(l.List) != x.have || (x.why == "") != (why == "") || !strings.Contains(why, x.why) {
			t.Errorf("%.40q: %d entries, %q", x.answer, len(l.List), why)
		}
	}
	before := asked
	if s.now(t.Context()); asked != before {
		t.Error("it fetches the list again and again")
	}
}

func trivySays(t *testing.T, server, repo, tag, digest, at, lines string) *scan {
	t.Helper()
	var o map[string]any
	if err := yaml.Unmarshal([]byte(`report:
  updateTimestamp: "`+at+`"
  registry: {server: "`+server+`"}
  artifact: {repository: "`+repo+`", tag: "`+tag+`", digest: "`+digest+`"}
  scanner: {version: 0.77.0}
  vulnerabilities:
`+lines), &o); err != nil {
		t.Fatal(err)
	}
	return trivyReport(&unstructured.Unstructured{Object: o}, builtInKEV())
}

const rapidReset = `  - {vulnerabilityID: CVE-2023-44487, resource: nghttp2-libs, installedVersion: 1.51.0-r1, fixedVersion: 1.51.0-r2, severity: HIGH, title: "HTTP/2"}
`

func TestReports(t *testing.T) {
	t.Parallel()
	x := trivySays(t, "index.docker.io", "library/nginx", "1.25.1", "sha256:aa", "2026-12-01T00:00:00Z", rapidReset+
		`  - {vulnerabilityID: CVE-2023-44487, resource: nginx, installedVersion: 1.25.1, fixedVersion: 1.25.3, severity: HIGH}
  - {vulnerabilityID: CVE-2020-0001, resource: a, installedVersion: "1", fixedVersion: "2", severity: CRITICAL}
  - {vulnerabilityID: CVE-2020-0001, resource: b, installedVersion: "1", fixedVersion: "2", severity: CRITICAL}
  - {vulnerabilityID: CVE-2020-0002, resource: a, installedVersion: "1", fixedVersion: "", severity: CRITICAL}
  - {vulnerabilityID: CVE-2020-0003, resource: a, installedVersion: "1", fixedVersion: "2", severity: LOW}
`)
	if len(x.holes) != 1 || x.holes[0].Package != "nghttp2-libs and nginx" || x.holes[0].Fixed != "1.51.0-r2" || x.holes[0].Added != "2023-10-10" || x.serious != 1 || x.rest != 2 {
		t.Fatalf("%+v", x)
	}
	s := &scans{by: map[string]*scan{}}
	s.add(x)
	s.add(trivySays(t, "index.docker.io", "library/nginx", "1.25.1", "sha256:bb", "2026-11-01T00:00:00Z", "    []")) // an older report
	d := strings.Repeat("a", 64)
	s.add(&scan{digest: "sha256:" + d, serious: 7})
	for image, want := range map[string]int{"nginx:1.25.1": 1, "docker.io/library/nginx:1.25.1": 1, "library/nginx:1.25.1": 1, "nginx:1.25.2": -1, "ghcr.io/library/nginx:1.25.1": -1,
		"other.example/copy:9@sha256:" + d: 7, "UPPER case": -1} {
		got := -1
		if r := s.of(image); r != nil {
			got = r.serious
		}
		if got != want {
			t.Errorf("%s: got %d, want %d", image, got, want)
		}
	}

	// Kubescape reports what Grype found. Its first name for something isn't always the CVE.
	var o map[string]any
	if err := yaml.Unmarshal([]byte(`
spec:
  metadata: {tool: {name: grype, version: 0.90.0}, report: {createdAt: "2026-12-01T00:00:00Z"}}
  payload:
    matches:
    - vulnerability: {id: GHSA-jfh8-c2jp-5v3q, severity: Critical, fix: {versions: [2.15.0], state: fixed}}
      relatedVulnerabilities: [{id: CVE-2021-44228}]
      artifact: {name: log4j-core, version: 2.14.1}
    - vulnerability: {id: CVE-2020-0001, severity: High, fix: {versions: [], state: not-fixed}}
      relatedVulnerabilities: []
      artifact: {name: a, version: "1"}
`), &o); err != nil {
		t.Fatal(err)
	}
	k := kubescapeReport(&unstructured.Unstructured{Object: o}, builtInKEV())
	if len(k.holes) != 1 || k.holes[0].ID != "CVE-2021-44228" || k.holes[0].Fixed != "2.15.0" || !k.holes[0].Ransom || k.serious != 0 || k.rest != 1 || k.at.Year() != 2026 {
		t.Fatalf("%+v", k)
	}
}

func TestSortRisks(t *testing.T) {
	t.Parallel()
	hole := func(fixed string) []AppImage { return []AppImage{{Holes: []Hole{{ID: "x", Fixed: fixed}}}} }
	l := []AppRisk{
		{Name: "fine", Scanned: true}, {Name: "serious", Scanned: true, Serious: 9}, {Name: "unscanned"},
		{Name: "unfixed", Exploited: 1, Images: hole(""), Outside: "yes", Scanned: true},
		{Name: "inside", Exploited: 1, Images: hole("2"), Scanned: true}, {Name: "outside", Exploited: 1, Images: hole("2"), Outside: "yes", Scanned: true}}
	sortRisks(l)
	var got []string
	for _, a := range l {
		got = append(got, a.Name)
	}
	if strings.Join(got, " ") != "outside inside unfixed unscanned serious fine" {
		t.Error(got)
	}
}

func TestVersionSteps(t *testing.T) {
	t.Parallel()
	tags := strings.Fields("1.25.1 1.25.4 1.25.5-alpine 1.25.5-alpine3.19 1.25.5 1.26.0 1.27.3 1.27.4-rc1 2.0.0 latest 1.25 1 1.25.99-perl v1.30.0 1.25.6-20240101 1.27.3-alpine")
	for tag, want := range map[string]string{
		"1.25.1": "1.25.5 1.27.3", "1.25.5": "1.27.3", "1.27.3": "", "1.25.1-alpine": "1.25.5-alpine 1.27.3-alpine", "1.25.1-alpine3.17": "1.25.5-alpine3.19",
		"1.25": "", "2.0.0": "", "v1.2.3": "v1.30.0", "1.24": "1.25"} {
		v, ok := parseVersion(tag)
		if got := strings.Join(v.steps(tags), " "); !ok || got != want {
			t.Errorf("%s: got %q, want %q", tag, got, want)
		}
	}
	for _, tag := range []string{"latest", "alpine", "sha-abc", "1.2.3-20240101120000", "99999999999999999999"} {
		if _, ok := parseVersion(tag); ok {
			t.Errorf("%s isn't a version we can compare", tag)
		}
	}
}

func TestNewer(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(registry.New(registry.Logger(log.New(io.Discard, "", 0))))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	repo := u.Host + "/shop/web"
	after := time.Date(2023, 10, 10, 0, 0, 0, 0, time.UTC)
	push := func(tag string, built time.Time) string {
		t.Helper()
		i, err := random.Image(64, 1)
		if err != nil {
			t.Fatal(err)
		}
		if i, err = mutate.CreatedAt(i, v1.Time{Time: built}); err != nil {
			t.Fatal(err)
		}
		ref, _ := name.ParseReference(repo + ":" + tag)
		if err := remote.Write(ref, i); err != nil {
			t.Fatal(err)
		}
		d, _ := i.Digest()
		return d.String()
	}
	old := push("1.25.1", after.AddDate(0, -3, 0))
	ask := func(image string) *Newer { return newer(t.Context(), image, old, after, nil) }
	if n := ask(repo + ":1.25.1"); n.Image != "" || !strings.Contains(n.Why, "no newer version") {
		t.Errorf("nothing newer: %+v", n)
	}
	push("1.25.2", after.AddDate(0, -1, 0))
	if n := ask(repo + ":1.25.1"); n.Image != "" || !strings.Contains(n.Why, "1.25.2, and that was built before") {
		t.Errorf("newer, but not new enough: %+v", n)
	}
	push("1.26.0", after.AddDate(0, 2, 0))
	if n := ask(repo + ":1.25.1"); n.Image != repo+":1.26.0" {
		t.Errorf("the next minor version: %+v", n)
	}
	push("1.25.3", after.AddDate(0, 1, 0))
	if n := ask(repo + ":1.25.1"); n.Image != repo+":1.25.3" {
		t.Errorf("the smallest step: %+v", n)
	}
	if n := ask(repo + ":1.25.1@" + old); n.Image != repo+":1.25.3" {
		t.Errorf("with a digest too: %+v", n)
	}
	if n := ask(repo + "@" + old); n.Image != "" || !strings.Contains(n.Why, "no version") {
		t.Errorf("only a digest: %+v", n)
	}
	again := push("1.25.1", after.AddDate(0, 3, 0))
	if n := ask(repo + ":1.25.1"); n.Image != repo+"@"+again {
		t.Errorf("built again: %+v", n)
	}
	stable := push("stable", after.AddDate(0, 3, 0))
	if n := ask(repo + ":stable"); n.Image != repo+"@"+stable {
		t.Errorf("a moving name: %+v", n)
	}
	srv.Config.Handler = http.NotFoundHandler()
	if n := ask(repo + ":1.25.1"); n.Image != "" || !strings.Contains(n.Why, "couldn't ask") {
		t.Errorf("no registry: %+v", n)
	}
}

func TestRefusals(t *testing.T) {
	t.Parallel()
	day1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	bad := []Hole{{ID: "CVE-1"}}
	now := func(l ...*scan) *scans {
		s := &scans{by: map[string]*scan{}}
		for _, x := range l {
			s.add(x)
		}
		return s
	}
	const web = "docker.io/library/web:1"
	l := refusals(nil, now(&scan{image: web, digest: "sha256:a", holes: bad}, &scan{image: "docker.io/library/fine:1", digest: "sha256:f"}), day1)
	if len(l) != 1 || !l[0].Since.Equal(day1) || l[0].IDs[0] != "CVE-1" {
		t.Fatalf("%+v", l)
	}
	show := func(l []refusedImage) string {
		var out []string
		for _, e := range l {
			out = append(out, e.Image+"|"+e.Digest+"|"+e.Since.Format("01-02"))
		}
		return strings.Join(out, " ")
	}
	for _, x := range []struct {
		name string
		s    *scans
		at   time.Time
		want string
	}{
		{"it keeps its first day", now(&scan{image: web, digest: "sha256:a", holes: bad}), day1.Add(5 * day), web + "|sha256:a|12-01"},
		{"no report isn't good news", now(), day1.Add(100 * day), web + "|sha256:a|12-01"},
		{"nobody used it for long", now(), day1.Add(181 * day), ""},
		{"the same copy is fine after all", now(&scan{image: web, digest: "sha256:a"}), day1.Add(day), ""},
		{"built again without it", now(&scan{image: web, digest: "sha256:b"}), day1.Add(day), "|sha256:a|12-01"},
		{"built again, and still bad", now(&scan{image: web, digest: "sha256:b", holes: bad}), day1.Add(day), web + "|sha256:b|12-01 |sha256:a|12-01"},
		{"another one", now(&scan{digest: "sha256:c", holes: bad}), day1.Add(day), "|sha256:c|12-02 " + web + "|sha256:a|12-01"},
	} {
		if got := show(refusals(l, x.s, x.at)); got != x.want {
			t.Errorf("%s: got %q, want %q", x.name, got, x.want)
		}
	}

	// The program saw the old image, and it was replaced before the rule was turned on
	seen := refusals(l, now(&scan{image: "docker.io/library/web:2", digest: "sha256:n"}), day1.Add(day))
	if got := show(refusals(withSeen(nil, seen), now(), day1.Add(day))); got != web+"|sha256:a|12-01" {
		t.Errorf("forgot the old image: %q", got)
	}
	if got := withSeen(l, seen); len(got) != 1 {
		t.Errorf("twice in the list: %+v", got)
	}

	d, err := listData(l, graceDays*day, day1)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1970-01-01T00:00:00Z " + exploitedTest + "\n", "2026-12-15T00:00:00Z web:1\n", "2026-12-15T00:00:00Z docker.io/web:1\n", "2026-12-15T00:00:00Z sha256:a\n"} {
		if !strings.Contains(d[refusedKey], want) {
			t.Errorf("%q is missing from:\n%s", want, d[refusedKey])
		}
	}
	if got := writtenAs("docker.io/library/web:latest"); !slices.Contains(got, "web") || !slices.Contains(got, "web:latest") {
		t.Error(got)
	}
	if got := writtenAs("ghcr.io/a/web:1"); len(got) != 1 {
		t.Error(got)
	}
	var many []refusedImage
	for range 20000 {
		many = append(many, l[0])
	}
	if d, err = listData(many, 0, day1); err != nil || len(d[refusedKey])+len(d[reasonsKey]) >= maxListSize || len(d[refusedKey]) < maxListSize/4 {
		t.Errorf("a long list doesn't fit: %d, %v", len(d[refusedKey])+len(d[reasonsKey]), err)
	}
}

func TestExploitedPlan(t *testing.T) {
	t.Parallel()
	pod := func(image string) map[string]any {
		return map[string]any{"spec": map[string]any{"containers": []any{map[string]any{"name": "a", "image": image}}}}
	}
	ws := []Workload{{Namespace: "shop", Kind: "Deployment", Name: "web", Pod: pod("nginx:1.25.1")}, {Namespace: "pay", Kind: "Deployment", Name: "api", Pod: pod("nginx:1.27.0")}}
	f := Facts{Refused: []refusedImage{{Image: "docker.io/library/nginx:1.25.1", Digest: "sha256:a", IDs: []string{"CVE-2023-44487"}, Since: time.Now()}}}
	c := Choices{Profile: Dev, Strictness: Enforce, Exploited: ExploitedLater}
	p, err := BuildPlan(ws, c, f)
	if err != nil {
		t.Fatal(err)
	}
	x := p.Results[0].Findings
	if len(x) != 1 || !x[0].Blocked || x[0].From != time.Now().UTC().Add(graceDays*day).Format(dateOnly) || !strings.Contains(x[0].Detail, "CVE-2023-44487") || len(p.Results[1].Findings) != 0 {
		t.Fatalf("%+v", p.Results)
	}
	if !strings.Contains(p.YAML, "diamondkube-no-exploited-images-debug") || !strings.Contains(p.YAML, graceNote+": 14 days") {
		t.Error("the policies aren't complete")
	}
	c.Exploited = ExploitedNow
	q, err := BuildPlan(ws, c, f)
	if err != nil || q.Results[0].Findings[0].From != "" || q.Digest == p.Digest {
		t.Errorf("at once: %+v, %v", q.Results[0], err)
	}
	c.Strictness = Progressive
	if q, err = BuildPlan(ws, c, f); err != nil || q.Results[0].Blocked || !q.Denies(exploitedRule, "pay") {
		t.Errorf("step by step: %+v, %v", q.Results[0], err)
	}
	c.Strictness, c.Exceptions = Enforce, []Exception{{Namespace: "shop", Account: "default", Images: []string{"nginx"}, Rules: []string{exploitedRule}, Why: "We don't use HTTP/2 there."}}
	if q, err = BuildPlan(ws, c, f); err != nil || len(q.Results[0].Findings) != 0 || len(q.Results[0].Allowed) != 1 || !strings.Contains(q.YAML, `object.metadata.namespace == "shop"`) {
		t.Errorf("an exception: %+v, %v", q.Results[0], err)
	}
	c.Exceptions, c.Exploited = nil, "Maybe"
	if _, err = BuildPlan(ws, c, f); err == nil {
		t.Error("it takes any answer")
	}

	// The newer image wins over tying the old one to its digest.
	fix, err := writeFix(ws[0], []Finding{{Rule: "fixed-image-version"}, {Rule: exploitedRule}}, append(slices.Clone(Rules), exploitedImages(c, f.Refused)),
		evidence{digests: map[string]string{"nginx:1.25.1": "sha256:a"}, newer: map[string]*Newer{"nginx:1.25.1": {Image: "nginx:1.25.5", Why: "Newer."}}})
	if err != nil || !strings.Contains(fix.Patch, "image: nginx:1.25.5") || len(fix.Left) != 0 {
		t.Errorf("%+v, %v", fix, err)
	}
}

func TestWatcherTellsAboutHoles(t *testing.T) {
	t.Parallel()
	n := &Notes{Problems: map[string]*trouble{}, Attacks: map[string]*attack{}, Summary: time.Now()}
	now := time.Now()
	look := func(scanned map[string]bool, apps ...string) (titles []string) {
		now = now.Add(time.Hour)
		n.Waiting = nil
		v := &Review{full: true, scanned: scanned}
		if len(apps) > 0 {
			v.Notices = []Notice{{Level: Warning, Title: "CVE-1 is known to be exploited, and " + plural(len(apps), "app has", "apps have") + " it", Detail: "d", apps: apps, id: "CVE-1"}}
		}
		n.learn(now, "lab", v)
		for _, m := range n.Waiting {
			titles = append(titles, m.Title+": "+m.Items[0].Title+". "+m.Items[0].Detail)
		}
		return titles
	}
	want := func(name string, got []string, parts ...string) {
		t.Helper()
		if len(parts) == 0 && len(got) > 0 || len(parts) > 0 && len(got) != 1 {
			t.Errorf("%s: %q", name, got)
			return
		}
		for _, p := range parts {
			if !strings.Contains(got[0], p) {
				t.Errorf("%s: %q has no %q", name, got, p)
			}
		}
	}
	all := map[string]bool{"a": true, "b": true}
	want("found", look(all, "a"), "Attackers can use 1 vulnerability", "CVE-1")
	want("the same", look(all, "a"))
	want("another app", look(all, "a", "b"), "New in b", "2 apps have")
	want("the scanner looks again", look(map[string]bool{"a": false, "b": true}, "b"))
	want("no reports at all", look(nil))
	want("a came back", look(all, "a", "b"))
	want("one is fixed", look(all, "b"))
	want("both are", look(all), "No longer in your apps", "CVE-1. It was in b")
	want("still gone", look(all))
	want("an app that was removed", append(look(all, "a")[:0], look(map[string]bool{"b": true})...), "No longer")
}

// Our own rules must not stop the scanner. Its chart runs the scans as root, and ours doesn't.
func TestScanJobs(t *testing.T) {
	t.Parallel()
	deps := []appsv1.Deployment{{ObjectMeta: metav1.ObjectMeta{Name: "trivy-operator", Namespace: "scan"}, Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{
		Spec: corev1.PodSpec{ServiceAccountName: "trivy-operator", Containers: []corev1.Container{{Image: "mirror.gcr.io/aquasec/trivy-operator:0.37.0@sha256:" + strings.Repeat("a", 64)}}}}}}}
	for context, want := range map[string]string{"": "no-root", `{"runAsNonRoot":true,"runAsUser":10000}`: ""} {
		c := &Cluster{kube: kubefake.NewClientset(
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "trivy-operator", Namespace: "scan"}, Data: map[string]string{"scanJob.podTemplatePodSecurityContext": context,
				"scanJob.podTemplateContainerSecurityContext": `{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"privileged":false,"readOnlyRootFilesystem":true}`}},
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: "trivy-operator-trivy-config", Namespace: "scan"}, Data: map[string]string{"trivy.repository": "mirror.gcr.io/aquasec/trivy", "trivy.tag": "0.77.0"}})}
		ws, err := c.scanJobs(t.Context(), deps)
		if err != nil || len(ws) != 1 {
			t.Fatal(ws, err)
		}
		if got := strings.TrimSpace(strings.Join(findings(t, ws[0].Pod), " ")); got != want {
			t.Errorf("with %q the scans break %q, not %q", context, got, want)
		}
	}
}

// CI installs the scanner with exactly what we tell people to run.
func TestScannerCommand(t *testing.T) {
	t.Parallel()
	for l := range strings.Lines(installScanner().Command) {
		t.Log("COMMAND " + strings.TrimSpace(l))
	}
}

// Trivy Operator forgets an app whose scan failed. Waiting only helps while a scan runs, or just after a start.
func TestScansLost(t *testing.T) {
	t.Parallel()
	operator := func(ago time.Duration, ready int32) *appsv1.Deployment {
		return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: "trivy-operator", Namespace: "trivy-system"}, Status: appsv1.DeploymentStatus{ReadyReplicas: ready,
			Conditions: []appsv1.DeploymentCondition{{Type: appsv1.DeploymentProgressing, LastUpdateTime: metav1.NewTime(time.Now().Add(-ago))}}}}
	}
	job := func(name string) *batchv1.Job {
		return &batchv1.Job{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "trivy-system"}}
	}
	for name, x := range map[string]struct {
		has  []runtime.Object
		lost bool
	}{
		"no operator there":     {nil, false},
		"it just started":       {[]runtime.Object{operator(time.Minute, 1)}, false},
		"it doesn't run":        {[]runtime.Object{operator(time.Hour, 0)}, false},
		"a scan runs":           {[]runtime.Object{operator(time.Hour, 1), job("scan-vulnerabilityreport-1")}, false},
		"nothing runs":          {[]runtime.Object{operator(time.Hour, 1)}, true},
		"only another job runs": {[]runtime.Object{operator(time.Hour, 1), job("cleanup")}, true},
	} {
		c := &Cluster{kube: kubefake.NewClientset(x.has...)}
		if lost, err := c.scansLost(t.Context()); err != nil || lost != x.lost {
			t.Errorf("%s: %v, %v", name, lost, err)
		}
	}
}
