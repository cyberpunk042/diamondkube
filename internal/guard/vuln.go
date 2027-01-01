package guard

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	appsv1 "k8s.io/api/apps/v1"
	batchv1 "k8s.io/api/batch/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Known vulnerabilities. DiamondKube scans nothing itself. It reads the reports of the scanner that
// is there, and puts first what attackers are known to use.

var (
	trivyGVR     = schema.GroupVersionResource{Group: "aquasecurity.github.io", Version: "v1alpha1", Resource: "vulnerabilityreports"}
	kubescapeGVR = schema.GroupVersionResource{Group: "spdx.softwarecomposition.kubescape.io", Version: "v1beta1", Resource: "vulnerabilitymanifests"}
)

const (
	trivyOperator = "Trivy Operator"
	kubescape     = "Kubescape"
	// Reports are large, and the watcher has little memory. So they're read a few at a time.
	reportsAtOnce = 20
)

// Infected copies of Trivy that attackers published in March 2026 (CVE-2026-33634).
var infectedTrivy = []string{"0.69.4", "0.69.5", "0.69.6"}

// Hole is a vulnerability that attackers are known to use, in one image.
type Hole struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Added     string `json:"added"` // when it was put on the list of exploited ones
	Ransom    bool   `json:"ransom,omitempty"`
	Package   string `json:"package"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed,omitempty"` // the package's version without it. Empty if there's none
}

// scan is what a scanner says about one image.
type scan struct {
	image   string // such as docker.io/library/nginx:1.25. Empty if it only has a digest
	digest  string
	at      time.Time
	version string // of the scanner
	holes   []Hole
	serious int // critical or high, and fixed in a newer version
	rest    int
}

// scans holds the newest report of every image, by image and by digest.
type scans struct {
	scanner string // empty if there's none
	by      map[string]*scan
	kev     *KEV
	kevWhy  string // why there's no newer list
}

// canonical writes an image one way, however people spell it: docker.io/library/nginx:1.25, or
// with only the digest if it has one.
func canonical(image string) (string, error) {
	ref, err := name.ParseReference(image, name.WeakValidation)
	if err != nil {
		return "", err
	}
	host := ref.Context().RegistryStr()
	if host == name.DefaultRegistry {
		host = "docker.io"
	}
	sep := ":"
	if _, ok := ref.(name.Digest); ok {
		sep = "@"
	}
	return host + "/" + ref.Context().RepositoryStr() + sep + ref.Identifier(), nil
}

// of finds the report for an image as an app names it.
func (s *scans) of(image string) *scan {
	x, err := canonical(image)
	if err != nil {
		return nil
	}
	if _, digest, ok := strings.Cut(x, "@"); ok {
		return s.by[digest]
	}
	return s.by[x]
}

// add keeps the newest scan of an image. It can be found by its name and by its exact content.
func (s *scans) add(x *scan) {
	for _, k := range []string{x.image, x.digest} {
		if old := s.by[k]; k != "" && (old == nil || old.at.Before(x.at)) {
			s.by[k] = x
		}
	}
}

// each returns every report once.
func (s *scans) each(f func(*scan)) {
	done := map[*scan]bool{}
	for _, x := range s.by {
		if !done[x] {
			done[x] = true
			f(x)
		}
	}
}

// scanner names the one that this cluster has. It's empty without one.
func (c *Cluster) scanner() string {
	switch {
	case c.serves(trivyGVR):
		return trivyOperator
	case c.serves(kubescapeGVR):
		return kubescape
	}
	return ""
}

// scans reads every report there is.
func (c *Cluster) scans(ctx context.Context) (*scans, error) {
	s := &scans{scanner: c.scanner(), by: map[string]*scan{}}
	if s.scanner == "" {
		return s, nil
	}
	s.kev, s.kevWhy = kev.now(ctx)
	var err error
	if s.scanner == kubescape {
		err = c.kubescapeReports(ctx, s)
	} else {
		_, err = c.pages(ctx, trivyGVR, reportsAtOnce, func(o unstructured.Unstructured) { s.add(trivyReport(&o, s.kev)) })
	}
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = refusals(c.seen, s, time.Now())
	return s, nil
}

// found is one line of a report.
type found struct {
	ids                                   []string
	severity, name, pkg, installed, fixed string
}

// sum puts the lines of a report together. One vulnerability is often in several packages.
func (x *scan) sum(l []found, k *KEV) {
	at, seen := map[string]int{}, map[string]bool{}
	packages := map[string][]string{}
	for _, f := range l {
		id, e, bad := f.ids[0], Exploited{}, false
		for _, i := range f.ids {
			if e, bad = k.List[i]; bad {
				id = i
				break
			}
		}
		if bad {
			if !slices.Contains(packages[id], f.pkg) {
				packages[id] = append(packages[id], f.pkg)
			}
			if i, ok := at[id]; ok {
				if x.holes[i].Fixed == "" {
					x.holes[i].Fixed = f.fixed
				}
				continue
			}
			at[id] = len(x.holes)
			x.holes = append(x.holes, Hole{ID: id, Name: cmp.Or(e.Name, f.name), Added: e.Added, Ransom: e.Ransom, Installed: f.installed, Fixed: f.fixed})
			continue
		}
		if seen[id] {
			continue
		}
		seen[id] = true
		if s := strings.ToLower(f.severity); (s == "critical" || s == "high") && f.fixed != "" {
			x.serious++
		} else {
			x.rest++
		}
	}
	for i := range x.holes {
		x.holes[i].Package = few3(packages[x.holes[i].ID])
	}
	slices.SortFunc(x.holes, func(a, b Hole) int { return cmp.Or(-strings.Compare(a.Added, b.Added), strings.Compare(a.ID, b.ID)) })
}

// trivyReport reads one report of Trivy Operator.
func trivyReport(o *unstructured.Unstructured, k *KEV) *scan {
	get := func(path ...string) string {
		s, _, _ := unstructured.NestedString(o.Object, append([]string{"report"}, path...)...)
		return s
	}
	x := &scan{digest: get("artifact", "digest"), version: get("scanner", "version"), at: o.GetCreationTimestamp().Time}
	if t, err := time.Parse(time.RFC3339, get("updateTimestamp")); err == nil {
		x.at = t
	}
	repo := get("artifact", "repository")
	if host := get("registry", "server"); host != "" {
		repo = host + "/" + repo
	}
	if tag := get("artifact", "tag"); tag != "" {
		x.image, _ = canonical(repo + ":" + tag)
	}
	lines, _, _ := unstructured.NestedSlice(o.Object, "report", "vulnerabilities")
	var l []found
	for _, y := range lines {
		m, _ := y.(map[string]any)
		l = append(l, found{ids: []string{str(m, "vulnerabilityID")}, severity: str(m, "severity"), name: str(m, "title"),
			pkg: str(m, "resource"), installed: str(m, "installedVersion"), fixed: str(m, "fixedVersion")})
	}
	x.sum(l, k)
	return x
}

// kubescapeSeen keeps what we read, because each report has to be fetched by itself.
var kubescapeSeen = struct {
	sync.Mutex
	by map[string]*scan
}{by: map[string]*scan{}}

// kubescapeReports reads one report for each image. A list only names them.
func (c *Cluster) kubescapeReports(ctx context.Context, s *scans) error {
	type item struct{ ns, name, key, image, digest string }
	var items []item
	if _, err := c.pages(ctx, kubescapeGVR, 500, func(o unstructured.Unstructured) {
		a := o.GetAnnotations()
		// Those of a workload only list what it has loaded. An attacker can load the rest.
		if a["kubescape.io/wlid"] != "" || o.GetLabels()["kubescape.io/context"] == "filtered" {
			return
		}
		_, digest, _ := strings.Cut(a["kubescape.io/image-id"], "@")
		image, _ := canonical(a["kubescape.io/image-tag"])
		if strings.Contains(image, "@") {
			image = ""
		}
		if image != "" || digest != "" {
			items = append(items, item{o.GetNamespace(), o.GetName(), fmt.Sprint(c.Context, "/", o.GetUID(), "/", o.GetResourceVersion(), "/", s.kev.Released.Unix()), image, digest})
		}
	}); err != nil {
		return err
	}
	kubescapeSeen.Lock()
	defer kubescapeSeen.Unlock()
	keep := map[string]*scan{}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var errs []error
	slots := make(chan struct{}, 4)
	for _, i := range items {
		if x := kubescapeSeen.by[i.key]; x != nil {
			mu.Lock()
			keep[i.key] = x
			mu.Unlock()
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			o, err := c.dyn.Resource(kubescapeGVR).Namespace(i.ns).Get(ctx, i.name, metav1.GetOptions{})
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				errs = append(errs, fmt.Errorf("read the report %s: %w", i.name, err))
				return
			}
			x := kubescapeReport(o, s.kev)
			x.image, x.digest = i.image, i.digest
			keep[i.key] = x
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return err
	}
	kubescapeSeen.by = keep
	for _, x := range keep {
		s.add(x)
	}
	return nil
}

// kubescapeReport reads what Kubescape found in one image.
func kubescapeReport(o *unstructured.Unstructured, k *KEV) *scan {
	x := &scan{at: o.GetCreationTimestamp().Time}
	x.version, _, _ = unstructured.NestedString(o.Object, "spec", "metadata", "tool", "version")
	if at, _, _ := unstructured.NestedString(o.Object, "spec", "metadata", "report", "createdAt"); at != "" {
		if t, err := time.Parse(time.RFC3339, at); err == nil {
			x.at = t
		}
	}
	p, _, _ := unstructured.NestedFieldNoCopy(o.Object, "spec", "payload")
	b, _ := json.Marshal(p)
	var in struct {
		Matches []struct {
			Vulnerability struct {
				ID, Severity string
				Fix          struct{ Versions []string }
			}
			RelatedVulnerabilities []struct{ ID string }
			Artifact               struct{ Name, Version string }
		}
	}
	_ = json.Unmarshal(b, &in)
	var l []found
	for _, m := range in.Matches {
		f := found{ids: []string{m.Vulnerability.ID}, severity: m.Vulnerability.Severity, pkg: m.Artifact.Name, installed: m.Artifact.Version}
		for _, r := range m.RelatedVulnerabilities {
			f.ids = append(f.ids, r.ID)
		}
		if v := m.Vulnerability.Fix.Versions; len(v) > 0 {
			f.fixed = v[0]
		}
		l = append(l, f)
	}
	x.sum(l, k)
	return x
}

// AppImage is one image of an app, and what the scanner found in it.
type AppImage struct {
	Image   string `json:"image"`
	Scanned bool   `json:"scanned"`
	Holes   []Hole `json:"holes"`
	Serious int    `json:"serious"` // critical or high, and fixed in a newer version
	Rest    int    `json:"rest"`
	Newer   *Newer `json:"newer,omitempty"`
	digest  string
}

// AppRisk is one app, with what matters about its vulnerabilities.
type AppRisk struct {
	Namespace string     `json:"namespace"`
	Kind      string     `json:"kind"`
	Name      string     `json:"name"`
	Outside   string     `json:"outside,omitempty"` // how people outside the cluster reach it
	Stops     []string   `json:"stops"`             // what would hold back someone who got in
	Images    []AppImage `json:"images"`
	Exploited int        `json:"exploited"`
	Serious   int        `json:"serious"`
	Scanned   bool       `json:"scanned"`
	Managed   string     `json:"managed,omitempty"` // how it has to be changed
}

// Vulnerabilities is the whole picture, most urgent app first.
type Vulnerabilities struct {
	Scanner string    `json:"scanner"`
	Install *Step     `json:"install,omitempty"`
	List    time.Time `json:"list"` // the day of the list of exploited ones
	Listed  int       `json:"listed"`
	Old     string    `json:"old,omitempty"` // what's wrong with the list
	Apps    []AppRisk `json:"apps"`
}

const (
	scannerLabel = "trivy-operator" // on everything that Trivy Operator starts
	scanJob      = "scan-vulnerabilityreport"
)

// scanJobs describes the jobs that Trivy Operator starts for each scan. They come and go, so we
// read its settings instead. If a rule refused them, scanning would stop without a word.
func (c *Cluster) scanJobs(ctx context.Context, deps []appsv1.Deployment) (out []Workload, err error) {
	for _, d := range deps {
		if l := d.Spec.Template.Spec.Containers; len(l) == 0 || !fromImage(l[0].Image, []string{"trivy-operator"}) || d.DeletionTimestamp != nil {
			continue
		}
		read := func(name string) (map[string]string, error) {
			m, err := c.kube.CoreV1().ConfigMaps(d.Namespace).Get(ctx, name, metav1.GetOptions{})
			if apierrors.IsNotFound(err) {
				return nil, nil
			}
			if err != nil {
				return nil, fmt.Errorf("read the scanner's settings: %w", err)
			}
			return m.Data, nil
		}
		settings, err := read("trivy-operator")
		if err != nil {
			return nil, err
		}
		trivy, err := read("trivy-operator-trivy-config")
		if err != nil {
			return nil, err
		}
		if trivy["trivy.repository"] == "" { // an installation that we don't know
			continue
		}
		container := map[string]any{"name": "scan", "image": trivy["trivy.repository"] + ":" + trivy["trivy.tag"], "command": []any{"/bin/sh"}, "args": []any{"-c", "trivy image"}}
		spec := map[string]any{"containers": []any{container}, "automountServiceAccountToken": false}
		if d.Spec.Template.Spec.ServiceAccountName != "" {
			spec["serviceAccountName"] = d.Spec.Template.Spec.ServiceAccountName
		}
		for key, to := range map[string]map[string]any{"scanJob.podTemplatePodSecurityContext": spec, "scanJob.podTemplateContainerSecurityContext": container} {
			var x map[string]any
			if s := settings[key]; s != "" && json.Unmarshal([]byte(s), &x) == nil {
				to["securityContext"] = x
			}
		}
		l := map[string]string{managedByLabel: scannerLabel}
		out = append(out, Workload{Namespace: d.Namespace, Kind: "Job", Name: scanJob, Pod: map[string]any{"spec": spec}, Selector: l, Labels: l, Operator: trivyOperator})
	}
	return out, nil
}

// isScan recognises the scanner's own jobs. They come and go, and aren't your apps.
func isScan(w Workload) bool { return w.Name == scanJob && w.Operator == trivyOperator }

// scannable leaves out the scans themselves, which the scanner doesn't scan.
func scannable(ws []Workload) []Workload { return slices.DeleteFunc(slices.Clone(ws), isScan) }

// scanAgain starts Trivy Operator again. It then scans everything that has no result yet, and nothing else.
const scanAgain = "kubectl rollout restart -n trivy-system deployment/trivy-operator"

// scansLost tells whether waiting for a missing scan is no use: Trivy Operator runs for a while, and no scan
// does. It tries each app once. If that scan fails, or its pod disappears, it deletes the job and forgets the
// app until something about it changes, and doesn't always write that in its log.
func (c *Cluster) scansLost(ctx context.Context) (bool, error) {
	const ns = "trivy-system"
	d, err := c.kube.AppsV1().Deployments(ns).Get(ctx, "trivy-operator", metav1.GetOptions{})
	if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) {
		return false, nil // it has another name here, or this account can't tell
	}
	if err != nil {
		return false, fmt.Errorf("read Trivy Operator: %w", err)
	}
	if at := startedAt(d); d.Status.ReadyReplicas == 0 || at.IsZero() || time.Since(at) < 5*time.Minute {
		return false, nil
	}
	jobs, err := c.kube.BatchV1().Jobs(ns).List(ctx, metav1.ListOptions{})
	if apierrors.IsForbidden(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("list the scans: %w", err)
	}
	return !slices.ContainsFunc(jobs.Items, func(j batchv1.Job) bool { return strings.HasPrefix(j.Name, "scan-") }), nil
}

// risks puts the scans next to the apps. An app only counts as scanned when all its images are.
func (s *scans) risks(ws []Workload) []AppRisk {
	out := []AppRisk{}
	for _, w := range ws {
		a := AppRisk{Namespace: w.Namespace, Kind: w.Kind, Name: w.Name, Scanned: true, Stops: []string{}, Managed: w.managedNote()}
		for _, i := range podImages(w.Full()) {
			x := AppImage{Image: i, Holes: []Hole{}}
			if r := s.of(i); r != nil {
				x.Scanned, x.Serious, x.Rest, x.Holes, x.digest = true, r.serious, r.rest, append(x.Holes, r.holes...), r.digest
			}
			a.Scanned = a.Scanned && x.Scanned
			a.Exploited, a.Serious = a.Exploited+len(x.Holes), a.Serious+x.Serious
			a.Images = append(a.Images, x)
		}
		out = append(out, a)
	}
	return out
}

// sortRisks puts first what needs you first: exploited now, then fixable, then open to the outside.
func sortRisks(l []AppRisk) {
	no := func(b bool) int {
		if b {
			return 0
		}
		return 1
	}
	fixable := func(a AppRisk) bool {
		return slices.ContainsFunc(a.Images, func(i AppImage) bool { return slices.ContainsFunc(i.Holes, func(h Hole) bool { return h.Fixed != "" }) })
	}
	slices.SortStableFunc(l, func(a, b AppRisk) int {
		return cmp.Or(no(a.Exploited > 0)-no(b.Exploited > 0), no(fixable(a))-no(fixable(b)), no(a.Outside != "")-no(b.Outside != ""),
			no(!a.Scanned)-no(!b.Scanned), b.Serious-a.Serious, strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name))
	})
}

// outsideOf says how people outside the cluster reach an app, or returns "".
func (n *Network) outsideOf(w Workload) string {
	for k, s := range n.services {
		if s.Namespace != w.Namespace || len(s.Spec.Selector) == 0 || !labels.SelectorFromSet(s.Spec.Selector).Matches(labels.Set(w.Labels)) {
			continue
		}
		for _, u := range n.uses[k] {
			if u.from == "" && !strings.Contains(u.why, byKubernetes) {
				return u.why
			}
		}
	}
	return ""
}

// Vulnerabilities lists every app, most urgent first. It only reads.
func (c *Cluster) Vulnerabilities(ctx context.Context) (*Vulnerabilities, error) {
	s, err := c.scans(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the scanner's reports: %w", err)
	}
	v := &Vulnerabilities{Scanner: s.scanner, Apps: []AppRisk{}}
	if s.scanner == "" {
		v.Install = installScanner()
		return v, nil
	}
	v.List, v.Listed, v.Old = s.kev.Released, len(s.kev.List), s.old()
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	n, err := c.network(ctx, ws, false, nil)
	if err != nil {
		return nil, err
	}
	ws = scannable(ws)
	v.Apps = s.risks(ws)
	stops, err := c.stops(ctx, ws)
	if err != nil {
		return nil, err
	}
	for i, w := range ws {
		v.Apps[i].Outside = n.outsideOf(w)
		v.Apps[i].Stops = append(v.Apps[i].Stops, stops[i]...)
	}
	if err := c.newerImages(ctx, v.Apps); err != nil {
		return nil, err
	}
	sortRisks(v.Apps)
	return v, nil
}

// old says what's wrong with the list of exploited vulnerabilities, if anything.
func (s *scans) old() string {
	if s.kev == nil || time.Since(s.kev.Released) < kevOld {
		return ""
	}
	out := "The list of exploited vulnerabilities is from " + day0(s.kev.Released) + "."
	if s.kevWhy != "" {
		out += " We couldn't fetch a newer one: " + strings.TrimSuffix(s.kevWhy, ".") + "."
	}
	return out
}

func day0(t time.Time) string { return t.UTC().Format("2 January 2006") }

// stops lists, for each app, what would hold back an attacker who used a hole in it.
func (c *Cluster) stops(ctx context.Context, ws []Workload) ([][]string, error) {
	deny := map[string]bool{}
	block, _, err := c.guarded(ctx, ws)
	if err != nil {
		return nil, err
	}
	for _, gvr := range []schema.GroupVersionResource{networkGVR, ciliumGVR} {
		if _, err := c.each(ctx, gvr, func(o unstructured.Unstructured) {
			if ours(&o) && o.GetName() == denyPolicy {
				deny[o.GetNamespace()] = true
			}
		}); err != nil {
			return nil, err
		}
	}
	out := make([][]string, len(ws))
	for i, w := range ws {
		for _, g := range Guards {
			if block[w.Namespace+"/"+guardName(g, w)] {
				out[i] = append(out[i], "This is blocked while it runs: "+lower(g.Attack))
			}
		}
		if deny[w.Namespace] {
			out[i] = append(out[i], "The network only lets it reach what it needs")
		}
		if ok, err := Rules[slices.IndexFunc(Rules, func(r Rule) bool { return r.ID == "no-root" })].Passes(w.Pod); err != nil {
			return nil, err
		} else if ok {
			out[i] = append(out[i], "It doesn't run as root")
		}
	}
	return out, nil
}
