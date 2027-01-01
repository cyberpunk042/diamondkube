package guard

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/yaml"
)

// Refusing images that attackers know how to break into. The rule itself never changes. It reads a
// list from a config map, which the wizard writes and the watcher keeps up to date.

// What happens to images with a vulnerability that's being exploited.
const (
	ExploitedOff   = "Off"
	ExploitedLater = "Later" // refused two weeks after it was found
	ExploitedNow   = "Now"
)

const (
	exploitedRule = "no-exploited-images"
	// RefusedList is the config map with the images that the rule refuses.
	RefusedList = "diamondkube-exploited"
	refusedKey  = "refused" // what the rule reads: a time and an image on each line
	reasonsKey  = "reasons" // the same as JSON, with why and since when
	updatedKey  = "updated"
	listLabel   = "diamondkube.io/list"
	listName    = "exploited"
	graceNote   = "diamondkube.io/after"

	graceDays = 14
	// An image that nobody uses any more stays on the list this long. Its report is gone by then.
	forgetAfter = 180 * day
	maxListSize = 900 << 10 // a config map holds 1 MB
	listStale   = 3 * day

	// exploitedTest is always on the list, so that the test attack also proves that the list is read.
	exploitedTest = pauseRepo + ":diamondkube-exploited"
)

// refusedImage is one entry of the list.
type refusedImage struct {
	Image  string    `json:"image,omitempty"` // canonical, with its version. Empty if that version is fine now
	Digest string    `json:"digest,omitempty"`
	IDs    []string  `json:"ids"`
	Since  time.Time `json:"since"` // when it was found
	Seen   time.Time `json:"seen"`  // when a report last said so
}

// grace is how long an image may still start after its vulnerability was found.
func (c Choices) grace() time.Duration {
	if c.Exploited == ExploitedLater {
		return graceDays * day
	}
	return 0
}

// refusals updates the list with what the scanner says now.
func refusals(old []refusedImage, s *scans, now time.Time) []refusedImage {
	now = now.UTC().Truncate(time.Second)
	var out []refusedImage
	done := map[*scan]bool{}
	ids := func(x *scan) (l []string) {
		for _, h := range x.holes {
			l = append(l, h.ID)
		}
		return l
	}
	for _, e := range old {
		byName, byDigest := s.by[e.Image], s.by[e.Digest]
		if e.Image == "" {
			byName = nil
		}
		if e.Digest == "" {
			byDigest = nil
		}
		switch x := cmp.Or(byName, byDigest); {
		case x == nil: // no report any more. That doesn't make it safe
			if now.Sub(e.Seen) < forgetAfter {
				out = append(out, e)
			}
		case byName != nil && len(byName.holes) == 0 && byName.digest != e.Digest && e.Digest != "" && (byDigest == nil || len(byDigest.holes) > 0):
			// The same version was built again without the hole. The old copy still has it.
			if e.Image = ""; now.Sub(e.Seen) < forgetAfter {
				out = append(out, e)
			}
		case len(x.holes) == 0 || done[x]: // fine after all, or already there
		default:
			done[x] = true
			out = append(out, refusedImage{Image: x.image, Digest: x.digest, IDs: ids(x), Since: e.Since, Seen: now})
			if e.Digest != "" && e.Digest != x.digest && byDigest == nil { // the old copy has a hole too
				out = append(out, refusedImage{Digest: e.Digest, IDs: e.IDs, Since: e.Since, Seen: e.Seen})
			}
		}
	}
	s.each(func(x *scan) {
		if len(x.holes) > 0 && !done[x] {
			done[x] = true
			out = append(out, refusedImage{Image: x.image, Digest: x.digest, IDs: ids(x), Since: now, Seen: now})
		}
	})
	slices.SortFunc(out, func(a, b refusedImage) int {
		return cmp.Or(b.Seen.Compare(a.Seen), strings.Compare(a.Image, b.Image), strings.Compare(a.Digest, b.Digest))
	})
	return out
}

// writtenAs lists the ways to write an image in a pod. Kyverno compares what's written.
func writtenAs(image string) []string {
	path, hub := strings.CutPrefix(image, "docker.io/")
	out := []string{image}
	if hub {
		out = append(out, path, "index.docker.io/"+path)
		if short, ok := strings.CutPrefix(path, "library/"); ok {
			out = append(out, short, "docker.io/"+short, "index.docker.io/"+short)
		}
	}
	for _, x := range slices.Clone(out) {
		if bare, ok := strings.CutSuffix(x, ":latest"); ok {
			out = append(out, bare)
		}
	}
	return out
}

// listData is what goes into the config map. If it's too long, the images seen longest ago go.
func listData(l []refusedImage, grace time.Duration, now time.Time) (map[string]string, error) {
	for {
		b, err := json.Marshal(l)
		if err != nil {
			return nil, err
		}
		s := &strings.Builder{}
		line := func(from time.Time, image string) { fmt.Fprintf(s, "%s %s\n", from.UTC().Format(time.RFC3339), image) }
		line(time.Unix(0, 0), exploitedTest)
		for _, e := range l {
			from := e.Since.Add(grace)
			if e.Image != "" {
				for _, x := range writtenAs(e.Image) {
					line(from, x)
				}
			}
			if e.Digest != "" {
				line(from, e.Digest)
			}
		}
		if len(b)+s.Len() < maxListSize || len(l) == 0 {
			return map[string]string{refusedKey: s.String(), reasonsKey: string(b), updatedKey: now.UTC().Format(time.RFC3339)}, nil
		}
		l = l[:len(l)*9/10]
	}
}

// refusedList reads the config map. It returns nil if there is none.
func (c *Cluster) refusedList(ctx context.Context, brand ...string) (*corev1.ConfigMap, []refusedImage, error) {
	ns, name := WatcherSpace, RefusedList
	if b := cmp.Or(first(brand), c.brandName()); b != brandDefault {
		ns, name = b, b+"-exploited"
	}
	m, err := c.kube.CoreV1().ConfigMaps(ns).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read the list of refused images: %w", err)
	}
	var l []refusedImage
	if s := m.Data[reasonsKey]; s != "" {
		if err := json.Unmarshal([]byte(s), &l); err != nil {
			return nil, nil, fmt.Errorf("the list of refused images is damaged. Delete the config map %s in %s, and run the wizard again: %w", name, ns, err)
		}
	}
	return m, l, nil
}

// first is the first of s that isn't empty, or "".
func first(s []string) string {
	if len(s) > 0 {
		return s[0]
	}
	return ""
}

// refused works out the list for today and remembers the exact list it read. It changes nothing.
func (c *Cluster) refused(ctx context.Context) ([]refusedImage, imageListBaseline, error) {
	// Apply writes the default list, and admission reads it even with branded policy names.
	m, old, err := c.refusedList(ctx, brandDefault)
	if err != nil {
		return nil, imageListBaseline{}, err
	}
	baseline := listBaseline(refusedListKind, m)
	s, err := c.scans(ctx)
	if err != nil {
		return nil, imageListBaseline{}, fmt.Errorf("read the scanner's reports: %w", err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return refusals(withSeen(old, c.seen), s, time.Now()), baseline, nil
}

// withSeen adds what the program saw earlier. Otherwise someone who first replaces an image, and then
// turns the rule on, would have a list without the old image.
func withSeen(old, seen []refusedImage) []refusedImage {
	out := slices.Clone(old)
	for _, x := range seen {
		if !slices.ContainsFunc(old, func(e refusedImage) bool {
			return e.Digest != "" && e.Digest == x.Digest || e.Digest == "" && x.Digest == "" && e.Image == x.Image
		}) {
			out = append(out, x)
		}
	}
	return out
}

// imageListKind identifies a managed list by the label its admission policies read.
type imageListKind string

const (
	refusedListKind imageListKind = listName
	scannedListKind imageListKind = scannedName
)

// name is the feature name used in recovery errors.
func (kind imageListKind) name() string {
	if kind == refusedListKind {
		return "refused"
	}
	return "scanned"
}

// keys returns only the data fields owned by this feature.
func (kind imageListKind) keys() [3]string {
	if kind == scannedListKind {
		return [3]string{scannedKey, imagesKey, updatedKey}
	}
	return [3]string{refusedKey, reasonsKey, updatedKey}
}

// imageListBaseline identifies the object from which the plan's list data was derived.
// exists distinguishes a confirmed absence from an existing list, even if the latter has no data.
type imageListBaseline struct {
	namespace string
	name      string
	uid       types.UID
	version   string
	exists    bool
}

// listBaseline captures the identity of the default list read during planning, including its absence.
func listBaseline(kind imageListKind, m *corev1.ConfigMap) imageListBaseline {
	name := RefusedList
	if kind == scannedListKind {
		name = ScannedList
	}
	b := imageListBaseline{namespace: WatcherSpace, name: name}
	if m != nil {
		b.namespace, b.name = m.Namespace, m.Name
		b.uid, b.version, b.exists = m.UID, m.ResourceVersion, true
	}
	return b
}

// imageListChange remembers the list before and after a write. A nil after means the write outcome is unconfirmed.
type imageListChange struct {
	kind   imageListKind
	before *corev1.ConfigMap
	after  *corev1.ConfigMap
}

// saveRefused puts the list in the cluster, before the rule that reads it, and returns recovery information.
func (c *Cluster) saveRefused(ctx context.Context, l []refusedImage, grace time.Duration, baseline imageListBaseline) (*imageListChange, error) {
	data, err := listData(l, grace, time.Now())
	if err != nil {
		return nil, err
	}
	if err := c.ownSpace(ctx); err != nil {
		return nil, err
	}
	parts, err := refusedListParts()
	if err != nil {
		return nil, err
	}
	var wanted corev1.ConfigMap
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(parts[1].Object, &wanted); err != nil {
		return nil, err
	}
	wanted.Data = data
	if err := c.write(ctx, parts[0]); err != nil {
		return nil, err
	}
	return c.writeImageList(ctx, &wanted, refusedListKind, baseline)
}

// ownsImageList checks both ownership and the label the admission policy uses to find the list.
func ownsImageList(m *corev1.ConfigMap, kind imageListKind) bool {
	return m.Labels[managedByLabel] == managedBy && m.Labels[listLabel] == string(kind)
}

// copyImageListData changes only the three fields owned by this feature, including restoring absent keys.
func copyImageListData(to, from *corev1.ConfigMap, kind imageListKind) {
	if to.Data == nil {
		to.Data = map[string]string{}
	}
	for _, key := range kind.keys() {
		if value, ok := from.Data[key]; ok {
			to.Data[key] = value
		} else {
			delete(to.Data, key)
		}
	}
}

// writeImageList verifies the planning baseline, then uses a resource-version-checked write.
func (c *Cluster) writeImageList(ctx context.Context, wanted *corev1.ConfigMap, kind imageListKind, baseline imageListBaseline) (*imageListChange, error) {
	stale := fmt.Errorf("%w: the %s-image list %s/%s no longer matches the planning read", ErrChanged, kind.name(), wanted.Namespace, wanted.Name)
	if baseline.namespace != wanted.Namespace || baseline.name != wanted.Name {
		return nil, stale
	}
	configMaps := c.kube.CoreV1().ConfigMaps(wanted.Namespace)
	before, err := configMaps.Get(ctx, wanted.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		if baseline.exists {
			return nil, stale
		}
		change := &imageListChange{kind: kind}
		// Create, rather than apply, so a concurrent creation cannot be overwritten.
		after, err := configMaps.Create(ctx, wanted, metav1.CreateOptions{FieldManager: managedBy})
		if apierrors.IsAlreadyExists(err) {
			return nil, errors.Join(stale, err)
		}
		if err == nil {
			change.after = after
		}
		return change, err
	}
	if err != nil {
		return nil, err
	}
	if !baseline.exists || baseline.uid != before.UID || baseline.version != before.ResourceVersion {
		return nil, stale
	}
	if !ownsImageList(before, kind) || before.UID == "" || before.ResourceVersion == "" {
		return nil, fmt.Errorf("the list %s/%s cannot be identified as ours, so it was left alone", wanted.Namespace, wanted.Name)
	}
	change := &imageListChange{kind: kind, before: before.DeepCopy()}
	next := before.DeepCopy()
	copyImageListData(next, wanted, kind)
	after, err := configMaps.Update(ctx, next, metav1.UpdateOptions{FieldManager: managedBy})
	if apierrors.IsConflict(err) || apierrors.IsNotFound(err) {
		// The server explicitly rejected this write; there is nothing from it to recover.
		return nil, errors.Join(stale, err)
	}
	if err == nil {
		change.after = after
	}
	return change, err
}

// finishImageListChanges recovers writes in reverse order on failure, with an independent deadline per list.
// Each recovery is attempted even if another fails; none inherits Apply's cancellation.
func (c *Cluster) finishImageListChanges(ctx context.Context, cause error, changes ...*imageListChange) error {
	if cause == nil {
		return nil
	}
	for _, change := range slices.Backward(changes) {
		if change == nil {
			continue
		}
		recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 20*time.Second)
		err := c.restoreImageListChange(recoveryCtx, change)
		cancel()
		if err != nil {
			cause = errors.Join(cause, fmt.Errorf("%s-image list recovery incomplete: %w", change.kind.name(), err))
		}
	}
	return cause
}

// restoreImageListChange restores the old data only if the exact object we wrote is still current.
// An unconfirmed write or a newly created list is deliberately left for an operator to inspect.
func (c *Cluster) restoreImageListChange(ctx context.Context, change *imageListChange) error {
	if change.after == nil {
		return errors.New("the list write outcome is unconfirmed; no cleanup was attempted")
	}
	after := change.after
	if change.before == nil {
		return fmt.Errorf("the newly created list %s/%s was retained because active policies may read it", after.Namespace, after.Name)
	}
	configMaps := c.kube.CoreV1().ConfigMaps(after.Namespace)
	current, err := configMaps.Get(ctx, after.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if after.UID != change.before.UID || after.ResourceVersion == "" ||
		current.UID != after.UID || current.ResourceVersion != after.ResourceVersion || !ownsImageList(current, change.kind) {
		return fmt.Errorf("the list %s/%s changed after the write; newer state was left alone", after.Namespace, after.Name)
	}
	next := current.DeepCopy()
	copyImageListData(next, change.before, change.kind)
	// The API server checks resourceVersion again, including changes between the GET and UPDATE.
	_, err = configMaps.Update(ctx, next, metav1.UpdateOptions{FieldManager: managedBy})
	return err
}

// ownSpace returns an error if somebody else made a namespace with our name.
func (c *Cluster) ownSpace(ctx context.Context) error {
	space := c.brandName()
	ns, err := c.kube.CoreV1().Namespaces().Get(ctx, space, metav1.GetOptions{})
	if err == nil && ns.Labels[managedByLabel] != managedBy {
		return fmt.Errorf("there is already a namespace called %s, and DiamondKube didn't make it", space)
	}
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// refusedListParts returns the namespace and the config map of the list, without its lines.
func refusedListParts(brand ...string) (out []*unstructured.Unstructured, err error) {
	parts, err := watcherParts("", "", WatcherWish{}, brand...)
	for _, o := range parts {
		if o.GetKind() == "Namespace" || strings.HasSuffix(o.GetName(), "-exploited") {
			out = append(out, o)
		}
	}
	return out, err
}

// refusedListFile is the list as YAML for the export. It's empty there: the watcher fills it.
func refusedListFile(brand ...string) (string, error) {
	parts, err := refusedListParts(brand...)
	if err != nil {
		return "", err
	}
	var out []string
	for _, o := range parts {
		b, err := yaml.Marshal(o.Object)
		if err != nil {
			return "", err
		}
		out = append(out, string(b))
	}
	return strings.Join(out, "---\n"), nil
}

// refreshRefused brings the list up to date. The watcher does this after each full check.
func (c *Cluster) refreshRefused(ctx context.Context, grace time.Duration) error {
	m, old, err := c.refusedList(ctx)
	if err != nil {
		return err
	}
	if m == nil { // the check already says that it's gone
		return nil
	}
	s, err := c.scans(ctx)
	if err != nil {
		return fmt.Errorf("read the scanner's reports: %w", err)
	}
	now := time.Now()
	data, err := listData(refusals(old, s, now), grace, now)
	if err != nil {
		return err
	}
	if at, err := time.Parse(time.RFC3339, m.Data[updatedKey]); err == nil && now.Sub(at) < time.Hour && data[refusedKey] == m.Data[refusedKey] {
		return nil // only the times would change
	}
	if m.Data == nil {
		m.Data = map[string]string{}
	}
	maps.Copy(m.Data, data)
	_, err = c.kube.CoreV1().ConfigMaps(m.Namespace).Update(ctx, m, metav1.UpdateOptions{})
	return err
}

// removeRefused takes the list away, once no rule reads it any more.
func (c *Cluster) removeRefused(ctx context.Context) error {
	m, _, err := c.refusedList(ctx)
	if m == nil && err == nil {
		return nil
	}
	err = c.kube.CoreV1().ConfigMaps(c.brandName()).Delete(ctx, c.watcherName(RefusedList), metav1.DeleteOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// reviewRefused checks what the rule against exploited images needs to work.
func (c *Cluster) reviewRefused(ctx context.Context, v *Review, r *Record, saved map[string]*unstructured.Unstructured) error {
	if !r.Answers.refusesExploited() || !slices.ContainsFunc(slices.Collect(maps.Values(saved)), func(o *unstructured.Unstructured) bool {
		return strings.HasPrefix(o.GetName(), policyPrefix+exploitedRule)
	}) {
		return nil
	}
	if c.scanner() == "" {
		v.add(Broken, "Nothing scans for vulnerabilities any more", "So images with a new one that's being exploited aren't refused. Install the scanner again.")
	}
	m, _, err := c.refusedList(ctx)
	if err != nil {
		return err
	}
	const title = "Images with exploited vulnerabilities aren't refused"
	space, list := c.brandName(), c.watcherName(RefusedList)
	switch {
	case m == nil || m.Labels[listLabel] != listName:
		v.add(Broken, title, "Kyverno's list of them is gone: the config map "+list+" in "+space+". Run the wizard again to write it.")
	case !strings.Contains(m.Data[refusedKey], " "+exploitedTest+"\n"):
		v.add(Broken, title, "Kyverno's list of them is empty or was changed: the config map "+list+" in "+space+". Run the wizard again to write it.")
	default:
		if at, err := time.Parse(time.RFC3339, m.Data[updatedKey]); err != nil || time.Since(at) > listStale {
			v.add(Warning, "The list of refused images is out of date", "It was written on "+day0(at)+". The watcher keeps it up to date. Without the watcher, run the wizard again.")
		}
	}
	return nil
}

// reviewHoles lists what's being exploited in the apps that run now. One vulnerability is one notice,
// however many apps have it.
func (c *Cluster) reviewHoles(ctx context.Context, v *Review, ws []Workload) error {
	s, err := c.scans(ctx)
	if err != nil || s.scanner == "" {
		return err
	}
	if old := s.old(); old != "" {
		v.add(Warning, "You may miss newly exploited vulnerabilities", old)
	}
	type where struct {
		hole Hole
		apps []string
	}
	by := map[string]*where{}
	v.scanned = map[string]bool{}
	for _, a := range s.risks(scannable(ws)) {
		app := a.Name + " in " + a.Namespace
		v.scanned[app] = a.Scanned
		for _, i := range a.Images {
			for _, h := range i.Holes {
				w := by[h.ID]
				if w == nil {
					w = &where{hole: h}
					by[h.ID] = w
				}
				if !slices.Contains(w.apps, app) {
					w.apps = append(w.apps, app)
				}
			}
		}
	}
	for _, id := range slices.Sorted(maps.Keys(by)) {
		w := by[id]
		fix := "No fixed version of " + w.hole.Package + " is known yet."
		if w.hole.Fixed != "" {
			fix = "Fixed in " + w.hole.Package + " " + w.hole.Fixed + ", so use a newer image."
		}
		v.Notices = append(v.Notices, Notice{Level: Warning, Title: id + " is known to be exploited, and " + plural(len(w.apps), "app has", "apps have") + " it",
			Detail: w.hole.Name + ". In " + few3(w.apps) + ". " + fix, apps: w.apps, id: id})
	}
	return nil
}

// match finds the entry for an image as an app writes it.
func matchRefused(l []refusedImage, image string) *refusedImage {
	x, err := canonical(image)
	if err != nil {
		return nil
	}
	_, digest, pinned := strings.Cut(x, "@")
	i := slices.IndexFunc(l, func(e refusedImage) bool {
		if pinned {
			return e.Digest == digest
		}
		return e.Image == x
	})
	if i < 0 {
		return nil
	}
	return &l[i]
}

// exploitedImages is the rule. With a digest, only the digest counts, because it says exactly what
// runs. A missing list refuses nothing, so the check looks after that.
func exploitedImages(c Choices, l []refusedImage) Rule {
	after := "at once"
	if c.Exploited == ExploitedLater {
		after = strconv.Itoa(graceDays) + " days"
	}
	return Rule{
		ID: exploitedRule, Title: "No images that attackers know how to break into",
		Why:    "Attackers are known to use a vulnerability in these, according to the US government's public list.",
		Fix:    "Use a newer version. If the same version was built again, name the new copy by its digest.",
		Attack: "Run an image with a vulnerability that's being exploited",
		CEL: everyContainer +
			`.all(c, !((c.image.contains("@") ? c.image.split("@")[1] : c.image) in variables.refused))`,
		violate: func(_, c map[string]any) { c["image"] = exploitedTest },
		debug:   true,
		check: func(pod map[string]any) string {
			var out []string
			for _, i := range podImages(pod) {
				if e := matchRefused(l, i); e != nil {
					out = append(out, i+" has "+few3(e.IDs)+".")
				}
			}
			return strings.Join(out, " ")
		},
		from: func(pod map[string]any) time.Time {
			var first time.Time
			for _, i := range podImages(pod) {
				if e := matchRefused(l, i); e != nil {
					if t := e.Since.Add(c.grace()); first.IsZero() || t.Before(first) {
						first = t
					}
				}
			}
			return first
		},
		adjust: func(o *unstructured.Unstructured, _ string) {
			a := o.GetAnnotations()
			a[graceNote] = after
			o.SetAnnotations(a)
			spec := o.Object["spec"].(map[string]any)
			spec["variables"] = []any{map[string]any{"name": "refused", "expression": fmt.Sprintf(
				`dyn(resource.List("v1", "configmaps", %q, {%q: %q}).items).map(m, string(m.?data.?%s.orValue(""))).join("\n").split("\n")`+
					`.filter(x, x.contains(" ") && timestamp(x.split(" ")[0]) <= time.now()).map(x, x.split(" ")[1])`, WatcherSpace, listLabel, listName, refusedKey)}}
		},
	}
}

var errNoScanner = errors.New("nothing scans this cluster, so no image can be refused for its vulnerabilities. Install a scanner first, or turn that off in step 3")

func (c Choices) refusesExploited() bool {
	return c.Exploited == ExploitedLater || c.Exploited == ExploitedNow
}

// installScanner is the way we suggest: an exact copy of each part, whose signatures our own tests
// check, without the rights and scans that DiamondKube doesn't use.
func installScanner() *Step {
	return &Step{Text: "Install a scanner. Trivy Operator is open source, and writes its results into your cluster.",
		Risk:    "It starts a scan job for each app, so expect extra load at first. Images from a registry that needs a password stay unscanned until you also give it that password.",
		Command: "helm install trivy-operator " + trivyChart + " --version " + trivyChartVersion + " \\\n  --namespace trivy-system --create-namespace \\\n  " + strings.Join(trivySettings, " \\\n  ")}
}

const (
	trivyChart        = "trivy-operator --repo https://aquasecurity.github.io/helm-charts/"
	trivyChartVersion = "0.39.0"
)

// trivySettings pin the images by digest. In March 2026 attackers replaced versions of Trivy, and
// only pinned copies were safe. They also turn off what we don't read, and the right to read every
// secret in the cluster. Everything runs as a normal user, or the rule against root would stop the scans.
var trivySettings = []string{
	"--set image.tag=0.37.0@sha256:4dfe61ed257069e865b695f4bf9b7a03c858507aa14a281358902c7716048a46",
	"--set trivy.image.tag=0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36",
	"--set podSecurityContext.runAsNonRoot=true",
	"--set podSecurityContext.seccompProfile.type=RuntimeDefault",
	"--set podSecurityContext.runAsUser=10000",
	"--set trivyOperator.scanJobPodTemplatePodSecurityContext.runAsNonRoot=true",
	"--set trivyOperator.scanJobPodTemplatePodSecurityContext.seccompProfile.type=RuntimeDefault",
	"--set trivyOperator.scanJobPodTemplatePodSecurityContext.runAsUser=10000",
	"--set trivyOperator.scanJobPodTemplatePodSecurityContext.runAsGroup=10000",
	"--set operator.scanJobsConcurrentLimit=3", // ten at once is too much for a small cluster
	// An app with several containers is scanned by as many at once. With a cache in a file they lock each
	// other out, and the operator doesn't try again until the app changes. Trivy recommends this instead.
	"--set trivy.configFile.cache.backend=memory",
	"--set operator.accessGlobalSecretsAndServiceAccount=false",
	"--set operator.configAuditScannerEnabled=false",
	"--set operator.rbacAssessmentScannerEnabled=false",
	"--set operator.infraAssessmentScannerEnabled=false",
	"--set operator.clusterComplianceEnabled=false",
	"--set operator.exposedSecretScannerEnabled=false",
	"--set operator.sbomGenerationEnabled=false",
}
