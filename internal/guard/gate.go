package guard

import (
	"bytes"
	"cmp"
	"context"
	_ "embed" // for the parts of the gate
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

// A new image waits until it was scanned. Refusing the pod wouldn't work: Trivy Operator only looks at apps that
// have a pod. So the pod may exist, but not start. Kyverno puts a scheduling gate on it, which Kubernetes itself
// honours: no node gets the pod, so no node even downloads the image. The scanner sees the pod and scans the image,
// and then the watcher takes the gate off. Three policies do this together:
//
//   - one that puts the gate on, for each new pod with an image that isn't on the list of scanned ones
//   - one that refuses what gets past that, such as another image in a pod that already runs
//   - one that Kubernetes itself follows: only the watcher may take the gate off, and it may do nothing else to a pod

// Answers to: may an image start before it was scanned?
const (
	ScanFirstOff = "Off"
	ScanFirstOn  = "On"
)

const (
	scannedRule = "scanned-images"
	waitPolicy  = policyPrefix + scannedRule + "-wait"
	guardPolicy = policyPrefix + scannedRule + "-guard"
	// ScannedList is the config map with the images that were scanned.
	ScannedList = "diamondkube-scanned"
	scannedKey  = "scanned" // what the rules read: an image on each line
	imagesKey   = "images"  // the same as JSON, with when a report last said so
	scannedName = "scanned"
	listStart   = "# Each line is an image that was scanned"

	scanGate    = "diamondkube.io/scan"
	releaseRole = "diamondkube-release"
	watcherUser = "system:serviceaccount:" + WatcherSpace + ":" + WatcherNotes

	// longWait is how long a scan may take before the check speaks up.
	longWait = 15 * time.Minute

	// scannedTest is never on the list, for the test attack.
	scannedTest = pauseRepo + ":diamondkube-not-scanned"
)

//go:embed gate.yaml
var gateYAML []byte

var mutatingGVR = schema.GroupVersionResource{Group: "policies.kyverno.io", Version: "v1", Resource: "mutatingpolicies"}

var (
	errGateScanner = errors.New("only Trivy Operator can scan an image before it starts, and it isn't here. Install it, or let new images start in step 3")
	errGateKinds   = errors.New("new images can only wait for their scan with Kubernetes 1.30 or later, and a Kyverno that can change new pods. Turn it off in step 3")
)

// scannedImage is one entry of the list.
type scannedImage struct {
	Image  string    `json:"image,omitempty"` // canonical, with its version
	Digest string    `json:"digest,omitempty"`
	Seen   time.Time `json:"seen"`
}

// scansFirst tells whether new images wait for their scan.
func (c Choices) scansFirst() bool { return c.ScanFirst == ScanFirstOn }

// canGate tells whether this cluster can let new images wait: it takes a scanner that looks at waiting pods, and
// both kinds of policies.
func (c *Cluster) canGate() error {
	if c.scanner() != trivyOperator {
		return errGateScanner
	}
	if !c.serves(mutatingGVR) || !c.serves(lockGVR) {
		return errGateKinds
	}
	return nil
}

// withScans adds what the scanner says now to the list. An image stays on it for a long time after its report is gone:
// an app that nobody touched has to be able to come back.
func withScans(old []scannedImage, s *scans, now time.Time) []scannedImage {
	now = now.UTC().Truncate(time.Second)
	type id struct{ image, digest string }
	at := map[id]time.Time{}
	for _, e := range old {
		if now.Sub(e.Seen) < forgetAfter {
			at[id{e.Image, e.Digest}] = e.Seen
		}
	}
	s.each(func(x *scan) {
		if x.image != "" || x.digest != "" {
			at[id{x.image, x.digest}] = now
		}
	})
	out := make([]scannedImage, 0, len(at))
	for k, seen := range at {
		out = append(out, scannedImage{k.image, k.digest, seen})
	}
	slices.SortFunc(out, func(a, b scannedImage) int {
		return cmp.Or(b.Seen.Compare(a.Seen), strings.Compare(a.Image, b.Image), strings.Compare(a.Digest, b.Digest))
	})
	return out
}

// wasScanned tells whether an image, as an app writes it, is on the list. With a digest, only the digest counts.
func wasScanned(l []scannedImage, image string) bool {
	if image == proberImage {
		return true
	}
	x, err := canonical(image)
	if err != nil {
		return false
	}
	_, digest, pinned := strings.Cut(x, "@")
	return slices.ContainsFunc(l, func(e scannedImage) bool {
		if pinned {
			return e.Digest == digest
		}
		return e.Image == x
	})
}

// scannedData is what goes into the config map. If it's too long, the images seen longest ago go.
func scannedData(l []scannedImage, now time.Time) (map[string]string, error) {
	for {
		b, err := json.Marshal(l)
		if err != nil {
			return nil, err
		}
		// Our own test pods start before anything lets a waiting pod go. We name their image by its exact content, which
		// nobody can change, so it needs no scan here. The rule against exploited images still holds for it.
		_, own, _ := strings.Cut(proberImage, "@")
		s, on := &strings.Builder{}, map[string]bool{own: true}
		s.WriteString(listStart + "\n" + own + "\n")
		for _, e := range l {
			for _, x := range append(writtenAs(e.Image), e.Digest) {
				if x != "" && !on[x] {
					on[x] = true
					s.WriteString(x + "\n")
				}
			}
		}
		if len(b)+s.Len() < maxListSize || len(l) == 0 {
			return map[string]string{scannedKey: s.String(), imagesKey: string(b), updatedKey: now.UTC().Format(time.RFC3339)}, nil
		}
		l = l[:len(l)*9/10]
	}
}

// scannedList reads the config map. It returns nil if there is none.
func (c *Cluster) scannedList(ctx context.Context, brand ...string) (*corev1.ConfigMap, []scannedImage, error) {
	ns, name := WatcherSpace, ScannedList
	if b := cmp.Or(first(brand), c.brandName()); b != brandDefault {
		ns, name = b, b+"-scanned"
	}
	m, err := c.kube.CoreV1().ConfigMaps(ns).Get(ctx, name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("read the list of scanned images: %w", err)
	}
	var l []scannedImage
	if s := m.Data[imagesKey]; s != "" {
		if err := json.Unmarshal([]byte(s), &l); err != nil {
			return nil, nil, fmt.Errorf("the list of scanned images is damaged. Delete the config map %s in %s, and run the wizard again: %w", name, ns, err)
		}
	}
	return m, l, nil
}

// scanned works out the list for today and remembers the exact list it read. It changes nothing.
func (c *Cluster) scanned(ctx context.Context) ([]scannedImage, imageListBaseline, error) {
	// Apply writes the default list, and admission reads it even with branded policy names.
	m, old, err := c.scannedList(ctx, brandDefault)
	if err != nil {
		return nil, imageListBaseline{}, err
	}
	baseline := listBaseline(scannedListKind, m)
	s, err := c.scans(ctx)
	if err != nil {
		return nil, imageListBaseline{}, fmt.Errorf("read the scanner's reports: %w", err)
	}
	return withScans(old, s, time.Now()), baseline, nil
}

// gateParts returns the namespace, the list, and the watcher's right to let pods start.
func gateParts(brand ...string) ([]*unstructured.Unstructured, error) {
	all, err := watcherParts("", "", WatcherWish{}, brand...)
	if err != nil {
		return nil, err
	}
	out := all[:1]
	d := yamlutil.NewYAMLOrJSONDecoder(bytes.NewReader(gateYAML), 4096)
	for {
		o := &unstructured.Unstructured{}
		if err := d.Decode(&o.Object); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		if len(brand) > 0 && brand[0] != "" && brand[0] != brandDefault {
			renameBrand(o, brandDefault, brand[0])
		}
		mark(o)
		out = append(out, o)
	}
}

// gateFile is the same as YAML, for the export. The list is empty there: the watcher fills it, and until then nothing waits.
func gateFile(brand ...string) (string, error) {
	parts, err := gateParts(brand...)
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

// saveScanned puts the list in the cluster, before the rules that read it, and returns recovery information.
func (c *Cluster) saveScanned(ctx context.Context, l []scannedImage, baseline imageListBaseline) (*imageListChange, error) {
	if err := c.ownSpace(ctx); err != nil {
		return nil, err
	}
	data, err := scannedData(l, time.Now())
	if err != nil {
		return nil, err
	}
	parts, err := gateParts()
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
	return c.writeImageList(ctx, &wanted, scannedListKind, baseline)
}

// allowRelease gives the watcher its right to let pods start. It's only written while the policy that limits it is there.
func (c *Cluster) allowRelease(ctx context.Context) error {
	parts, err := gateParts()
	if err != nil {
		return err
	}
	for _, o := range parts[2:] {
		if err := c.write(ctx, o); err != nil {
			return err
		}
	}
	return nil
}

// hasGate tells whether new images wait for their scan with these policies.
func hasGate(l []*unstructured.Unstructured) bool {
	return slices.ContainsFunc(l, func(o *unstructured.Unstructured) bool { return o.GetName() == waitPolicy })
}

// settleGate finishes a change of the rules. If new images wait from now on, the watcher gets its right. If they
// waited until now, it loses that, and we let start what still waits: nobody else would.
func (c *Cluster) settleGate(ctx context.Context, before, now []*unstructured.Unstructured) error {
	if hasGate(now) {
		return c.allowRelease(ctx)
	}
	if !hasGate(before) {
		return nil
	}
	parts, err := gateParts()
	if err != nil {
		return err
	}
	for _, o := range slices.Backward(parts[2:]) {
		if err := c.watcherClient(o.GetKind(), o.GetNamespace()).Delete(ctx, o.GetName(), metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("take back the watcher's right to let pods start: %w", err)
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	brand := c.brandName()
	stands, err := c.kube.CoreV1().Pods(brand).List(ctx, metav1.ListOptions{LabelSelector: standInLabel})
	if err != nil {
		return err
	}
	for _, p := range stands.Items {
		if err := c.kube.CoreV1().Pods(brand).Delete(ctx, p.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return err
		}
	}
	for { // the API server needs a moment to forget the policy that only lets the watcher do this
		l, err := c.gated(ctx)
		if err != nil {
			return err
		}
		var last error
		for i := range l {
			if err := c.ungate(ctx, &l[i]); err != nil {
				last = fmt.Errorf("let %s in %s start: %w", l[i].Name, l[i].Namespace, err)
			}
		}
		if last == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return last
		case <-time.After(time.Second):
		}
	}
}

// removeScanned takes the list away, once no rule reads it any more.
func (c *Cluster) removeScanned(ctx context.Context) error {
	err := c.kube.CoreV1().ConfigMaps(c.brandName()).Delete(ctx, c.watcherName(ScannedList), metav1.DeleteOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// gated lists the pods that wait for a scan.
func (c *Cluster) gated(ctx context.Context) (out []corev1.Pod, err error) {
	o := metav1.ListOptions{FieldSelector: "status.phase=Pending", Limit: 500}
	for {
		l, err := c.kube.CoreV1().Pods("").List(ctx, o)
		if err != nil {
			return nil, fmt.Errorf("list the pods that wait: %w", err)
		}
		for _, p := range l.Items {
			if p.DeletionTimestamp == nil && gateOf(&p) >= 0 {
				out = append(out, p)
			}
		}
		if o.Continue = l.Continue; o.Continue == "" {
			return out, nil
		}
	}
}

// gateOf finds our gate among those of a pod. It's -1 if there is none.
func gateOf(p *corev1.Pod) int {
	return slices.IndexFunc(p.Spec.SchedulingGates, func(g corev1.PodSchedulingGate) bool { return g.Name == scanGate })
}

// ungate takes our gate off a pod. The patch only works on exactly the pod that we looked at, so nobody can swap the
// image in between.
func (c *Cluster) ungate(ctx context.Context, p *corev1.Pod) error {
	at := fmt.Sprintf("/spec/schedulingGates/%d", gateOf(p))
	b, err := json.Marshal([]map[string]any{
		{"op": "test", "path": "/metadata/resourceVersion", "value": p.ResourceVersion},
		{"op": "test", "path": at + "/name", "value": scanGate},
		{"op": "remove", "path": at},
	})
	if err != nil {
		return err
	}
	_, err = c.kube.CoreV1().Pods(p.Namespace).Patch(ctx, p.Name, types.JSONPatchType, b, metav1.PatchOptions{FieldManager: managedBy})
	if apierrors.IsNotFound(err) {
		return nil
	}
	return err
}

// imagesOf lists the images that a pod starts.
func imagesOf(p *corev1.Pod) (out []string) {
	for _, l := range [][]corev1.Container{p.Spec.InitContainers, p.Spec.Containers} {
		for _, ct := range l {
			if !slices.Contains(out, ct.Image) {
				out = append(out, ct.Image)
			}
		}
	}
	return out
}

// release lets the waiting pods start whose images were scanned by now. The watcher does this every few seconds. It
// returns how many started. Whatever a rule still refuses, such as an image that attackers know how to break into, keeps
// waiting: Kyverno looks at the pod once more when the gate goes.
func (c *Cluster) release(ctx context.Context, load func(context.Context) (*Record, error)) (int, error) {
	pods, err := c.gated(ctx)
	if err != nil || len(pods) == 0 {
		return 0, err
	}
	r, err := load(ctx)
	if err != nil {
		return 0, err
	}
	if !r.Answers.scansFirst() { // whoever turned it off lets them go
		return 0, nil
	}
	m, list, err := c.scannedList(ctx)
	if err != nil || m == nil { // the check says that it's gone
		return 0, err
	}
	holds := r.gateHolds()
	waits := func(p corev1.Pod) bool {
		return holds(&p) && slices.ContainsFunc(imagesOf(&p), func(i string) bool { return !wasScanned(list, i) })
	}
	if slices.ContainsFunc(pods, waits) {
		// The scanner writes its report next to the app, so there's no need to read all of them.
		s := &scans{scanner: trivyOperator, by: map[string]*scan{}}
		s.kev, _ = kev.now(ctx)
		spaces := map[string]bool{WatcherSpace: true}
		for _, p := range pods {
			spaces[p.Namespace] = spaces[p.Namespace] || waits(p)
		}
		for ns, look := range spaces {
			if !look {
				continue
			}
			if _, err := c.pagesIn(ctx, trivyGVR, ns, reportsAtOnce, func(o unstructured.Unstructured) { s.add(trivyReport(&o, s.kev)) }); err != nil {
				return 0, err
			}
		}
		list = withScans(list, s, time.Now())
		if err := c.updateScanned(ctx, m, list); err != nil {
			return 0, err
		}
		if err := c.standIns(ctx, pods, list); err != nil {
			return 0, err
		}
	}
	if pods = slices.DeleteFunc(pods, waits); len(pods) == 0 {
		return 0, nil
	}
	if r.Answers.refusesExploited() { // what the scan just found has to count before the pod starts
		if err := c.refreshRefused(ctx, r.Answers.grace()); err != nil {
			return 0, err
		}
	}
	n := 0
	var errs []error
	for i := range pods {
		switch err := c.ungate(ctx, &pods[i]); {
		case err == nil:
			n++
		case apierrors.IsConflict(err), apierrors.IsInvalid(err), strings.Contains(err.Error(), policyPrefix): // next time, or a rule says no
		default:
			errs = append(errs, fmt.Errorf("let %s in %s start: %w", pods[i].Name, pods[i].Namespace, err))
		}
	}
	return n, errors.Join(errs...)
}

// gateHolds tells whether a pod that waits would still have to, by the rules of now. Someone may have made an exception
// for its app since it was made, or left its namespace out.
func (r *Record) gateHolds() func(p *corev1.Pod) bool {
	var out []string
	i := slices.IndexFunc(r.Policies, func(o map[string]any) bool {
		return o["kind"] == "MutatingPolicy" && (&unstructured.Unstructured{Object: o}).GetName() == waitPolicy
	})
	if i >= 0 {
		out = excluded(&unstructured.Unstructured{Object: r.Policies[i]})
	}
	return func(p *corev1.Pod) bool {
		if i < 0 || slices.Contains(out, p.Namespace) {
			return false
		}
		if len(r.Answers.Exceptions) == 0 {
			return true
		}
		w := Workload{Namespace: p.Namespace, Pod: map[string]any{"spec": map[string]any{"serviceAccountName": cmp.Or(p.Spec.ServiceAccountName, "default")}}}
		var l []any
		for _, i := range imagesOf(p) {
			l = append(l, map[string]any{"image": i})
		}
		w.Pod["spec"].(map[string]any)["containers"] = l
		return !slices.ContainsFunc(r.Answers.Exceptions, func(x Exception) bool {
			return slices.Contains(x.Rules, scannedRule) && !x.over(time.Now()) && x.match(w)
		})
	}
}

// standIns lets the scanner see images that only a tool puts into pods, such as the proxy of a service mesh. Trivy Operator
// reads the app's own definition, where they aren't. So each gets a pod of its own in the watcher's namespace, which
// never starts. Once the image was scanned, the pod goes again.
func (c *Cluster) standIns(ctx context.Context, waiting []corev1.Pod, list []scannedImage) error {
	brand := c.brandName()
	pods := c.kube.CoreV1().Pods(brand)
	l, err := pods.List(ctx, metav1.ListOptions{LabelSelector: standInLabel})
	if err != nil {
		return fmt.Errorf("list the pods that stand in for a scan: %w", err)
	}
	there := map[string]bool{}
	for _, p := range l.Items {
		image := p.Spec.Containers[0].Image
		if there[image] = true; !wasScanned(list, image) && time.Since(p.CreationTimestamp.Time) < standInFor {
			continue
		}
		if err := pods.Delete(ctx, p.Name, metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("remove a pod that stood in for a scan: %w", err)
		}
	}
	for i := range waiting {
		own, err := c.ownImages(ctx, &waiting[i])
		if err != nil {
			return err
		}
		for _, image := range imagesOf(&waiting[i]) {
			if own == nil || slices.Contains(own, image) || there[image] || wasScanned(list, image) {
				continue
			}
			there[image] = true
			if _, err := pods.Create(ctx, standIn(image, brand), metav1.CreateOptions{FieldManager: managedBy}); err != nil {
				return fmt.Errorf("have %s scanned: %w", image, err)
			}
		}
	}
	return nil
}

const (
	standInLabel = "diamondkube.io/stand-in"
	standInFor   = time.Hour // then it makes room for a new try
)

// standIn is a pod that never starts. It follows every rule of ours, because they hold for it too.
func standIn(image string, brand ...string) *corev1.Pod {
	ns := cmp.Or(first(brand), WatcherSpace)
	yes, no, user := true, false, int64(65535)
	small := corev1.ResourceList{corev1.ResourceCPU: resource.MustParse("1m"), corev1.ResourceMemory: resource.MustParse("8Mi")}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{GenerateName: ns + "-scan-", Namespace: ns, Labels: map[string]string{standInLabel: "yes", managedByLabel: managedBy},
			Annotations: map[string]string{"diamondkube.io/why": "It never starts. It's only here so that the scanner looks at its image."}},
		Spec: corev1.PodSpec{
			SchedulingGates:              []corev1.PodSchedulingGate{{Name: standInLabel}},
			AutomountServiceAccountToken: &no,
			SecurityContext:              &corev1.PodSecurityContext{RunAsNonRoot: &yes, RunAsUser: &user, SeccompProfile: &corev1.SeccompProfile{Type: corev1.SeccompProfileTypeRuntimeDefault}},
			Containers: []corev1.Container{{Name: "image", Image: image, Resources: corev1.ResourceRequirements{Requests: small, Limits: small},
				SecurityContext: &corev1.SecurityContext{AllowPrivilegeEscalation: &no, ReadOnlyRootFilesystem: &yes, RunAsNonRoot: &yes,
					Capabilities: &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}}}}},
		},
	}
}

// ownImages lists the images in the definition behind a pod. The scanner looks at those by itself. It's nil if the
// scanner looks at the pod itself, with everything in it.
func (c *Cluster) ownImages(ctx context.Context, p *corev1.Pod) ([]string, error) {
	o := metav1.GetControllerOf(p)
	if o == nil {
		return nil, nil
	}
	var t *corev1.PodTemplateSpec
	var err error
	apps := c.kube.AppsV1()
	switch o.Kind {
	case "ReplicaSet":
		x, e := apps.ReplicaSets(p.Namespace).Get(ctx, o.Name, metav1.GetOptions{})
		t, err = &x.Spec.Template, e
	case "StatefulSet":
		x, e := apps.StatefulSets(p.Namespace).Get(ctx, o.Name, metav1.GetOptions{})
		t, err = &x.Spec.Template, e
	case "DaemonSet":
		x, e := apps.DaemonSets(p.Namespace).Get(ctx, o.Name, metav1.GetOptions{})
		t, err = &x.Spec.Template, e
	case "Job":
		x, e := c.kube.BatchV1().Jobs(p.Namespace).Get(ctx, o.Name, metav1.GetOptions{})
		t, err = &x.Spec.Template, e
	default:
		return nil, nil
	}
	if apierrors.IsNotFound(err) {
		return nil, nil // the pod goes too
	}
	if err != nil {
		return nil, fmt.Errorf("read the %s of %s: %w", o.Kind, p.Name, err)
	}
	return imagesOf(&corev1.Pod{Spec: t.Spec}), nil
}

// updateScanned writes the list, if it says something new.
func (c *Cluster) updateScanned(ctx context.Context, m *corev1.ConfigMap, l []scannedImage) error {
	now := time.Now()
	data, err := scannedData(l, now)
	if err != nil {
		return err
	}
	if at, err := time.Parse(time.RFC3339, m.Data[updatedKey]); err == nil && now.Sub(at) < time.Hour && data[scannedKey] == m.Data[scannedKey] {
		return nil // only the times would change
	}
	m = m.DeepCopy()
	if m.Data == nil {
		m.Data = map[string]string{}
	}
	maps.Copy(m.Data, data)
	_, err = c.kube.CoreV1().ConfigMaps(m.Namespace).Update(ctx, m, metav1.UpdateOptions{})
	return err
}

// refreshScanned brings the list up to date. The watcher does this after each full check.
func (c *Cluster) refreshScanned(ctx context.Context) error {
	m, old, err := c.scannedList(ctx)
	if err != nil || m == nil { // the check says that it's gone
		return err
	}
	s, err := c.scans(ctx)
	if err != nil {
		return fmt.Errorf("read the scanner's reports: %w", err)
	}
	return c.updateScanned(ctx, m, withScans(old, s, time.Now()))
}

const (
	hasScanGate = `object.spec.?schedulingGates.orValue([]).exists(g, g.name == "` + scanGate + `")`
	hadScanGate = `oldObject.spec.?schedulingGates.orValue([]).exists(g, g.name == "` + scanGate + `")`
	// allScanned is true if every image is on the list. An empty list means that there is none.
	allScanned = `variables.scanned == "" || ` + containers +
		`.all(c, variables.scanned.contains("\n" + (c.image.contains("@") ? c.image.split("@")[1] : c.image) + "\n"))`
)

// readsScanned is the variable with the list.
func readsScanned() []any {
	return []any{map[string]any{"name": "scanned", "expression": fmt.Sprintf(
		`dyn(resource.List("v1", "configmaps", %q, {%q: %q}).items).map(m, string(m.?data.?%s.orValue(""))).join("")`, WatcherSpace, listLabel, scannedName, scannedKey)}}
}

// scannedImages is the rule. A pod with our gate is fine, because it can't start yet. A missing list lets everything
// start, so the check looks after that.
func scannedImages(l []scannedImage, scanners []string) Rule {
	return Rule{
		ID: scannedRule, Title: "No image starts before it was scanned",
		Why:    "Otherwise a new image already runs by the time anyone knows what's in it.",
		Fix:    "Nothing to change: a new pod waits by itself until the scanner has looked at its images.",
		Attack: "Start an image that nobody has scanned",
		// Only a new pod can wait. In one that already runs, just its images can change.
		CEL: hasScanGate + ` || (oldObject != null && oldObject != {} && !` + hadScanGate + ` && ` + containers + `.map(c, c.image) == ` +
			strings.ReplaceAll(containers, "object.", "oldObject.") + `.map(c, c.image)) || ` + allScanned,
		violate: func(_, c map[string]any) { c["image"] = scannedTest },
		skip:    scanners,
		own:     true,
		check: func(pod map[string]any) string {
			var out []string
			for _, i := range podImages(pod) {
				if !wasScanned(l, i) {
					out = append(out, i)
				}
			}
			if len(out) == 0 {
				return ""
			}
			return "Not scanned yet: " + few3(out) + ". A new copy waits until it is."
		},
		adjust: func(o *unstructured.Unstructured, _ string) {
			spec := o.Object["spec"].(map[string]any)
			spec["variables"] = readsScanned()
			// Kyverno copies a rule about pods to everything that starts pods, unless it has two parts. A Deployment
			// has no gate, so it would be refused, and there would never be a pod to scan.
			spec["matchConstraints"].(map[string]any)["resourceRules"] = []any{podRule("CREATE"), podRule("UPDATE")}
		},
	}
}

// podRule makes a policy look at one kind of change to pods.
func podRule(operation string) map[string]any {
	return map[string]any{"apiGroups": []any{""}, "apiVersions": []any{"v1"}, "operations": []any{operation}, "resources": []any{"pods"}}
}

// scanSpaces are the namespaces that never wait: the scanner's own, and the watcher's. Otherwise each would wait for the other.
func scanSpaces(ws []Workload) []string {
	out := []string{WatcherSpace}
	for _, w := range ws {
		if isScan(w) || w.Kind == "Deployment" && slices.ContainsFunc(images(w), func(i string) bool { return fromImage(i, []string{"trivy-operator"}) }) {
			out = append(out, w.Namespace)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// gatePolicies are the two that make a pod wait. They go with the one that refuses, and hold in the same namespaces.
func gatePolicies(deny *unstructured.Unstructured, all []Exception) []*unstructured.Unstructured {
	spec := deny.Object["spec"].(map[string]any)
	meta := func(name, title string) map[string]any {
		return map[string]any{"name": name, "labels": map[string]any{managedByLabel: managedBy}, "annotations": map[string]any{"policies.kyverno.io/title": title}}
	}
	may := allScanned
	for _, x := range all {
		if slices.Contains(x.Rules, scannedRule) {
			may += " || " + x.cel()
		}
	}
	gate := `{"name": "` + scanGate + `"}`
	wait := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": mutatingGVR.GroupVersion().String(), "kind": "MutatingPolicy", "metadata": meta(waitPolicy, "A new image waits until it was scanned"),
		"spec": map[string]any{
			"failurePolicy": spec["failurePolicy"],
			"evaluation": map[string]any{"admission": map[string]any{"enabled": true}, "background": map[string]any{"enabled": false},
				"mutateExisting": map[string]any{"enabled": false}, "skipBackgroundRequests": true},
			"matchConstraints": map[string]any{
				"namespaceSelector": spec["matchConstraints"].(map[string]any)["namespaceSelector"],
				"resourceRules":     []any{podRule("CREATE"), podRule("CREATE")}, // twice, for the same reason as in scannedImages
			},
			"variables": readsScanned(),
			"mutations": []any{map[string]any{"patchType": "JSONPatch", "jsonPatch": map[string]any{"expression": `(` + hasScanGate + ` || ` + may + `) ? [] : ` +
				`has(object.spec.schedulingGates) ? [JSONPatch{op: "add", path: "/spec/schedulingGates/-", value: ` + gate + `}] : ` +
				`[JSONPatch{op: "add", path: "/spec/schedulingGates", value: [` + gate + `]}]`}}},
		}}}
	wait = wait.DeepCopy()

	// What a pod may still change besides its gates, see Kubernetes' own check of pod updates.
	unchanged := []string{"object.metadata.?labels", "object.metadata.?annotations", "object.metadata.?ownerReferences", "object.metadata.?finalizers", "object.spec.containers",
		"object.spec.?initContainers", "object.spec.?ephemeralContainers", "object.spec.?nodeSelector", "object.spec.?affinity", "object.spec.?tolerations",
		"object.spec.?activeDeadlineSeconds", "object.spec.?terminationGracePeriodSeconds"}
	for i, x := range unchanged {
		unchanged[i] = x + " == " + strings.Replace(x, "object.", "oldObject.", 1)
	}
	const byWatcher = `request.userInfo.username == "` + watcherUser + `"`
	update := podRule("UPDATE")
	update["scope"] = "*"
	guard := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": lockGVR.GroupVersion().String(), "kind": lockKind, "metadata": meta(guardPolicy, "Only the watcher lets a waiting pod start"),
		"spec": map[string]any{
			"failurePolicy": "Fail",
			// Everywhere, because the watcher's right holds everywhere. The API server fills in the empty ones.
			"matchConstraints": map[string]any{"matchPolicy": "Equivalent", "namespaceSelector": map[string]any{}, "objectSelector": map[string]any{}, "resourceRules": []any{update}},
			"validations": []any{
				map[string]any{"message": "This pod waits for its scan. Only DiamondKube's watcher takes the gate " + scanGate + " off.",
					"expression": `!` + hadScanGate + ` || ` + hasScanGate + ` || ` + byWatcher},
				map[string]any{"message": "DiamondKube's watcher may only take the gate " + scanGate + " off a pod.",
					"expression": `!(` + byWatcher + `) || (` + hadScanGate + ` && object.spec.?schedulingGates.orValue([]).map(g, g.name) == ` +
						`oldObject.spec.?schedulingGates.orValue([]).map(g, g.name).filter(n, n != "` + scanGate + `") && ` + strings.Join(unchanged, " && ") + `)`},
			}}}}
	on := &unstructured.Unstructured{Object: map[string]any{"apiVersion": lockGVR.GroupVersion().String(), "kind": lockBindKind,
		"metadata": meta(guardPolicy, "Only the watcher lets a waiting pod start"),
		"spec":     map[string]any{"policyName": guardPolicy, "validationActions": []any{"Deny"}}}}
	return []*unstructured.Unstructured{guard, on, wait}
}

// proveGate tries to start an image that nobody has scanned. The pod may exist, but it has to wait.
func (c *Cluster) proveGate(ctx context.Context, pr *Proof, spec map[string]any) {
	p, err := c.tryPodAs(ctx, pr.Namespace, spec)
	switch {
	case err != nil && strings.Contains(err.Error(), policyPrefix+scannedRule):
		pr.Outcome, pr.Detail = "blocked", "Refused by "+policyPrefix+scannedRule+". It would normally wait for its scan instead, so look at the policy "+waitPolicy+"."
	case err != nil:
		pr.Outcome, pr.Detail = "blocked-by-other", "Refused, but not by this rule: "+shorten(err.Error())
	case gateOf(p) >= 0:
		pr.Outcome, pr.Detail = "blocked", "The pod may exist, but no node gets it before its image was scanned. The policy "+waitPolicy+" makes it wait."
	default:
		pr.Outcome, pr.Detail = "allowed", "It would start without a scan. Look at the config map "+c.watcherName(ScannedList)+" in "+c.brandName()+". If it's missing or empty, nothing waits."
	}
}

// reviewScanned checks what new images need to wait, and to stop waiting.
func (c *Cluster) reviewScanned(ctx context.Context, v *Review, r *Record, saved map[string]*unstructured.Unstructured) error {
	if !r.Answers.scansFirst() || !hasGate(slices.Collect(maps.Values(saved))) {
		return nil
	}
	const stuck = "New images can't start"
	space, mapName := c.brandName(), c.watcherName(ScannedList)
	m, list, err := c.scannedList(ctx)
	if err != nil {
		return err
	}
	if m == nil || m.Labels[listLabel] != scannedName || !strings.HasPrefix(m.Data[scannedKey], listStart) {
		v.add(Broken, "New images start without a scan", "The list of scanned images is gone or was changed: the config map "+mapName+" in "+space+". Run the wizard again to write it.")
	}
	if c.scanner() != trivyOperator {
		v.add(Broken, stuck, "They wait for a scan, and Trivy Operator isn't here any more. Install it again, or run the wizard and let new images start.")
	}
	d, err := c.kube.AppsV1().Deployments(space).Get(ctx, c.watcherName(WatcherNotes), metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("read the watcher: %w", err)
	}
	if err != nil || d.Status.ReadyReplicas == 0 && !startedAt(d).After(time.Now().Add(-firstCheck)) {
		v.add(Broken, stuck, "They wait for a scan, and the watcher that lets them start afterwards doesn't run. Start it in the last step of the wizard.")
	} else if _, err := c.dyn.Resource(watcherKinds["ClusterRoleBinding"]).Get(ctx, releaseRole, metav1.GetOptions{}); apierrors.IsNotFound(err) {
		v.add(Broken, stuck, "They wait for a scan, and the watcher lost its right to let them start: the role "+releaseRole+". Run the wizard again.")
	} else if err != nil {
		return fmt.Errorf("read the watcher's rights: %w", err)
	}
	pods, err := c.gated(ctx)
	if err != nil {
		return err
	}
	told := map[string]bool{}
	hint := "Often its registry needs a password that the scanner doesn't have. See why: kubectl logs -n trivy-system deployment/trivy-operator."
	if len(pods) > 0 {
		if lost, err := c.scansLost(ctx); err != nil {
			return err
		} else if lost {
			hint = "No scan is running, and Trivy Operator doesn't repeat one that failed. Start it again: " + scanAgain + ". If that doesn't help, its registry may need a password that the scanner doesn't have."
		}
	}
	for _, p := range pods {
		app := p.Namespace + "/" + p.GenerateName
		if p.GenerateName == "" {
			app += p.Name
		}
		if told[app] || time.Since(p.CreationTimestamp.Time) < longWait {
			continue
		}
		told[app] = true
		var not []string
		for _, i := range imagesOf(&p) {
			if !wasScanned(list, i) {
				not = append(not, i)
			}
		}
		if len(not) == 0 {
			v.add(Warning, p.Name+" in "+p.Namespace+" can't start", "Its images were scanned, but a rule refuses the pod. The page Refused, or a new pod with the same settings, says which one.")
			continue
		}
		v.add(Warning, p.Name+" in "+p.Namespace+" still waits for its scan", "Not scanned: "+few3(not)+". "+hint+" To let it start without a scan, make an exception in the wizard.")
	}
	return nil
}
