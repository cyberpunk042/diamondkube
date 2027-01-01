package guard

import (
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/dynamic"
	"sigs.k8s.io/yaml"
)

// Installing the watcher, and keeping it in step with what the wizard does.

const (
	watcherImage = "ghcr.io/cyberpunk042/diamondkube"
	// WatcherSetup is the config map with the saved setup.
	WatcherSetup = "diamondkube-setup"
	// WatcherSecret holds the addresses and keys for sending messages.
	WatcherSecret = "diamondkube-alerts"

	setupKey    = "diamondkube.yaml"
	packedKey   = "diamondkube.yaml.gz" // instead, if it's large
	changingKey = "changing-until"
	testFromKey = "test-from"
	testToKey   = "test-to"
)

//go:embed watcher.yaml
var watcherYAML []byte

var watcherKinds = map[string]schema.GroupVersionResource{
	"Namespace":          {Version: "v1", Resource: "namespaces"},
	"ServiceAccount":     {Version: "v1", Resource: "serviceaccounts"},
	"ConfigMap":          {Version: "v1", Resource: "configmaps"},
	"Secret":             {Version: "v1", Resource: "secrets"},
	"Service":            {Version: "v1", Resource: "services"},
	"Deployment":         {Group: "apps", Version: "v1", Resource: "deployments"},
	"ClusterRole":        {Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterroles"},
	"ClusterRoleBinding": {Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "clusterrolebindings"},
	"Role":               {Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "roles"},
	"RoleBinding":        {Group: "rbac.authorization.k8s.io", Version: "v1", Resource: "rolebindings"},
	"ServiceMonitor":     {Group: "monitoring.coreos.com", Version: "v1", Resource: "servicemonitors"},
	"PrometheusRule":     {Group: "monitoring.coreos.com", Version: "v1", Resource: "prometheusrules"},
}

// WatcherWish is what the person chose. Empty addresses and keys keep the ones that are there.
type WatcherWish struct {
	Slack string `json:"slack"`
	Key   string `json:"key"`
	From  string `json:"from"`
	To    string `json:"to"`
	Daily string `json:"daily"` // 08:00
	Zone  string `json:"zone"`  // Europe/Paris
}

// Settings returns the wish the way the senders read it.
func (w WatcherWish) Settings(name string) (string, error) {
	return map[string]string{"slack-webhook": w.Slack, "resend-key": w.Key, "email-from": w.From, "email-to": w.To}[name], nil
}

// Clock reads a time of day, such as 08:00.
func Clock(s string) (time.Duration, error) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, fmt.Errorf("%q isn't a time of day, such as 08:00", s)
	}
	return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute, nil
}

// Validate checks the summary's time. The senders check the rest.
func (w WatcherWish) Validate() error {
	if _, err := Clock(w.Daily); err != nil {
		return err
	}
	if _, err := time.LoadLocation(w.Zone); err != nil || w.Zone == "" || w.Zone == "Local" {
		return fmt.Errorf("%q isn't a time zone, such as Europe/Paris", w.Zone)
	}
	return nil
}

// watcherRef finds the image that was made from the same code as this program.
func watcherRef(ctx context.Context) (string, error) {
	if s := os.Getenv("DIAMONDKUBE_IMAGE"); s != "" {
		return s, nil
	}
	i, _ := debug.ReadBuildInfo()
	tag := imageTag(i)
	if tag == "" {
		return "", errors.New("this program was built from changed code, so no published image matches it. Name one with the DIAMONDKUBE_IMAGE environment variable")
	}
	ref, err := name.ParseReference(watcherImage + ":" + tag)
	if err != nil {
		return "", err
	}
	d, err := remote.Head(ref, remote.WithContext(ctx))
	if err != nil {
		return "", fmt.Errorf("can't find the watcher's image %s: %w", ref, err)
	}
	return watcherImage + ":" + tag + "@" + d.Digest.String(), nil // an exact copy, which nobody can swap
}

// released is how a release names itself, also one that's only for trying.
const releasedPattern = `v\d+\.\d+\.\d+(-rc\.\d+)?`

var released = regexp.MustCompile("^" + releasedPattern + "$")

// watcherPattern is every way that imageTag can name the watcher's image, tied to its exact content.
var watcherPattern = regexp.QuoteMeta(watcherImage) + `:([0-9a-f]{12}|` + releasedPattern + `)@sha256:[0-9a-f]{64}`

// Version says which DiamondKube this is: a release, or the commit that it was built from.
func Version() string {
	i, ok := debug.ReadBuildInfo()
	if !ok || i.Main.Version == "" || i.Main.Version == "(devel)" {
		return "of your own"
	}
	return i.Main.Version
}

// imageTag is the tag of the image with the same code as this program: the commit, or the version if that's all
// that "go install" wrote down. It's empty if the code had other changes: no image matches those.
func imageTag(i *debug.BuildInfo) string {
	if i == nil {
		return ""
	}
	v := map[string]string{}
	for _, s := range i.Settings {
		v[s.Key] = s.Value
	}
	c := v["vcs.revision"]
	if c == "" && released.MatchString(i.Main.Version) {
		return i.Main.Version
	}
	if c == "" { // go install writes v0.0.0-20261228120000-4f85f3b47f25
		if p := strings.Split(i.Main.Version, "-"); len(p) >= 3 {
			c = p[len(p)-1]
		}
	}
	if v["vcs.modified"] == "true" || len(c) < 12 || strings.Trim(c[:12], "0123456789abcdef") != "" {
		return ""
	}
	return c[:12]
}

// watcherParts reads the built-in manifest, and fills in the image, the name and the time. brand
// names the namespace and the objects, or empty leaves them as the manifest has them.
func watcherParts(image, cluster string, w WatcherWish, brand ...string) ([]*unstructured.Unstructured, error) {
	name := brandDefault
	if len(brand) > 0 && brand[0] != "" {
		name = brand[0]
	}
	var out []*unstructured.Unstructured
	d := yamlutil.NewYAMLOrJSONDecoder(bytes.NewReader(watcherYAML), 4096)
	for {
		o := &unstructured.Unstructured{}
		if err := d.Decode(&o.Object); errors.Is(err, io.EOF) {
			return out, nil
		} else if err != nil {
			return nil, err
		}
		if name != brandDefault {
			renameBrand(o, brandDefault, name)
		}
		mark(o)
		if o.GetKind() == "Deployment" {
			l, ok, _ := unstructured.NestedSlice(o.Object, "spec", "template", "spec", "containers")
			if !ok || len(l) == 0 {
				return nil, errors.New("the watcher's built-in manifest has no container to fill in")
			}
			ct, ok := l[0].(map[string]any)
			if !ok {
				return nil, errors.New("the watcher's built-in manifest has a container that isn't a map")
			}
			ct["image"] = image
			ct["args"] = append(list(ct["args"]), "-name="+cluster, "-daily="+w.Daily)
			ct["env"] = append(list(ct["env"]), map[string]any{"name": "TZ", "value": w.Zone})
			if err := unstructured.SetNestedSlice(o.Object, l, "spec", "template", "spec", "containers"); err != nil {
				return nil, err
			}
		}
		out = append(out, o)
	}
}

// renameBrand gives every object, and every name it refers to, a new brand. It walks the whole
// object, so a roleRef, a subject, a secretName and a label all follow. The mark of ours never
// changes; only the names do.
func renameBrand(o *unstructured.Unstructured, from, to string) {
	swap := func(s string) string {
		if s == from {
			return to
		}
		if x, ok := strings.CutPrefix(s, from+"-"); ok {
			return to + "-" + x
		}
		return s
	}
	var walk func(x any)
	walk = func(x any) {
		switch v := x.(type) {
		case map[string]any:
			for k, val := range v {
				if s, ok := val.(string); ok {
					if n := swap(s); n != s {
						v[k] = n
						continue
					}
				}
				walk(val)
			}
		case []any:
			for i, val := range v {
				if s, ok := val.(string); ok {
					if n := swap(s); n != s {
						v[i] = n
						continue
					}
				}
				walk(val)
			}
		}
	}
	walk(o.Object)
}

// listensTo tells the watcher where Hubble Relay is. Without one, nothing changes.
func listensTo(parts []*unstructured.Unstructured, relay string) error {
	for _, o := range parts {
		if o.GetKind() != "Deployment" || relay == "" {
			continue
		}
		l, _, _ := unstructured.NestedSlice(o.Object, "spec", "template", "spec", "containers")
		ct := l[0].(map[string]any)
		ct["env"] = append(list(ct["env"]), map[string]any{"name": RelayVariable, "value": relay})
		if err := unstructured.SetNestedSlice(o.Object, l, "spec", "template", "spec", "containers"); err != nil {
			return err
		}
	}
	return nil
}

// deaf says why the watcher in the cluster hears of no refused connection.
func (c *Cluster) deaf(ctx context.Context, d *appsv1.Deployment) (string, error) {
	for _, ct := range d.Spec.Template.Spec.Containers {
		if slices.ContainsFunc(ct.Env, func(e corev1.EnvVar) bool { return e.Name == RelayVariable }) {
			return "Hubble Relay doesn't answer the watcher. Its network limits may miss that connection: run the wizard once more.", nil
		}
	}
	e, err := c.ear(ctx)
	switch {
	case err != nil:
		return "", err
	case e.address() != "":
		return "Hubble Relay is there now. Update the watcher, so that it listens to it.", nil
	case e.network == "Cilium":
		return e.why, nil
	case e.network == "Calico":
		return "Calico lets no program in the cluster see them. The watcher can hear them on your computer: diamondkube watch", nil
	}
	return "Your network doesn't report them. Cilium with Hubble Relay does, and so do Istio without sidecars and Linkerd.", nil
}

// mark adds our label. Without it, we never touch an object again.
func mark(o *unstructured.Unstructured) {
	l := o.GetLabels()
	if l == nil {
		l = map[string]string{}
	}
	l[managedByLabel] = managedBy
	o.SetLabels(l)
}

// watcherClient returns the API for one of the watcher's parts.
func (c *Cluster) watcherClient(kind, ns string) dynamic.ResourceInterface {
	r := c.dyn.Resource(watcherKinds[kind])
	if ns != "" {
		return r.Namespace(ns)
	}
	return r
}

// write creates or updates one part. Fields that others own, such as the notes, stay.
// It has to be a server-side apply: Kubernetes refuses Force with any other patch, and a merge patch would keep
// what we leave out.
func (c *Cluster) write(ctx context.Context, o *unstructured.Unstructured) error {
	b, err := json.Marshal(o.Object)
	if err != nil {
		return err
	}
	force := true
	if _, err = c.watcherClient(o.GetKind(), o.GetNamespace()).Patch(ctx, o.GetName(), types.ApplyPatchType, b, metav1.PatchOptions{FieldManager: managedBy, Force: &force}); err != nil {
		return fmt.Errorf("%s %s: %w", o.GetKind(), o.GetName(), err)
	}
	return nil
}

// InstallWatcher puts the watcher in the cluster, or updates it. told says whether it sends
// messages itself.
func (c *Cluster) InstallWatcher(ctx context.Context, r *Record, w WatcherWish, told []string) error {
	if ok, err := c.Is(ctx, r); err != nil {
		return err
	} else if !ok {
		return ErrOtherCluster
	}
	image, err := watcherRef(ctx)
	if err != nil {
		return err
	}
	brand := r.Answers.Name
	parts, err := watcherParts(image, c.Context, w, brand)
	if err != nil {
		return err
	}
	e, err := c.ear(ctx)
	if err != nil {
		return err
	}
	if err := listensTo(parts, e.address()); err != nil {
		return err
	}
	ns, secret := brandDefault, WatcherSecret
	if brand != "" && brand != brandDefault {
		ns, secret = brand, brand+"-alerts"
	}
	core := c.kube.CoreV1()
	n, err := core.Namespaces().Get(ctx, ns, metav1.GetOptions{})
	if err == nil && n.Labels[managedByLabel] != managedBy {
		return fmt.Errorf("there is already a namespace called %s, and DiamondKube didn't make it", ns)
	} else if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	old, err := core.Secrets(ns).Get(ctx, secret, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return err
	}
	fresh := len(told) > 0
	sends := fresh || err == nil && len(old.Data) > 0
	mon, err := c.monitoring(ctx, sends, brand)
	if err != nil {
		return err
	}
	if len(mon.parts) == 0 && !sends {
		if mon.Why != "" {
			return errors.New("nobody would hear from it. Prometheus can't be used here, because " + mon.Why + ". Fill in Slack or email")
		}
		return errors.New("nobody would hear from it. Fill in Slack or email")
	}
	setup, err := setupMap(r)
	if err != nil {
		return err
	}
	put := func(o *unstructured.Unstructured) error { return c.write(ctx, o) }
	if err := put(parts[0]); err != nil { // the namespace, which the rest needs
		return err
	}
	// Your own rules may refuse it. Then the pod would never start, and nobody would know why.
	if err := c.welcome(ctx, parts); err != nil {
		return err
	}
	if fresh {
		data := map[string]any{}
		for _, k := range []string{"slack-webhook", "resend-key", "email-from", "email-to"} {
			if v, _ := w.Settings(k); v != "" {
				data[k] = v
			}
		}
		s := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Secret", "type": "Opaque",
			"metadata": map[string]any{"name": secret, "namespace": ns}, "stringData": data}}
		mark(s)
		// First the new values, and then what isn't used any more. Deleting the secret first would leave the watcher
		// without one if we can't write.
		if err := put(s); err != nil {
			return err
		}
		stale := map[string]any{}
		for k := range old.Data {
			if data[k] == nil {
				stale[k] = nil // that's how a merge patch deletes
			}
		}
		if len(stale) > 0 {
			b, err := json.Marshal(map[string]any{"data": stale})
			if err != nil {
				return err
			}
			if _, err := core.Secrets(ns).Patch(ctx, secret, types.MergePatchType, b, metav1.PatchOptions{FieldManager: managedBy}); err != nil {
				return fmt.Errorf("remove old settings of the watcher: %w", err)
			}
		}
	}
	for _, o := range slices.Concat([]*unstructured.Unstructured{setup}, parts[1:], mon.parts) {
		if o.GetKind() == "Deployment" && fresh { // it reads the secret only when it starts
			if err := unstructured.SetNestedField(o.Object, time.Now().UTC().Format(time.RFC3339), "spec", "template", "metadata", "annotations", "diamondkube/started"); err != nil {
				return err
			}
		}
		if strings.HasSuffix(o.GetName(), "-exploited") { // writing it without its lines would empty it
			if m, _, err := c.refusedList(ctx, brand); err != nil {
				return err
			} else if m != nil && m.Labels[listLabel] == listName {
				continue
			}
		}
		if err := put(o); err != nil {
			return err
		}
	}
	return nil
}

// welcome asks the cluster whether it would accept the watcher's pod.
func (c *Cluster) welcome(ctx context.Context, parts []*unstructured.Unstructured) error {
	for _, o := range parts {
		if o.GetKind() != "Deployment" {
			continue
		}
		t, ok, _ := unstructured.NestedMap(o.Object, "spec", "template")
		if !ok {
			return errors.New("the watcher's built-in manifest has a Deployment with no pod template")
		}
		spec, ok := t["spec"].(map[string]any)
		if !ok {
			return errors.New("the watcher's built-in manifest has a pod template with no spec")
		}
		delete(spec, "serviceAccountName") // it doesn't exist yet
		p := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": t["metadata"], "spec": spec}}
		p.SetName("diamondkube-watcher-trial")
		p.SetNamespace(o.GetNamespace())
		var err error
		for range 10 { // a new namespace needs a moment for its own account
			_, err = c.dyn.Resource(schema.GroupVersionResource{Version: "v1", Resource: "pods"}).Namespace(o.GetNamespace()).Create(ctx, p, metav1.CreateOptions{DryRun: []string{metav1.DryRunAll}})
			if err == nil || !strings.Contains(err.Error(), "serviceaccount") {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		}
		if err != nil {
			return fmt.Errorf("your cluster refuses the watcher. If one of your own rules does, change it in the wizard first: %w", err)
		}
	}
	return nil
}

// setupMap is the config map with your setup, which the watcher compares the cluster with.
func setupMap(r *Record) (*unstructured.Unstructured, error) {
	b, err := yaml.Marshal(r)
	if err != nil {
		return nil, err
	}
	text, packed, err := setupParts([]byte(recordHeader + string(b)))
	if err != nil {
		return nil, err
	}
	ns, name := WatcherSpace, WatcherSetup
	if brand := r.Answers.Name; brand != "" && brand != brandDefault {
		ns, name = brand, brand+"-setup"
	}
	o := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": name, "namespace": ns}}}
	if packed != nil {
		o.Object["binaryData"] = map[string]any{packedKey: base64.StdEncoding.EncodeToString(packed)}
	} else {
		o.Object["data"] = map[string]any{setupKey: text}
	}
	mark(o)
	return o, nil
}

// setupParts gets the setup ready for a config map. Those hold 1 MB at most, so a large one is packed.
func setupParts(b []byte) (text string, packed []byte, err error) {
	if len(b) <= 900<<10 {
		return string(b), nil, nil
	}
	if packed, err = pack(b); err == nil && len(packed) > 700<<10 { // the cluster stores it as text, which is a third longer
		err = errors.New("your setup is too large to keep in the cluster, even when it's packed")
	}
	return "", packed, err
}

// pack makes a large setup small enough. A config map holds 1 MiB at most.
func pack(b []byte) ([]byte, error) {
	var out bytes.Buffer
	z, _ := gzip.NewWriterLevel(&out, gzip.BestCompression)
	if _, err := z.Write(b); err != nil {
		return nil, err
	}
	err := z.Close()
	return out.Bytes(), err
}

// setupOf returns the saved setup, whichever way it's kept.
func setupOf(m *corev1.ConfigMap) ([]byte, error) {
	b := m.BinaryData[packedKey]
	if b == nil {
		return []byte(m.Data[setupKey]), nil
	}
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, fmt.Errorf("unpack the setup: %w", err)
	}
	const most = 200 << 20
	b, err = io.ReadAll(io.LimitReader(z, most))
	if err == nil && len(b) == most {
		err = errors.New("it's too large")
	}
	return b, err
}

// RemoveWatcher takes it out again. The namespace stays, in case you keep other things in it.
func (c *Cluster) RemoveWatcher(ctx context.Context) error {
	brand := c.brandName()
	parts, err := watcherParts("", "", WatcherWish{}, brand)
	if err != nil {
		return err
	}
	for _, kind := range []string{"PrometheusRule", "ServiceMonitor"} {
		if !c.serves(watcherKinds[kind]) {
			continue
		}
		l, err := c.dyn.Resource(watcherKinds[kind]).List(ctx, metav1.ListOptions{LabelSelector: managedByLabel + "=" + managedBy})
		if err != nil {
			return err
		}
		for i := range l.Items {
			parts = append(parts, &l.Items[i])
		}
	}
	suffix := func(s string) string {
		if brand == brandDefault {
			return s
		}
		return brand + "-" + strings.TrimPrefix(s, brandDefault+"-")
	}
	for _, x := range [][2]string{{"ConfigMap", suffix(WatcherSetup)}, {"ConfigMap", suffix(dashboardName)}, {"Secret", suffix(WatcherSecret)}} {
		o := &unstructured.Unstructured{Object: map[string]any{"kind": x[0]}}
		o.SetName(x[1])
		o.SetNamespace(brand)
		parts = append(parts, o)
	}
	slices.Reverse(parts)
	var errs []error
	for _, o := range parts {
		if o.GetKind() == "Namespace" || strings.HasSuffix(o.GetName(), "-exploited") { // a rule may still read the list, and so for the parts in gate.yaml
			continue
		}
		if err := c.watcherClient(o.GetKind(), o.GetNamespace()).Delete(ctx, o.GetName(), metav1.DeleteOptions{}); err != nil && !apierrors.IsNotFound(err) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// watcherName renames a default-branded object name (diamondkube-x) to this cluster's brand.
func (c *Cluster) watcherName(name string) string {
	if b := c.brandName(); b != brandDefault {
		return b + "-" + strings.TrimPrefix(name, brandDefault+"-")
	}
	return name
}

// setup reads that config map. It's nil, without an error, if there is none.
func (c *Cluster) setup(ctx context.Context) (*corev1.ConfigMap, error) {
	m, err := c.kube.CoreV1().ConfigMaps(c.brandName()).Get(ctx, c.watcherName(WatcherSetup), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	return m, err
}

// Setup is the saved setup that the watcher uses. While the wizard works, it returns ErrChanging.
func (c *Cluster) Setup(ctx context.Context) (*Record, error) {
	m, err := c.setup(ctx)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("the config map %s in %s is missing", c.watcherName(WatcherSetup), c.brandName())
	}
	if t, err := time.Parse(time.RFC3339, m.Data[changingKey]); err == nil && time.Until(t) > 0 && time.Until(t) < time.Hour {
		return nil, ErrChanging
	}
	b, err := setupOf(m)
	if err != nil {
		return nil, err
	}
	r, err := ParseRecord(b)
	if err != nil {
		return nil, fmt.Errorf("the setup in the cluster can't be used: %w", err)
	}
	return r, nil
}

// Tested tells when DiamondKube last ran its own test attacks. Clocks may differ a little.
func (c *Cluster) Tested(ctx context.Context) (from, to time.Time) {
	const drift = 5 * time.Second
	m, err := c.setup(ctx)
	if err != nil || m == nil {
		return from, to
	}
	from, err = time.Parse(time.RFC3339, m.Data[testFromKey])
	if err != nil {
		return time.Time{}, time.Time{}
	}
	if to, err = time.Parse(time.RFC3339, m.Data[testToKey]); err != nil {
		return time.Time{}, time.Time{}
	}
	return from.Add(-drift), to.Add(drift)
}

// note writes values into the watcher's setup, if there's a watcher. An empty value removes one.
func (c *Cluster) note(ctx context.Context, v map[string]string) error {
	m, err := c.setup(ctx)
	if err != nil || m == nil {
		return err
	}
	data := map[string]any{}
	for k, s := range v {
		data[k] = s
		if s == "" {
			data[k] = nil
		}
	}
	return c.patchSetup(ctx, map[string]any{"data": data})
}

// patchSetup changes a part of that config map, and leaves the rest.
func (c *Cluster) patchSetup(ctx context.Context, change map[string]any) error {
	b, err := json.Marshal(change)
	if err != nil {
		return err
	}
	_, err = c.kube.CoreV1().ConfigMaps(c.brandName()).Patch(ctx, c.watcherName(WatcherSetup), types.MergePatchType, b, metav1.PatchOptions{FieldManager: managedBy})
	return err
}

func soon(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC3339) }

// testing tells the watcher that the attacks from now on are ours, until the returned function runs.
// Someone who may only read can also run tests, so it's no problem if this fails.
func (c *Cluster) testing(ctx context.Context) func() {
	_ = c.note(ctx, map[string]string{testFromKey: soon(0), testToKey: soon(4 * time.Minute)})
	return func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = c.note(ctx, map[string]string{testToKey: soon(0)})
	}
}

// watcherPauseDuration covers one apply or rollback phase (each capped at 20 minutes)
// without keeping the watcher blind for 45 minutes if the wizard crashes early.
const (
	watcherPauseDuration = 25 * time.Minute
	watcherPauseTimeout  = 20 * time.Second
)

// PauseWatcher keeps the watcher quiet while the wizard changes things. The returned function ends
// that, and gives it the new setup if there is one. It returns the setup from before, if any.
func (c *Cluster) PauseWatcher(ctx context.Context) (before []byte, end func([]byte) error, err error) {
	m, err := c.setup(ctx)
	if err != nil {
		return nil, nil, err
	}
	if m == nil {
		return nil, func([]byte) error { return nil }, nil
	}
	if before, err = setupOf(m); err != nil {
		return nil, nil, err
	}
	if err := c.note(ctx, map[string]string{changingKey: soon(watcherPauseDuration)}); err != nil {
		return nil, nil, fmt.Errorf("pause the watcher: %w", err)
	}
	return before, func(now []byte) error {
		v := map[string]any{"data": map[string]any{changingKey: nil}}
		if now != nil {
			text, packed, err := setupParts(now)
			if err != nil {
				return err
			}
			v = map[string]any{"data": map[string]any{changingKey: nil, setupKey: text}, "binaryData": map[string]any{packedKey: nil}}
			if packed != nil {
				v = map[string]any{"data": map[string]any{changingKey: nil, setupKey: nil}, "binaryData": map[string]any{packedKey: packed}}
			}
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), watcherPauseTimeout)
		defer cancel()
		if err := c.patchSetup(ctx, v); err != nil {
			return fmt.Errorf("tell the watcher: %w", err)
		}
		return nil
	}, nil
}

// renewWatcherPause extends an active or recently expired watcher pause before rollback begins.
// It uses a short bounded timeout so a watcher ConfigMap error cannot consume the rollback budget.
func (c *Cluster) renewWatcherPause(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, watcherPauseTimeout)
	defer cancel()
	m, err := c.setup(ctx)
	if err != nil || m == nil || m.Data[changingKey] == "" {
		return err
	}
	t, err := time.Parse(time.RFC3339, m.Data[changingKey])
	if err != nil || time.Since(t) >= time.Hour || time.Until(t) >= time.Hour {
		return nil
	}
	return c.patchSetup(ctx, map[string]any{"data": map[string]any{changingKey: soon(watcherPauseDuration)}})
}

// Bytes is the setup as a file.
func (r *Record) Bytes() ([]byte, error) {
	b, err := yaml.Marshal(r)
	return append([]byte(recordHeader), b...), err
}

// exportWatcher returns the watcher's files for an export, by path. It holds no
// secrets.
func (c *Cluster) exportWatcher(ctx context.Context) (map[string]string, error) {
	d, err := c.kube.AppsV1().Deployments(c.brandName()).Get(ctx, c.watcherName(WatcherNotes), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var w WatcherWish
	if len(d.Spec.Template.Spec.Containers) == 0 {
		return nil, fmt.Errorf("the %s deployment has no container to read the watcher settings from", c.watcherName(WatcherNotes))
	}
	ct := d.Spec.Template.Spec.Containers[0]
	cluster := c.Context
	for _, a := range ct.Args {
		if v, ok := strings.CutPrefix(a, "-daily="); ok {
			w.Daily = v
		} else if v, ok := strings.CutPrefix(a, "-name="); ok {
			cluster = v
		}
	}
	relay := ""
	for _, e := range ct.Env {
		switch e.Name {
		case "TZ":
			w.Zone = e.Value
		case RelayVariable:
			relay = e.Value
		}
	}
	parts, err := watcherParts(ct.Image, cluster, w, c.brandName())
	if err != nil {
		return nil, err
	}
	if err := listensTo(parts, relay); err != nil {
		return nil, err
	}
	out := map[string]string{}
	if out[watcherFile], err = documents(parts); err != nil {
		return nil, err
	}
	_, err = c.kube.CoreV1().Secrets(c.brandName()).Get(ctx, c.watcherName(WatcherSecret), metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, err
	}
	sends := err == nil
	m, err := c.monitoring(ctx, sends, c.brandName())
	if err != nil {
		return nil, err
	}
	if m.Found {
		out[monitoringFile], err = documents(m.parts)
		return out, err
	}
	// Another kind of Prometheus can load these by hand.
	b, err := yaml.Marshal(alertRules(picker{}, sends).Object["spec"])
	if err != nil {
		return nil, err
	}
	out["monitoring/alert-rules.yaml"] = exportHeader + string(b)
	dash, err := dashboard()
	if err != nil {
		return nil, err
	}
	out["monitoring/dashboard.json"] = str(dash.Object, "data", "diamondkube.json")
	return out, nil
}

const (
	watcherFile    = "watcher/watcher.yaml"
	monitoringFile = "monitoring/monitoring.yaml"
)

// documents writes several objects as one YAML file.
func documents(parts []*unstructured.Unstructured) (string, error) {
	b := &strings.Builder{}
	b.WriteString(exportHeader)
	for i, o := range parts {
		if i > 0 {
			b.WriteString("---\n")
		}
		y, err := yaml.Marshal(o.Object)
		if err != nil {
			return "", err
		}
		b.Write(y)
	}
	return b.String(), nil
}

// WatcherState is what the screen shows about the watcher.
type WatcherState struct {
	Installed bool      `json:"installed"`
	Running   bool      `json:"running"` // it checked not long ago
	Checked   time.Time `json:"checked,omitzero"`
	Through   []string  `json:"through"`
	Starting  bool      `json:"starting"`         // too early to expect a check
	Waiting   int       `json:"waiting"`          // messages it couldn't send, not those of this minute
	Told      bool      `json:"told"`             // its first message went out
	Scanned   time.Time `json:"scanned,omitzero"` // when it last read what the scanner found
	Broken    int       `json:"broken"`
	Failing   bool      `json:"failing"`
	Problem   string    `json:"problem,omitempty"` // why it doesn't run
	Ears      []string  `json:"ears"`              // what tells it about refused connections
	Deaf      string    `json:"deaf,omitempty"`    // why nothing does
	Prom      PromState `json:"prometheus"`
}

// firstCheck is how long the watcher's first check may take: the longest that it tries, and some more.
const firstCheck = 4 * time.Minute

// startedAt is when Kubernetes last started pods of a deployment.
func startedAt(d *appsv1.Deployment) (at time.Time) {
	for _, x := range d.Status.Conditions {
		if x.Type == appsv1.DeploymentProgressing {
			at = x.LastUpdateTime.Time
		}
	}
	return at
}

// WatcherState reads how the watcher is doing.
func (c *Cluster) WatcherState(ctx context.Context) (*WatcherState, error) {
	s := &WatcherState{Through: []string{}, Ears: []string{}}
	var err error
	if s.Prom, err = c.prometheus(ctx); err != nil {
		return nil, err
	}
	d, err := c.kube.AppsV1().Deployments(c.brandName()).Get(ctx, c.watcherName(WatcherNotes), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the watcher: %w", err)
	}
	s.Installed = true
	m, err := c.kube.CoreV1().ConfigMaps(c.brandName()).Get(ctx, c.watcherName(WatcherNotes), metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("read the watcher's notes: %w", err)
	}
	n := Notes{}
	if err == nil && m.Data[notesKey] != "" {
		_ = json.Unmarshal([]byte(m.Data[notesKey]), &n) // damaged notes also stop the watcher
	}
	s.Checked, s.Waiting, s.Failing = n.Checked, n.stuck(time.Now()), n.Failed >= maxFailed
	s.Through = append(s.Through, n.Through...)
	s.Told = !n.Summary.IsZero() && len(n.Waiting) == 0
	s.Running = d.Status.ReadyReplicas > 0 && time.Since(n.Checked) < 15*time.Minute
	s.Scanned = n.Scanned
	s.Ears = append(s.Ears, n.Ears...)
	if len(s.Ears) == 0 {
		if s.Deaf, err = c.deaf(ctx, d); err != nil {
			return nil, err
		}
	}
	s.Starting = !s.Running && startedAt(d).After(time.Now().Add(-firstCheck))
	if d.Status.ReadyReplicas > 0 && !s.Running && !s.Starting {
		s.Problem = "It runs, but none of its checks has worked yet, or not lately."
	}
	for _, p := range n.Problems {
		if p.Level == Broken && p.Gone.IsZero() {
			s.Broken++
		}
	}
	if d.Status.ReadyReplicas == 0 {
		if s.Problem, err = c.whyNotReady(ctx, c.watcherName(WatcherNotes)); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// whyNotReady says why one of our own pods doesn't run, in Kubernetes' words or its own.
func (c *Cluster) whyNotReady(ctx context.Context, name string) (why string, _ error) {
	pods, err := c.kube.CoreV1().Pods(c.brandName()).List(ctx, metav1.ListOptions{LabelSelector: "app.kubernetes.io/name=" + name})
	if err != nil {
		return "", err
	}
	for _, p := range pods.Items {
		for _, x := range p.Status.ContainerStatuses {
			if w := x.State.Waiting; w != nil && w.Reason != "ContainerCreating" {
				why = w.Reason + ". " + w.Message
				if t := x.LastTerminationState.Terminated; t != nil && strings.TrimSpace(t.Message) != "" {
					said := strings.Split(strings.TrimSpace(t.Message), "\n")
					why = "It says: " + said[len(said)-1]
				}
				why = shorten(why)
			}
		}
	}
	return why, nil
}
