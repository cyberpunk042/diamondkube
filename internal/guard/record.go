package guard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

const recordVersion = 1

const recordHeader = `# Written by DiamondKube. Keep this file in Git.
# To see whether your cluster is still protected this way: diamondkube check
# To change something, run the wizard again and save. Don't edit this by hand.
`

// Record is what was turned on, and the answers behind it. The policies are stored as the
// cluster keeps them, so any later difference is a real one.
type Record struct {
	Version int     `json:"version"`
	Cluster string  `json:"cluster"` // identifies the cluster, whatever each person calls it
	Answers Choices `json:"answers"`
	// Places lists where images came from. "Only known places" refuses every other one.
	Places []string `json:"places"`
	// Kubernetes lists the addresses that the network rules allow for it, if they name any.
	Kubernetes []string `json:"kubernetes,omitempty"`
	// Exceptions to these policies that already existed.
	Exceptions []map[string]any `json:"exceptions,omitempty"`
	Policies   []map[string]any `json:"policies"`
}

// clusterID returns something that stays the same for a cluster's whole life.
func (c *Cluster) clusterID(ctx context.Context) (string, error) {
	ns, err := c.kube.CoreV1().Namespaces().Get(ctx, metav1.NamespaceSystem, metav1.GetOptions{})
	if err != nil {
		return "", fmt.Errorf("identify the cluster: %w", err)
	}
	return string(ns.UID), nil
}

// Is reports whether the file was saved for this cluster. It also tells the cluster what the file
// calls what it makes, so every read-only path that checks a record then sees the right names.
func (c *Cluster) Is(ctx context.Context, r *Record) (bool, error) {
	c.brandOfRecord(r)
	id, err := c.clusterID(ctx)
	return id == r.Cluster, err
}

// record describes a plan that was just applied.
func (c *Cluster) record(ctx context.Context, p *Plan) (*Record, error) {
	id, err := c.clusterID(ctx)
	if err != nil {
		return nil, err
	}
	live, err := c.managed(ctx)
	if err != nil {
		return nil, err
	}
	r := &Record{Version: recordVersion, Cluster: id, Answers: p.Choices, Places: p.places, Kubernetes: p.Kubernetes, Policies: []map[string]any{}}
	if r.Places == nil {
		r.Places = []string{}
	}
	is := map[string]*unstructured.Unstructured{}
	for _, o := range live {
		is[key(o)] = o
	}
	for _, o := range p.policies {
		now := is[key(o)]
		if now == nil {
			return nil, fmt.Errorf("%s disappeared again", o.GetName())
		}
		r.Policies = append(r.Policies, map[string]any{
			"apiVersion": o.GetAPIVersion(), "kind": o.GetKind(), "metadata": o.Object["metadata"], "spec": now.Object["spec"]})
	}
	ex, err := c.exceptions(ctx)
	if err != nil {
		return nil, err
	}
	for _, o := range ex {
		r.Exceptions = append(r.Exceptions, exceptionRecord(o))
	}
	return r, nil
}

// policies are the saved ones, in the form that the cluster uses.
func (r *Record) policies() []*unstructured.Unstructured {
	out := make([]*unstructured.Unstructured, len(r.Policies))
	for i, p := range r.Policies {
		out[i] = &unstructured.Unstructured{Object: p}
	}
	return out
}

// ParseRecord reads a saved file. It accepts only the kinds of policy the wizard writes.
func ParseRecord(b []byte) (*Record, error) {
	j, err := yaml.YAMLToJSONStrict(b)
	if err != nil {
		return nil, fmt.Errorf("it isn't valid YAML: %w", err)
	}
	r := &Record{}
	// This keeps whole numbers whole, which Kubernetes needs.
	unknown, err := kjson.UnmarshalStrict(j, r)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return nil, fmt.Errorf("it wasn't saved by this wizard: %w", err)
	}
	if r.Version != recordVersion || r.Cluster == "" {
		return nil, errors.New("it wasn't saved by this version of the wizard")
	}
	if err := r.Answers.Validate(); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, o := range r.policies() {
		gvr, ok := gvrOf(o)
		if _, isMap := o.Object["spec"].(map[string]any); !ok || !isMap || o.GetAPIVersion() != gvr.GroupVersion().String() ||
			o.GetLabels()[managedByLabel] != managedBy || seen[key(o)] {
			return nil, fmt.Errorf("it holds a policy that this wizard didn't write: %s %s", o.GetKind(), o.GetName())
		}
		seen[key(o)] = true
	}
	return r, nil
}

// LoadRecord reads a saved file from disk.
func LoadRecord(path string) (*Record, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	r, err := ParseRecord(b)
	if err != nil {
		return nil, fmt.Errorf("can't use %s: %w", path, err)
	}
	return r, nil
}

// Save writes the file. It never replaces anything but an earlier save for the same cluster.
func (r *Record) Save(path string) error {
	old, err := LoadRecord(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return fmt.Errorf("something else is already there, so nothing was saved: %w", err)
	case old.Cluster != r.Cluster:
		return fmt.Errorf("%s belongs to another cluster, so nothing was saved. Start the wizard with -file and another name", path)
	}
	b, err := yaml.Marshal(r)
	if err != nil {
		return err
	}
	// Write it whole or not at all.
	t, err := os.CreateTemp(filepath.Dir(path), ".diamondkube-*")
	if err != nil {
		return err
	}
	defer os.Remove(t.Name())
	_, err = t.WriteString(recordHeader + string(b))
	if err = errors.Join(err, t.Chmod(0o600), t.Close()); err != nil { // the saved setup can name a cluster; only the owner reads it
		return err
	}
	return os.Rename(t.Name(), path)
}
