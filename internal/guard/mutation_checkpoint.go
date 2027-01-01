package guard

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	kjson "sigs.k8s.io/json"
)

const (
	mutationCheckpointKey = "checkpoint.json"
	mutationCheckpointMax = 768 * 1024
)

// policyObservation is an observed resource identity and fingerprint, not a restorable manifest.
// ResourceVersion is retained separately from content so a status-only change can be distinguished.
type policyObservation struct {
	APIVersion string    `json:"apiVersion"`
	Kind       string    `json:"kind"`
	Namespace  string    `json:"namespace,omitempty"`
	Name       string    `json:"name"`
	Exists     bool      `json:"exists"`
	UID        types.UID `json:"uid,omitempty"`
	Version    string    `json:"resourceVersion,omitempty"`
	Content    string    `json:"contentSHA256,omitempty"`
	Managed    bool      `json:"managed,omitempty"`
}

// listObservation describes the planning-time identity or absence of an image-list ConfigMap.
type listObservation struct {
	Namespace string    `json:"namespace"`
	Name      string    `json:"name"`
	Exists    bool      `json:"exists"`
	UID       types.UID `json:"uid,omitempty"`
	Version   string    `json:"resourceVersion,omitempty"`
}

// mutationCheckpoint captures the policy-layer before-state. InventoryRetained is false for
// a large inventory: the complete sorted digest and count are still retained, never a partial list.
type mutationCheckpoint struct {
	Version           int                 `json:"version"`
	Holder            string              `json:"holder"`
	LeaseUID          types.UID           `json:"leaseUID"`
	LeaseVersion      string              `json:"leaseVersion"`
	IntentUID         types.UID           `json:"intentUID"`
	Operation         string              `json:"operation"`
	Scope             string              `json:"scope"`
	At                time.Time           `json:"at"`
	PlanDigest        string              `json:"planDigest,omitempty"`
	Count             int                 `json:"count"`
	Digest            string              `json:"inventorySHA256"`
	InventoryRetained bool                `json:"inventoryRetained"`
	Policies          []policyObservation `json:"policies,omitempty"`
	Lists             []listObservation   `json:"imageLists,omitempty"`
	storageUID        types.UID
	storageDigest     string
}

// observationKey orders distinct complete policy identities, including their API version.
func observationKey(o policyObservation) string {
	return strings.Join([]string{o.APIVersion, o.Kind, o.Namespace, o.Name}, "\x00")
}

// policyContentDigest hashes only the fields that Restore compares (spec, labels, annotations).
func policyContentDigest(o *unstructured.Unstructured) (string, error) {
	b, err := json.Marshal(map[string]any{"spec": o.Object["spec"], "labels": o.GetLabels(), "annotations": o.GetAnnotations()})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

// observedPolicy hashes only the fields that Restore compares. It never stores raw spec,
// labels, annotations, Secret contents or status. Missing resources have identity only.
func observedPolicy(o *unstructured.Unstructured, exists bool) (policyObservation, error) {
	if o == nil {
		return policyObservation{}, errors.New("empty policy observation")
	}
	v := policyObservation{APIVersion: o.GetAPIVersion(), Kind: o.GetKind(), Namespace: o.GetNamespace(), Name: o.GetName(), Exists: exists}
	if exists {
		content, err := policyContentDigest(o)
		if err != nil {
			return v, err
		}
		v.UID, v.Version, v.Content, v.Managed = o.GetUID(), o.GetResourceVersion(), content, ours(o)
	}
	return v, v.validate()
}

// validFingerprint requires exactly one SHA-256 value.
func validFingerprint(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size
}

// validate rejects incomplete or contradictory observations.
func (o policyObservation) validate() error {
	if !validJournalIdentity(o.APIVersion) || !validJournalIdentity(o.Kind) || !validJournalIdentity(o.Name) ||
		(o.Namespace != "" && !validJournalIdentity(o.Namespace)) {
		return errors.New("invalid checkpoint policy identity")
	}
	if o.Exists {
		if !validJournalIdentity(string(o.UID)) || !validJournalIdentity(o.Version) || !validFingerprint(o.Content) {
			return errors.New("existing policy observation lacks confirmed identity or content fingerprint")
		}
	} else if o.UID != "" || o.Version != "" || o.Content != "" || o.Managed {
		return errors.New("absent policy observation contains live state")
	}
	return nil
}

// policyObservations converts the exact policy inventory already collected by the mutation.
func policyObservations(before Snapshot) ([]policyObservation, error) {
	out := make([]policyObservation, 0, len(before))
	for _, o := range before {
		v, err := observedPolicy(o, true)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

// inventoryFingerprint hashes a canonical ordered inventory, including identities and versions.
func inventoryFingerprint(observed []policyObservation) (string, error) {
	if observed == nil {
		observed = []policyObservation{}
	}
	b, err := json.Marshal(observed)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

// buildMutationCheckpoint sorts the observations, rejects duplicate identities, and computes the
// full fingerprint before deciding whether detailed observations fit in one ConfigMap.
func buildMutationCheckpoint(intent *mutationJournalReceipt, scope, plan string, observed []policyObservation, baselines []imageListBaseline) (mutationCheckpoint, error) {
	if intent == nil || intent.entry.Stage != "intent" || intent.uid == "" {
		return mutationCheckpoint{}, errors.New("checkpoint requires a confirmed mutation intent")
	}
	e := intent.entry
	cp := mutationCheckpoint{
		Version: mutationJournalVersion, Holder: e.Holder, LeaseUID: e.LeaseUID, LeaseVersion: e.LeaseVersion,
		IntentUID: intent.uid, Operation: e.Operation, Scope: scope, At: time.Now().UTC(), PlanDigest: plan,
		Count: len(observed), InventoryRetained: true, Policies: slices.Clone(observed),
	}
	slices.SortFunc(cp.Policies, func(a, b policyObservation) int { return strings.Compare(observationKey(a), observationKey(b)) })
	// The existing managed inventory may encounter the same generated policy twice.
	cp.Policies = slices.Compact(cp.Policies)
	cp.Count = len(cp.Policies)
	var err error
	cp.Digest, err = inventoryFingerprint(cp.Policies)
	if err != nil {
		return cp, err
	}
	for _, b := range baselines {
		cp.Lists = append(cp.Lists, listObservation{Namespace: b.namespace, Name: b.name, Exists: b.exists, UID: b.uid, Version: b.version})
	}
	if err := cp.validate(intent); err != nil {
		return cp, err
	}
	b, err := json.Marshal(cp)
	if err != nil {
		return cp, err
	}
	if len(b) > mutationCheckpointMax {
		cp.Policies = nil
		cp.InventoryRetained = false
	}
	return cp, nil
}

// validate checks the intent link and the complete inventory digest when detail was retained.
func (cp mutationCheckpoint) validate(intent *mutationJournalReceipt) error {
	if intent == nil || intent.entry.Stage != "intent" || intent.uid == "" ||
		cp.Version != mutationJournalVersion || cp.Holder != intent.entry.Holder || cp.LeaseUID != intent.entry.LeaseUID ||
		cp.LeaseVersion != intent.entry.LeaseVersion || cp.IntentUID != intent.uid || cp.Operation != intent.entry.Operation ||
		cp.At.IsZero() || cp.Count < 0 || !validFingerprint(cp.Digest) ||
		(cp.Scope != "managed-policy-observation" && cp.Scope != "repair-target-observation") ||
		(cp.PlanDigest != "" && !validJournalIdentity(cp.PlanDigest)) {
		return errors.New("checkpoint identity, scope or intent link is invalid")
	}
	if cp.InventoryRetained {
		if len(cp.Policies) != cp.Count {
			return errors.New("checkpoint inventory count mismatch")
		}
		for i, o := range cp.Policies {
			if err := o.validate(); err != nil {
				return err
			}
			if i > 0 && observationKey(cp.Policies[i-1]) >= observationKey(o) {
				return errors.New("checkpoint policy identities are duplicated or unordered")
			}
		}
		digest, err := inventoryFingerprint(cp.Policies)
		if err != nil || digest != cp.Digest {
			return errors.New("checkpoint inventory fingerprint mismatch")
		}
	} else if len(cp.Policies) != 0 || cp.Count == 0 {
		return errors.New("checkpoint contains a partial inventory")
	}
	seen := map[string]bool{}
	for _, l := range cp.Lists {
		key := l.Namespace + "/" + l.Name
		if !validJournalIdentity(l.Namespace) || !validJournalIdentity(l.Name) || seen[key] ||
			(l.Exists && (!validJournalIdentity(string(l.UID)) || !validJournalIdentity(l.Version))) ||
			(!l.Exists && (l.UID != "" || l.Version != "")) {
			return errors.New("checkpoint image-list identity is incomplete or duplicated")
		}
		seen[key] = true
	}
	return nil
}

// decodeMutationCheckpoint accepts only the exact immutable object and a supported, bounded record.
func decodeMutationCheckpoint(m *corev1.ConfigMap, intent *mutationJournalReceipt) (*mutationCheckpoint, error) {
	if intent == nil {
		return nil, errors.New("checkpoint requires its intent")
	}
	name := journalName(intent.entry.Holder, intent.entry.LeaseUID, "before")
	if m == nil || m.Namespace != mutationLeaseNamespace || m.Name != name || m.UID == "" || m.ResourceVersion == "" ||
		m.DeletionTimestamp != nil || m.Labels[managedByLabel] != managedBy || m.Labels[mutationJournalLabel] != "v1" ||
		m.Immutable == nil || !*m.Immutable || len(m.Data) != 1 || len(m.BinaryData) != 0 {
		return nil, fmt.Errorf("invalid mutation checkpoint object %s", name)
	}
	b := m.Data[mutationCheckpointKey]
	if len(b) == 0 || len(b) > mutationCheckpointMax {
		return nil, errors.New("invalid mutation checkpoint size")
	}
	var cp mutationCheckpoint
	strict, err := kjson.UnmarshalStrict([]byte(b), &cp)
	if err := errors.Join(append(strict, err)...); err != nil {
		return nil, err
	}
	if err := cp.validate(intent); err != nil {
		return nil, err
	}
	cp.storageUID = m.UID
	cp.storageDigest = fmt.Sprintf("%x", sha256.Sum256([]byte(b)))
	return &cp, nil
}

// persistMutationCheckpoint confirms the original intent and Lease, then appends one immutable
// before-state record. No policy write may use an unconfirmed checkpoint.
func (c *Cluster) persistMutationCheckpoint(ctx context.Context, intent *mutationJournalReceipt, scope, plan string, observed []policyObservation, baselines []imageListBaseline) error {
	cp, err := buildMutationCheckpoint(intent, scope, plan, observed, baselines)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	if err := c.verifyMutationJournalLease(ctx, intent.entry); err != nil {
		return err
	}
	current, err := c.readMutationJournalEntry(ctx, cp.Holder, cp.LeaseUID, "intent")
	if err != nil {
		return err
	}
	if current.uid != intent.uid || current.entry != intent.entry {
		return errors.New("mutation checkpoint intent was replaced or changed")
	}
	b, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	if len(b) > mutationCheckpointMax {
		return errors.New("mutation checkpoint exceeds its storage bound")
	}
	name := journalName(cp.Holder, cp.LeaseUID, "before")
	immutable := true
	want := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: mutationLeaseNamespace,
			Name:      name,
			Labels:    map[string]string{managedByLabel: managedBy, mutationJournalLabel: "v1"},
		},
		Immutable: &immutable,
		Data:      map[string]string{mutationCheckpointKey: string(b)},
	}
	got, err := c.kube.CoreV1().ConfigMaps(mutationLeaseNamespace).Create(ctx, want, metav1.CreateOptions{FieldManager: managedBy})
	if err != nil {
		return fmt.Errorf("mutation checkpoint %s was not confirmed: %w", name, err)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := decodeMutationCheckpoint(got, intent); err != nil {
		return err
	}
	if got.Data[mutationCheckpointKey] != string(b) {
		return errors.New("mutation checkpoint response changed")
	}
	return nil
}

// readMutationCheckpoint retrieves evidence after a release or crash; errors never mean an empty before-state.
func (c *Cluster) readMutationCheckpoint(ctx context.Context, intent *mutationJournalReceipt) (*mutationCheckpoint, error) {
	if intent == nil {
		return nil, errors.New("checkpoint requires its intent")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	name := journalName(intent.entry.Holder, intent.entry.LeaseUID, "before")
	got, err := c.kube.CoreV1().ConfigMaps(mutationLeaseNamespace).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return decodeMutationCheckpoint(got, intent)
}

// repairObservations explicitly reads the targets PutBack may change, including confirmed absence.
func (c *Cluster) repairObservations(ctx context.Context, v *Review) ([]policyObservation, error) {
	var out []policyObservation
	seen := map[string]bool{}
	for _, n := range v.Notices {
		o := n.policy
		if o == nil {
			continue
		}
		id, err := observedPolicy(o, false)
		if err != nil {
			return nil, err
		}
		k := observationKey(id)
		if seen[k] {
			continue
		}
		seen[k] = true
		gvr, ok := gvrOf(o)
		if !ok {
			return nil, errors.New("unknown repair target kind")
		}
		now, err := c.client(o).Get(ctx, o.GetName(), metav1.GetOptions{})
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if apierrors.IsNotFound(err) {
			var status apierrors.APIStatus
			if errors.As(err, &status) {
				d := status.Status().Details
				if d != nil && d.Name == o.GetName() && d.Group == gvr.Group && d.Kind == gvr.Resource {
					out = append(out, id)
					continue
				}
			}
		}
		if err != nil {
			return nil, err
		}
		live, err := observedPolicy(now, true)
		if err != nil {
			return nil, err
		}
		if observationKey(live) != k {
			return nil, errors.New("repair target response changed identity")
		}
		out = append(out, live)
	}
	return out, nil
}

// removeListBaselines reads the exact branded list locations that RemoveAll will clean up.
// It records only identity and existence, never image names or contents.
func (c *Cluster) removeListBaselines(ctx context.Context) ([]imageListBaseline, error) {
	brand := c.brandName()
	refused, _, err := c.refusedList(ctx, brand)
	if err != nil {
		return nil, err
	}
	scanned, _, err := c.scannedList(ctx, brand)
	if err != nil {
		return nil, err
	}
	out := []imageListBaseline{listBaseline(refusedListKind, refused), listBaseline(scannedListKind, scanned)}
	if refused == nil {
		out[0].namespace, out[0].name = brand, brand+"-"+strings.TrimPrefix(RefusedList, brandDefault+"-")
	}
	if scanned == nil {
		out[1].namespace, out[1].name = brand, brand+"-"+strings.TrimPrefix(ScannedList, brandDefault+"-")
	}
	return out, nil
}
