package guard

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	authv1 "k8s.io/api/authorization/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	kjson "sigs.k8s.io/json"
)

const (
	mutationJournalVersion = 1
	mutationJournalKey     = "record.json"
	mutationJournalLabel   = "diamondkube.io/mutation-journal"
)

// mutationJournalEntry records an observed lifecycle event, not a guarantee that policies are
// correct. The schema deliberately excludes choices, resource bodies, and raw error messages.
type mutationJournalEntry struct {
	Version      int       `json:"version"`
	Holder       string    `json:"holder"`
	LeaseUID     types.UID `json:"leaseUID"`
	LeaseVersion string    `json:"leaseVersion"`
	Operation    string    `json:"operation"`
	Stage        string    `json:"stage"`
	At           time.Time `json:"at"`
	IntentUID    types.UID `json:"intentUID,omitempty"`
}

// mutationJournalReceipt binds a validated entry to an exact immutable ConfigMap.
type mutationJournalReceipt struct {
	entry mutationJournalEntry
	uid   types.UID
}

// journalName derives a DNS-safe name for the intent or result slot. The full identity
// is also in the record and checked on every read, so a collision cannot adopt another entry.
func journalName(holder string, uid types.UID, slot string) string {
	sum := sha256.Sum256([]byte(holder + "\x00" + string(uid)))
	return fmt.Sprintf("diamondkube-journal-%x-%s", sum[:16], slot)
}

// journalSlot maps the two possible outcomes to the same immutable result slot.
func journalSlot(stage string) string {
	if stage == "intent" {
		return "intent"
	}
	return "result"
}

// validJournalIdentity bounds opaque API identities and keeps their hash encoding unambiguous.
func validJournalIdentity(s string) bool {
	return s != "" && len(s) <= 256 && !strings.ContainsRune(s, '\x00')
}

// validMutationOperation accepts only the documented mutation operation kinds.
func validMutationOperation(operation string) bool {
	switch operation {
	case "apply", "restore", "remove", "put-back", "unspecified":
		return true
	default:
		return false
	}
}

// mutationJournalPermissions checks the extra rights needed by the journal before reserving
// the Lease. ConfigMap names depend on the future Lease UID, so get and create are namespace-scoped.
func (c *Cluster) mutationJournalPermissions(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	for _, attr := range []authv1.ResourceAttributes{
		{Namespace: mutationLeaseNamespace, Verb: "get", Group: "coordination.k8s.io", Version: "v1", Resource: "leases", Name: mutationLeaseName},
		{Namespace: mutationLeaseNamespace, Verb: "create", Version: "v1", Resource: "configmaps"},
		{Namespace: mutationLeaseNamespace, Verb: "get", Version: "v1", Resource: "configmaps"},
	} {
		where := attr.Namespace
		if attr.Name != "" {
			where += "/" + attr.Name
		}
		if err := c.reviewMutationPermission(ctx, &attr, where); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// validate rejects incomplete, unknown or impossible entries rather than treating them as evidence.
func (e mutationJournalEntry) validate() error {
	if e.Version != mutationJournalVersion || !validJournalIdentity(e.Holder) ||
		!validJournalIdentity(string(e.LeaseUID)) || !validJournalIdentity(e.LeaseVersion) || e.At.IsZero() {
		return errors.New("invalid mutation journal identity, schema version or timestamp")
	}
	if !validMutationOperation(e.Operation) {
		return errors.New("unknown mutation journal operation")
	}
	switch e.Stage {
	case "intent":
		if e.IntentUID != "" {
			return errors.New("mutation journal intent cannot reference another intent")
		}
	case "completed", "uncertain":
		if !validJournalIdentity(string(e.IntentUID)) {
			return errors.New("mutation journal result must reference its intent")
		}
	default:
		return errors.New("unknown mutation journal stage")
	}
	return nil
}

// decodeMutationJournal validates storage ownership, identity, immutability and the strict
// schema before returning a receipt. Unknown fields and mismatched or replaced objects fail closed.
func decodeMutationJournal(m *corev1.ConfigMap, holder string, uid types.UID, slot string) (*mutationJournalReceipt, error) {
	name := journalName(holder, uid, slot)
	if m == nil || m.Namespace != mutationLeaseNamespace || m.Name != name ||
		!validJournalIdentity(string(m.UID)) || m.ResourceVersion == "" || m.DeletionTimestamp != nil ||
		m.Labels[managedByLabel] != managedBy || m.Labels[mutationJournalLabel] != "v1" ||
		m.Immutable == nil || !*m.Immutable || len(m.Data) != 1 || len(m.BinaryData) != 0 {
		return nil, fmt.Errorf("invalid mutation journal object %s", name)
	}
	var entry mutationJournalEntry
	strict, err := kjson.UnmarshalStrict([]byte(m.Data[mutationJournalKey]), &entry)
	if err := errors.Join(append(strict, err)...); err != nil {
		return nil, fmt.Errorf("invalid mutation journal schema: %w", err)
	}
	if err := entry.validate(); err != nil {
		return nil, err
	}
	if entry.Holder != holder || entry.LeaseUID != uid || journalSlot(entry.Stage) != slot {
		return nil, errors.New("mutation journal identity or slot changed")
	}
	return &mutationJournalReceipt{entry: entry, uid: m.UID}, nil
}

// createMutationJournalEntry appends exactly once with Create, never Update, Patch or Delete.
// A lost or altered response is unconfirmed, even if the server stored the record.
func (c *Cluster) createMutationJournalEntry(ctx context.Context, entry mutationJournalEntry) (*mutationJournalReceipt, error) {
	if err := entry.validate(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	b, err := json.Marshal(entry)
	if err != nil {
		return nil, err
	}
	slot := journalSlot(entry.Stage)
	name := journalName(entry.Holder, entry.LeaseUID, slot)
	immutable := true
	want := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: mutationLeaseNamespace,
			Name:      name,
			Labels:    map[string]string{managedByLabel: managedBy, mutationJournalLabel: "v1"},
		},
		Immutable: &immutable,
		Data:      map[string]string{mutationJournalKey: string(b)},
	}
	got, err := c.kube.CoreV1().ConfigMaps(mutationLeaseNamespace).Create(ctx, want, metav1.CreateOptions{FieldManager: managedBy})
	if err != nil {
		return nil, fmt.Errorf("creation of mutation journal %s/%s was not confirmed: %w", mutationLeaseNamespace, name, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("creation of mutation journal %s was not confirmed: %w", name, err)
	}
	receipt, err := decodeMutationJournal(got, entry.Holder, entry.LeaseUID, slot)
	if err != nil {
		return nil, fmt.Errorf("creation of mutation journal %s was not confirmed: %w", name, err)
	}
	if got.Data[mutationJournalKey] != string(b) {
		return nil, fmt.Errorf("creation of mutation journal %s returned different data", name)
	}
	return receipt, nil
}

// readMutationJournalEntry performs one bounded named GET. It never adopts a different
// identity, interprets an error as absence, or changes the journal.
func (c *Cluster) readMutationJournalEntry(ctx context.Context, holder string, uid types.UID, slot string) (*mutationJournalReceipt, error) {
	if !validJournalIdentity(holder) || !validJournalIdentity(string(uid)) || (slot != "intent" && slot != "result") {
		return nil, errors.New("invalid mutation journal lookup")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	name := journalName(holder, uid, slot)
	got, err := c.kube.CoreV1().ConfigMaps(mutationLeaseNamespace).Get(ctx, name, metav1.GetOptions{})
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("read mutation journal %s: %w", name, err)
	}
	return decodeMutationJournal(got, holder, uid, slot)
}

// beginMutationJournal creates the immutable write-ahead intent only for the exact currently
// held Lease. It does not start the mutation; the caller must wait for a confirmed receipt.
func (c *Cluster) beginMutationJournal(ctx context.Context, lease *MutationLease, operation string) (*mutationJournalReceipt, error) {
	if lease == nil || lease.client == nil {
		return nil, errors.New("mutation journal needs a confirmed Lease")
	}
	entry := mutationJournalEntry{
		Version:      mutationJournalVersion,
		Holder:       lease.holder,
		LeaseUID:     lease.uid,
		LeaseVersion: lease.version,
		Operation:    operation,
		Stage:        "intent",
		At:           time.Now().UTC(),
	}
	if err := entry.validate(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	if err := c.verifyMutationJournalLease(ctx, entry); err != nil {
		return nil, err
	}
	return c.createMutationJournalEntry(ctx, entry)
}

// verifyMutationJournalLease checks the exact reservation from the intent. It is a cooperative
// ownership check, not API-server fencing against external policy writers.
func (c *Cluster) verifyMutationJournalLease(ctx context.Context, entry mutationJournalEntry) error {
	info, err := c.InspectMutationLease(ctx)
	if err != nil {
		return err
	}
	if !info.Exists || !info.ManagedByUs || info.Terminating || info.HasExpiry ||
		info.Holder != entry.Holder || info.UID != string(entry.LeaseUID) || info.ResourceVersion != entry.LeaseVersion {
		return errors.New("mutation journal Lease identity is no longer held")
	}
	return nil
}

// finishMutationJournal appends one outcome independently of the operation's cancellation.
// Completed means the callback reported success; uncertain means it did not. Neither asserts
// that live state has been reconciled. The original intent must still exist unchanged.
func (c *Cluster) finishMutationJournal(ctx context.Context, intent *mutationJournalReceipt, completed bool) (*mutationJournalReceipt, error) {
	if intent == nil || intent.entry.Stage != "intent" || intent.uid == "" {
		return nil, errors.New("mutation journal result requires a confirmed intent")
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mutationLeaseTimeout)
	defer cancel()
	e := intent.entry
	if err := c.verifyMutationJournalLease(ctx, e); err != nil {
		return nil, err
	}
	current, err := c.readMutationJournalEntry(ctx, e.Holder, e.LeaseUID, "intent")
	if err != nil {
		return nil, err
	}
	if current.uid != intent.uid || current.entry != e {
		return nil, errors.New("mutation journal intent was replaced or changed")
	}
	e.Stage = "uncertain"
	if completed {
		e.Stage = "completed"
	}
	e.At = time.Now().UTC()
	e.IntentUID = intent.uid
	return c.createMutationJournalEntry(ctx, e)
}

// readMutationJournal correlates the two immutable records after a crash or release.
// Only a named result NotFound means no recorded outcome; all other errors remain unknown.
func (c *Cluster) readMutationJournal(ctx context.Context, holder string, uid types.UID) (intent, result *mutationJournalReceipt, err error) {
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	intent, err = c.readMutationJournalEntry(ctx, holder, uid, "intent")
	if err != nil {
		return nil, nil, err
	}
	result, err = c.readMutationJournalEntry(ctx, holder, uid, "result")
	if apierrors.IsNotFound(err) {
		var status apierrors.APIStatus
		if errors.As(err, &status) {
			d := status.Status().Details
			if d != nil && d.Name == journalName(holder, uid, "result") && d.Group == "" && d.Kind == "configmaps" {
				return intent, nil, nil
			}
		}
	}
	if err != nil {
		return intent, nil, err
	}
	if result.entry.IntentUID != intent.uid || result.entry.Operation != intent.entry.Operation ||
		result.entry.LeaseVersion != intent.entry.LeaseVersion {
		return intent, nil, errors.New("mutation journal result does not match its intent")
	}
	return intent, result, nil
}
