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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

// MutationJournalSummary describes a journal group and its observed retention eligibility.
type MutationJournalSummary struct {
	Group       string     `json:"group"`
	Holder      string     `json:"holder,omitempty"`
	LeaseUID    string     `json:"leaseUID,omitempty"`
	Operation   string     `json:"operation,omitempty"`
	State       string     `json:"state"`
	RecordCount int        `json:"recordCount"`
	Latest      *time.Time `json:"latest,omitempty"`
	Eligible    bool       `json:"eligible"`
	Reason      string     `json:"reason,omitempty"`
}

// MutationJournalInventory is a read-only classification of labeled journal ConfigMaps.
type MutationJournalInventory struct {
	At            time.Time                `json:"at"`
	RetentionDays int                      `json:"retentionDays"`
	Lease         *MutationLeaseInfo       `json:"lease"`
	Groups        []MutationJournalSummary `json:"groups"`
	Unclassified  []string                 `json:"unclassified"`
}

// MutationArchiveRecord preserves exact validated JSON and the server object identity.
type MutationArchiveRecord struct {
	Slot      string    `json:"slot"`
	Name      string    `json:"name"`
	UID       string    `json:"uid"`
	Version   string    `json:"resourceVersion"`
	CreatedAt time.Time `json:"creationTimestamp"`
	DataKey   string    `json:"dataKey"`
	Record    string    `json:"record"`
}

// MutationJournalArchive is a portable, deterministic export of one operation's evidence.
// The digest is not a signature or proof of long-term storage.
type MutationJournalArchive struct {
	Version   int                     `json:"version"`
	Namespace string                  `json:"namespace"`
	Holder    string                  `json:"holder"`
	LeaseUID  string                  `json:"leaseUID"`
	Records   []MutationArchiveRecord `json:"records"`
	Digest    string                  `json:"archiveSHA256"`
}

// journalGroup is the set of known and unknown slots sharing a deterministic name prefix.
type journalGroup map[string]*corev1.ConfigMap

// journalSlots defines the canonical archive order. Pruning reverses it, leaving intent last.
func journalSlots() []string { return []string{"intent", "before", "result", "resolution"} }

// retentionDuration bounds operator-selected retention to avoid zero-day or overflowing durations.
func retentionDuration(days int) (time.Duration, error) {
	if days < 1 || days > 3650 {
		return 0, errors.New("journal retention must be between 1 and 3650 days")
	}
	return time.Duration(days) * 24 * time.Hour, nil
}

// splitJournalName groups recognizable journal names, including unknown future slots.
// Unrecognizable names remain unclassified and are never cleanup candidates.
func splitJournalName(name string) (group, slot string, ok bool) {
	const prefix = "diamondkube-journal-"
	if !strings.HasPrefix(name, prefix) {
		return "", "", false
	}
	hash, slot, ok := strings.Cut(strings.TrimPrefix(name, prefix), "-")
	b, err := hex.DecodeString(hash)
	if !ok || err != nil || len(b) != 16 || slot == "" {
		return "", "", false
	}
	return prefix + hash, slot, true
}

// journalGroups lists names with the journal label (including unknown versions), never policies.
// An incomplete list or duplicate name is an error rather than a partial cleanup inventory.
func (c *Cluster) journalGroups(ctx context.Context) (map[string]journalGroup, []string, error) {
	list, err := c.kube.CoreV1().ConfigMaps(mutationLeaseNamespace).List(ctx, metav1.ListOptions{LabelSelector: mutationJournalLabel})
	if err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if list == nil || list.Continue != "" {
		return nil, nil, errors.New("mutation journal list is incomplete")
	}
	groups := map[string]journalGroup{}
	unknown := []string{}
	for i := range list.Items {
		m := &list.Items[i]
		group, slot, ok := splitJournalName(m.Name)
		if !ok || m.Namespace != mutationLeaseNamespace {
			unknown = append(unknown, m.Name)
			continue
		}
		if groups[group] == nil {
			groups[group] = journalGroup{}
		}
		if groups[group][slot] != nil {
			return nil, nil, errors.New("duplicate mutation journal list identity")
		}
		groups[group][slot] = m
	}
	slices.Sort(unknown)
	return groups, unknown, nil
}

// archiveDigest hashes exactly the deterministic archive contents, excluding its own digest.
func archiveDigest(a MutationJournalArchive) (string, error) {
	a.Digest = ""
	b, err := json.Marshal(a)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sha256.Sum256(b)), nil
}

// archiveRecord copies only a validated record payload and its server identity.
func archiveRecord(slot, key string, m *corev1.ConfigMap) MutationArchiveRecord {
	return MutationArchiveRecord{Slot: slot, Name: m.Name, UID: string(m.UID), Version: m.ResourceVersion,
		CreatedAt: m.CreationTimestamp.Time.UTC(), DataKey: key, Record: m.Data[key]}
}

// classifyJournal validates linked records without reading live policy state. Even completed
// outcomes are callback evidence, not proof of current policy correctness.
func classifyJournal(group string, records journalGroup, lease *MutationLeaseInfo, now time.Time, retention time.Duration) (MutationJournalSummary, *MutationJournalArchive) {
	s := MutationJournalSummary{Group: group, RecordCount: len(records), State: "invalid"}
	for slot := range records {
		if !slices.Contains(journalSlots(), slot) {
			s.Reason = "unknown journal slot"
			return s, nil
		}
	}
	m := records["intent"]
	if m == nil {
		s.State, s.Reason = "incomplete", "missing intent"
		return s, nil
	}
	var hint mutationJournalEntry
	if err := json.Unmarshal([]byte(m.Data[mutationJournalKey]), &hint); err != nil {
		s.Reason = "invalid intent"
		return s, nil
	}
	intent, err := decodeMutationJournal(m, hint.Holder, hint.LeaseUID, "intent")
	if err != nil {
		s.Reason = "invalid intent"
		return s, nil
	}
	e := intent.entry
	s.Holder, s.LeaseUID, s.Operation = e.Holder, string(e.LeaseUID), e.Operation
	a := &MutationJournalArchive{Version: mutationJournalVersion, Namespace: mutationLeaseNamespace, Holder: e.Holder, LeaseUID: string(e.LeaseUID)}
	a.Records = append(a.Records, archiveRecord("intent", mutationJournalKey, m))
	latest := e.At
	var checkpoint *mutationCheckpoint
	if m := records["before"]; m != nil {
		checkpoint, err = decodeMutationCheckpoint(m, intent)
		if err != nil {
			s.Reason = "invalid checkpoint"
			return s, nil
		}
		a.Records = append(a.Records, archiveRecord("before", mutationCheckpointKey, m))
		if checkpoint.At.After(latest) {
			latest = checkpoint.At
		}
	}
	outcome, resultUID := "not-recorded", ""
	if m := records["result"]; m != nil {
		result, err := decodeMutationJournal(m, e.Holder, e.LeaseUID, "result")
		if err != nil || result.entry.IntentUID != intent.uid || result.entry.Operation != e.Operation || result.entry.LeaseVersion != e.LeaseVersion {
			s.Reason = "invalid or unlinked result"
			return s, nil
		}
		outcome, resultUID = result.entry.Stage, string(result.uid)
		a.Records = append(a.Records, archiveRecord("result", mutationJournalKey, m))
		if result.entry.At.After(latest) {
			latest = result.entry.At
		}
	}
	var resolution *MutationResolution
	if m := records["resolution"]; m != nil {
		if checkpoint == nil {
			s.Reason = "resolution without checkpoint"
			return s, nil
		}
		r := &MutationReconciliation{Holder: e.Holder, LeaseUID: string(e.LeaseUID), LeaseVersion: e.LeaseVersion,
			Operation: e.Operation, IntentUID: string(intent.uid), CheckpointUID: string(checkpoint.storageUID), CheckpointDigest: checkpoint.storageDigest}
		resolution, err = decodeMutationResolution(m, r)
		if err != nil {
			s.Reason = "invalid or unlinked resolution"
			return s, nil
		}
		a.Records = append(a.Records, archiveRecord("resolution", mutationResolutionKey, m))
		if resolution.At.After(latest) {
			latest = resolution.At
		}
	}
	a.Digest, err = archiveDigest(*a)
	if err != nil {
		s.Reason = "archive digest unavailable"
		return s, nil
	}
	// Every server timestamp and event timestamp must be old enough. Missing server
	// timestamps, finalizers, and unexpected owner references prevent automatic deletion.
	storageSafe := true
	for _, m := range records {
		if m.CreationTimestamp.IsZero() || len(m.Finalizers) != 0 || len(m.OwnerReferences) != 0 {
			storageSafe = false
		}
		if m.CreationTimestamp.Time.After(latest) {
			latest = m.CreationTimestamp.Time
		}
	}
	s.Latest = &latest
	switch {
	case lease.Exists && lease.Holder == e.Holder && lease.UID == string(e.LeaseUID):
		s.State, s.Reason = "active", "operation Lease still exists"
	case checkpoint == nil:
		s.State, s.Reason = "incomplete", "missing before-state checkpoint"
	case resolution != nil && (resolution.Outcome != outcome || resolution.ResultUID != resultUID):
		s.State, s.Reason = "unresolved", "resolution does not match current outcome"
	case resolution != nil:
		s.State = "resolved"
	case outcome == "completed":
		s.State = "completed"
	default:
		s.State, s.Reason = "unresolved", "no completed outcome or linked resolution"
	}
	if s.State != "completed" && s.State != "resolved" {
		return s, a
	}
	switch {
	case lease.Exists:
		s.Reason = "a mutation Lease exists"
	case !storageSafe:
		s.Reason = "missing server timestamp, finalizer or owner reference"
	case latest.After(now.Add(-retention)):
		s.Reason = "within retention window"
	default:
		s.Eligible = true
	}
	return s, a
}

// ListMutationJournal discovers and classifies labeled records without changing anything.
func (c *Cluster) ListMutationJournal(ctx context.Context, days int) (*MutationJournalInventory, error) {
	retention, err := retentionDuration(days)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	groups, unknown, err := c.journalGroups(ctx)
	if err != nil {
		return nil, err
	}
	lease, err := c.InspectMutationLease(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	r := &MutationJournalInventory{At: now, RetentionDays: days, Lease: lease, Groups: []MutationJournalSummary{}, Unclassified: unknown}
	for group, records := range groups {
		s, _ := classifyJournal(group, records, lease, now, retention)
		r.Groups = append(r.Groups, s)
	}
	slices.SortFunc(r.Groups, func(a, b MutationJournalSummary) int { return strings.Compare(a.Group, b.Group) })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return r, nil
}

// readJournalArchive confirms each exact known slot, including absence, independently of labels.
// A listed unknown slot or disagreement between LIST and GET blocks the selected archive.
func (c *Cluster) readJournalArchive(ctx context.Context, holder, uid string, days int) (MutationJournalSummary, *MutationJournalArchive, error) {
	retention, err := retentionDuration(days)
	if err != nil {
		return MutationJournalSummary{}, nil, err
	}
	if !validJournalIdentity(holder) || !validJournalIdentity(uid) {
		return MutationJournalSummary{}, nil, errors.New("archive requires exact holder and Lease UID")
	}
	group, _, _ := splitJournalName(journalName(holder, types.UID(uid), "intent"))
	groups, _, err := c.journalGroups(ctx)
	if err != nil {
		return MutationJournalSummary{}, nil, err
	}
	listed := groups[group]
	for slot := range listed {
		if !slices.Contains(journalSlots(), slot) {
			return MutationJournalSummary{}, nil, errors.New("unknown journal slot in selected operation")
		}
	}
	records := journalGroup{}
	client := c.kube.CoreV1().ConfigMaps(mutationLeaseNamespace)
	for _, slot := range journalSlots() {
		name := journalName(holder, types.UID(uid), slot)
		m, err := client.Get(ctx, name, metav1.GetOptions{})
		if err := ctx.Err(); err != nil {
			return MutationJournalSummary{}, nil, err
		}
		if reconciliationNamedNotFound(err, "", "configmaps", name) && listed[slot] == nil {
			continue
		}
		if err != nil {
			return MutationJournalSummary{}, nil, err
		}
		prior := listed[slot]
		if m == nil || prior == nil || m.Name != name || m.UID != prior.UID || m.ResourceVersion != prior.ResourceVersion {
			return MutationJournalSummary{}, nil, errors.New("journal inventory changed between list and named read")
		}
		records[slot] = m
	}
	lease, err := c.InspectMutationLease(ctx)
	if err != nil {
		return MutationJournalSummary{}, nil, err
	}
	s, a := classifyJournal(group, records, lease, time.Now().UTC(), retention)
	if a == nil || a.Holder != holder || a.LeaseUID != uid {
		return s, nil, fmt.Errorf("journal archive unavailable: %s", s.Reason)
	}
	return s, a, nil
}

// ArchiveMutationJournal exports validated records, including valid unresolved operations.
// It makes no modifications. Unlinked or corrupt records require manual archival.
func (c *Cluster) ArchiveMutationJournal(ctx context.Context, holder, uid string) (*MutationJournalArchive, error) {
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	_, a, err := c.readJournalArchive(ctx, holder, uid, 30)
	return a, err
}

// PruneMutationJournal removes an explicitly archived, sufficiently old terminal operation.
// It never acquires or deletes a Lease, and each deletion uses exact UID/version preconditions.
// A partial failure stops immediately; the intent is deleted last, never retried automatically.
func (c *Cluster) PruneMutationJournal(ctx context.Context, holder, uid string, days int, archived *MutationJournalArchive, confirmed bool) error {
	if !confirmed || archived == nil || archived.Holder != holder || archived.LeaseUID != uid ||
		archived.Namespace != mutationLeaseNamespace || archived.Version != mutationJournalVersion || !validFingerprint(archived.Digest) {
		return errors.New("cleanup requires a matching saved archive and explicit archive confirmation")
	}
	digest, err := archiveDigest(*archived)
	if err != nil || digest != archived.Digest {
		return errors.New("saved archive digest does not match its contents")
	}
	if err := c.beginMutation(ctx); err != nil {
		return err
	}
	defer c.mutation.Unlock()
	ctx, cancel := context.WithTimeout(ctx, mutationLeaseTimeout)
	defer cancel()
	s, current, err := c.readJournalArchive(ctx, holder, uid, days)
	if err != nil {
		return err
	}
	if current.Digest != digest {
		return errors.New("live mutation journal differs from saved archive")
	}
	if !s.Eligible {
		return fmt.Errorf("journal is not eligible for cleanup: %s", s.Reason)
	}
	client := c.kube.CoreV1().ConfigMaps(mutationLeaseNamespace)
	for i := len(current.Records) - 1; i >= 0; i-- {
		m := current.Records[i]
		lease, err := c.InspectMutationLease(ctx)
		if err != nil {
			return err
		}
		if lease.Exists {
			return errors.New("a mutation Lease appeared; cleanup stopped")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		id, version := types.UID(m.UID), m.Version
		orphan := metav1.DeletePropagationOrphan
		if err := client.Delete(ctx, m.Name, metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{UID: &id, ResourceVersion: &version}, PropagationPolicy: &orphan,
		}); err != nil {
			return fmt.Errorf("journal deletion of %s not confirmed; cleanup stopped: %w", m.Name, err)
		}
		_, err = client.Get(ctx, m.Name, metav1.GetOptions{})
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !reconciliationNamedNotFound(err, "", "configmaps", m.Name) {
			return fmt.Errorf("journal %s absence not confirmed; cleanup stopped", m.Name)
		}
	}
	return nil
}
