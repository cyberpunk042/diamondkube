package guard

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"
)

// EvidenceRetentionPlan is a read-only preview of which older EvidenceBundle files
// are eligible for archive-backed pruning while preserving keepMin newest entries and the chain head.
type EvidenceRetentionPlan struct {
	Dir        string          `json:"dir"`
	Cluster    string          `json:"cluster,omitempty"`
	MaxAgeDays int             `json:"maxAgeDays"`
	KeepMin    int             `json:"keepMin"`
	Total      int             `json:"total"`
	Keep       []EvidenceEntry `json:"keep"`
	Prune      []EvidenceEntry `json:"prune"`
	Digest     string          `json:"digest"`
}

// EvidenceArchive captures pruned EvidenceBundle payloads alongside a verifying SHA-256 digest.
type EvidenceArchive struct {
	CreatedAt time.Time         `json:"createdAt"`
	Cluster   string            `json:"cluster"`
	Count     int               `json:"count"`
	Bundles   []*EvidenceBundle `json:"bundles"`
	Digest    string            `json:"digest"`
}

// Text formats the read-only retention plan for terminal review.
func (p *EvidenceRetentionPlan) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Evidence retention plan (%s): total=%d keep=%d prune=%d digest=%s\n",
		p.Dir, p.Total, len(p.Keep), len(p.Prune), shortDigest(p.Digest))
	for _, e := range p.Prune {
		fmt.Fprintf(&b, "  prune seq=%d %s (%s)\n", e.Seq, e.At.Format(time.RFC3339), e.File)
	}
	return b.String()
}

// planDigest seals the exact prune file set and cluster so ArchiveAndPruneEvidence
// cannot prune a different set than the operator previewed.
func (p *EvidenceRetentionPlan) planDigest() (string, error) {
	files := make([]string, len(p.Prune))
	for i, e := range p.Prune {
		files[i] = e.File + ":" + e.Digest
	}
	b, err := json.Marshal(struct {
		Cluster    string   `json:"cluster"`
		MaxAgeDays int      `json:"maxAgeDays"`
		KeepMin    int      `json:"keepMin"`
		Files      []string `json:"files"`
	}{p.Cluster, p.MaxAgeDays, p.KeepMin, files})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum), nil
}

// loadEvidenceEntries returns validated bundle entries sorted chronologically.
func loadEvidenceEntries(dir string) ([]*EvidenceBundle, []EvidenceEntry, error) {
	chain, err := LoadEvidenceChain(dir)
	if err != nil {
		return nil, nil, err
	}
	entries := make([]EvidenceEntry, len(chain))
	for i, b := range chain {
		entries[i] = EvidenceEntry{
			Seq:            i + 1,
			At:             b.At,
			Cluster:        b.Cluster,
			PreviousDigest: b.PreviousDigest,
			Digest:         b.Digest,
			File:           evidenceFile(i+1, b.Digest),
		}
	}
	return chain, entries, nil
}

// PlanEvidenceRetention computes a read-only retention preview for dir.
// It never deletes files, always protects the newest keepMin entries (at least 1),
// and always protects the chain head entry.
func PlanEvidenceRetention(dir string, maxAgeDays, keepMin int, now time.Time) (*EvidenceRetentionPlan, error) {
	if maxAgeDays < 1 || maxAgeDays > 3650 {
		return nil, errors.New("maxAgeDays must be between 1 and 3650")
	}
	if keepMin < 1 {
		keepMin = 1
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	_, entries, err := loadEvidenceEntries(dir)
	if err != nil {
		return nil, err
	}
	cutoff := now.UTC().Add(-time.Duration(maxAgeDays) * 24 * time.Hour)
	plan := &EvidenceRetentionPlan{
		Dir:        dir,
		MaxAgeDays: maxAgeDays,
		KeepMin:    keepMin,
		Total:      len(entries),
		Keep:       []EvidenceEntry{},
		Prune:      []EvidenceEntry{},
	}
	if len(entries) > 0 {
		plan.Cluster = entries[0].Cluster
	}
	keepStart := max(0, len(entries)-keepMin)
	for i, e := range entries {
		if i < keepStart && e.At.Before(cutoff) {
			plan.Prune = append(plan.Prune, e)
		} else {
			plan.Keep = append(plan.Keep, e)
		}
	}
	d, err := plan.planDigest()
	if err != nil {
		return nil, err
	}
	plan.Digest = d
	return plan, nil
}

// ArchiveAndPruneEvidence verifies confirmDigest matches the live retention plan, writes
// an exclusive JSON archive of every pruned bundle first, and only then removes those
// exact files through os.OpenRoot.
func ArchiveAndPruneEvidence(dir, archivePath string, maxAgeDays, keepMin int, confirmDigest string, now time.Time) (*EvidenceArchive, *EvidenceRetentionPlan, error) {
	if !validFingerprint(confirmDigest) {
		return nil, nil, errors.New("evidence pruning requires a valid confirmDigest from PlanEvidenceRetention")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	plan, err := PlanEvidenceRetention(dir, maxAgeDays, keepMin, now)
	if err != nil {
		return nil, nil, err
	}
	if plan.Digest != confirmDigest {
		return nil, plan, errors.New("evidence retention plan changed; re-run preview and confirm the fresh digest")
	}
	if len(plan.Prune) == 0 {
		return nil, plan, nil
	}
	chain, entries, err := loadEvidenceEntries(dir)
	if err != nil {
		return nil, plan, err
	}
	pruneFiles := map[string]bool{}
	for _, e := range plan.Prune {
		pruneFiles[e.File] = true
	}
	var archived []*EvidenceBundle
	var toRemove []string
	for i, e := range entries {
		if pruneFiles[e.File] {
			archived = append(archived, chain[i])
			toRemove = append(toRemove, e.File)
		}
	}
	arch := &EvidenceArchive{
		CreatedAt: now.UTC(),
		Cluster:   plan.Cluster,
		Count:     len(archived),
		Bundles:   archived,
	}
	raw, err := json.Marshal(arch)
	if err != nil {
		return nil, plan, err
	}
	sum := sha256.Sum256(raw)
	arch.Digest = fmt.Sprintf("%x", sum)
	if err := writeExclusiveJSON(archivePath, arch, maxEvidenceSize*16); err != nil {
		return nil, plan, fmt.Errorf("write evidence archive: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, plan, err
	}
	defer root.Close()
	slices.Sort(toRemove)
	for _, name := range toRemove {
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			return arch, plan, fmt.Errorf("refusing to remove non-regular evidence file %q", name)
		}
		if err := root.Remove(name); err != nil {
			return arch, plan, fmt.Errorf("remove archived evidence file %q: %w", name, err)
		}
	}
	return arch, plan, nil
}
