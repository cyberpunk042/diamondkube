package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	kjson "sigs.k8s.io/json"
)

const (
	// EvidenceFolder holds immutable EvidenceBundle files next to diamondkube.yaml.
	EvidenceFolder  = "diamondkube-evidence"
	maxEvidenceSize = 4 * 1024 * 1024
)

// EvidenceEntry summarizes one validated EvidenceBundle stored on disk.
type EvidenceEntry struct {
	Seq            int       `json:"seq"`
	At             time.Time `json:"at"`
	Cluster        string    `json:"cluster"`
	PreviousDigest string    `json:"previousDigest,omitempty"`
	Digest         string    `json:"digest"`
	File           string    `json:"file"`
}

// EvidenceNextTo returns the local evidence store directory alongside a saved setup file.
func EvidenceNextTo(setupPath string) string {
	return filepath.Join(filepath.Dir(setupPath), EvidenceFolder)
}

// evidenceFile returns the deterministic file name for a validated evidence entry.
func evidenceFile(seq int, digest string) string {
	return fmt.Sprintf("%06d-%s.json", seq, digest[:12])
}

// parseEvidenceSeq reads the numeric sequence prefix from an evidence file name.
func parseEvidenceSeq(name string) (int, error) {
	if !strings.HasSuffix(name, ".json") {
		return 0, fmt.Errorf("unexpected entry %q in evidence store", name)
	}
	prefix, _, ok := strings.Cut(name, "-")
	if !ok || len(prefix) != 6 {
		return 0, fmt.Errorf("invalid evidence file name %q", name)
	}
	seq, err := strconv.Atoi(prefix)
	if err != nil || seq < 1 {
		return 0, fmt.Errorf("invalid evidence sequence in %q", name)
	}
	return seq, nil
}

// VerifyEvidenceChain validates every bundle's contents, single-cluster scope,
// sequential PreviousDigest links, and non-decreasing timestamps.
func VerifyEvidenceChain(chain []*EvidenceBundle) error {
	for i, b := range chain {
		if err := b.Verify(); err != nil {
			return fmt.Errorf("evidence entry %d: %w", i+1, err)
		}
		if i == 0 {
			if b.PreviousDigest != "" {
				return errors.New("evidence entry 1 cannot have a previous digest")
			}
			continue
		}
		prev := chain[i-1]
		if b.Cluster != prev.Cluster {
			return fmt.Errorf("evidence entry %d belongs to another cluster (%q != %q)", i+1, b.Cluster, prev.Cluster)
		}
		if b.PreviousDigest != prev.Digest {
			return fmt.Errorf("evidence entry %d previous digest does not match entry %d", i+1, i)
		}
		if b.At.Before(prev.At) {
			return fmt.Errorf("evidence entry %d timestamp precedes entry %d", i+1, i)
		}
	}
	return nil
}

// readEvidenceFile strictly reads and verifies one regular evidence file through root.
func readEvidenceFile(root *os.Root, name string) (int, *EvidenceBundle, error) {
	seq, err := parseEvidenceSeq(name)
	if err != nil {
		return 0, nil, err
	}
	info, err := root.Lstat(name)
	if err != nil {
		return 0, nil, err
	}
	if !info.Mode().IsRegular() {
		return 0, nil, fmt.Errorf("evidence entry %q is not a regular file", name)
	}
	if info.Size() > maxEvidenceSize {
		return 0, nil, fmt.Errorf("evidence file %q exceeds maximum size", name)
	}
	data, err := root.ReadFile(name)
	if err != nil {
		return 0, nil, err
	}
	bundle := &EvidenceBundle{}
	unknown, err := kjson.UnmarshalStrict(data, bundle)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return 0, nil, fmt.Errorf("evidence file %s is invalid: %w", name, err)
	}
	if err := bundle.Verify(); err != nil {
		return 0, nil, fmt.Errorf("can't use evidence %s: %w", name, err)
	}
	if want := evidenceFile(seq, bundle.Digest); name != want {
		return 0, nil, fmt.Errorf("evidence file name %q does not match expected %q", name, want)
	}
	return seq, bundle, nil
}

// LoadEvidenceChain reads, strictly parses, and verifies the ordered evidence chain in dir.
// An absent directory returns nil, nil.
func LoadEvidenceChain(dir string) ([]*EvidenceBundle, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	type indexedBundle struct {
		seq    int
		bundle *EvidenceBundle
	}
	var items []indexedBundle
	for _, entry := range entries {
		seq, bundle, err := readEvidenceFile(root, entry.Name())
		if err != nil {
			return nil, err
		}
		items = append(items, indexedBundle{seq: seq, bundle: bundle})
	}
	slices.SortFunc(items, func(a, b indexedBundle) int { return a.seq - b.seq })

	chain := make([]*EvidenceBundle, 0, len(items))
	for i, item := range items {
		if item.seq != i+1 {
			return nil, fmt.Errorf("evidence chain gap or duplicate at sequence %d (got %d)", i+1, item.seq)
		}
		chain = append(chain, item.bundle)
	}
	if err := VerifyEvidenceChain(chain); err != nil {
		return nil, err
	}
	return chain, nil
}

// AppendEvidence validates b against the existing chain in dir and writes it exclusively
// without overwriting existing entries or following symlinks.
func AppendEvidence(dir string, b *EvidenceBundle) (*EvidenceEntry, error) {
	if err := b.Verify(); err != nil {
		return nil, err
	}
	existing, err := LoadEvidenceChain(dir)
	if err != nil {
		return nil, err
	}
	if err := VerifyEvidenceChain(append(slices.Clone(existing), b)); err != nil {
		return nil, err
	}
	seq := len(existing) + 1
	name := evidenceFile(seq, b.Digest)
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return nil, err
	}
	data = append(data, '\n')
	if len(data) > maxEvidenceSize {
		return nil, errors.New("evidence bundle exceeds maximum size")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()

	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(name)
		return nil, err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(name)
		return nil, err
	}
	return &EvidenceEntry{
		Seq:            seq,
		At:             b.At,
		Cluster:        b.Cluster,
		PreviousDigest: b.PreviousDigest,
		Digest:         b.Digest,
		File:           name,
	}, nil
}
