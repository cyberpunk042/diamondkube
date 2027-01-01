package guard

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

const (
	// RevisionsFolder holds immutable saved setup revisions next to diamondkube.yaml.
	RevisionsFolder = "diamondkube-revisions"
	revisionVersion = 1
	maxRevisionNote = 256
	maxRevisionSize = 8 * 1024 * 1024
)

// Revision stores one immutable snapshot of a saved Record, linked to its predecessor by digest.
type Revision struct {
	Version      int       `json:"version"`
	Seq          int       `json:"seq"`
	At           time.Time `json:"at"`
	Cluster      string    `json:"cluster"`
	ParentDigest string    `json:"parentDigest,omitempty"`
	Digest       string    `json:"digest"`
	Note         string    `json:"note,omitempty"`
	Record       *Record   `json:"record"`
}

// RevisionSummary describes a validated revision without returning the full policy payload.
type RevisionSummary struct {
	Seq          int       `json:"seq"`
	At           time.Time `json:"at"`
	Cluster      string    `json:"cluster"`
	ParentDigest string    `json:"parentDigest,omitempty"`
	Digest       string    `json:"digest"`
	Note         string    `json:"note,omitempty"`
	Policies     int       `json:"policies"`
	File         string    `json:"file"`
}

// RevisionsNextTo returns the revision store directory alongside a saved setup file.
func RevisionsNextTo(setupPath string) string {
	return filepath.Join(filepath.Dir(setupPath), RevisionsFolder)
}

// revisionFile returns the deterministic file name for a validated revision.
func revisionFile(seq int, digest string) string {
	return fmt.Sprintf("%06d-%s.yaml", seq, digest[:12])
}

// recordDigest validates a Record and returns the hex SHA-256 of its canonical JSON encoding.
func recordDigest(r *Record) (string, error) {
	if r == nil {
		return "", errors.New("revision requires a saved setup")
	}
	raw, err := r.Bytes()
	if err != nil {
		return "", err
	}
	clean, err := ParseRecord(raw)
	if err != nil {
		return "", fmt.Errorf("invalid revision record: %w", err)
	}
	canonical, err := json.Marshal(clean)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical)
	return fmt.Sprintf("%x", sum), nil
}

// cleanRevisionNote normalizes an optional operator note and rejects control characters.
func cleanRevisionNote(note string) (string, error) {
	note = strings.TrimSpace(note)
	if utf8.RuneCountInString(note) > maxRevisionNote {
		return "", fmt.Errorf("revision note must be at most %d characters", maxRevisionNote)
	}
	for _, r := range note {
		if r < 0x20 || r == 0x7f {
			return "", errors.New("revision note cannot contain control characters")
		}
	}
	return note, nil
}

// parseRevision strictly decodes one revision file and verifies its embedded Record digest.
func parseRevision(b []byte, expectedFile string) (*Revision, error) {
	if len(b) > maxRevisionSize {
		return nil, errors.New("revision file exceeds maximum size")
	}
	j, err := yaml.YAMLToJSONStrict(b)
	if err != nil {
		return nil, fmt.Errorf("revision is not valid YAML: %w", err)
	}
	rev := &Revision{}
	unknown, err := kjson.UnmarshalStrict(j, rev)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return nil, fmt.Errorf("revision is invalid: %w", err)
	}
	if rev.Version != revisionVersion || rev.Seq < 1 || rev.At.IsZero() || rev.Cluster == "" || rev.Record == nil {
		return nil, errors.New("revision is missing required metadata")
	}
	if rev.Record.Cluster != rev.Cluster {
		return nil, errors.New("revision cluster does not match embedded record")
	}
	if _, err := cleanRevisionNote(rev.Note); err != nil {
		return nil, err
	}
	digest, err := recordDigest(rev.Record)
	if err != nil {
		return nil, err
	}
	if rev.Digest != digest {
		return nil, errors.New("revision digest does not match embedded record")
	}
	if want := revisionFile(rev.Seq, rev.Digest); expectedFile != "" && expectedFile != want {
		return nil, fmt.Errorf("revision file name %q does not match expected %q", expectedFile, want)
	}
	return rev, nil
}

// readRevisionFile reads a single regular file through root, refusing symlinks and oversized files.
func readRevisionFile(root *os.Root, name string) (*Revision, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("revision entry %q is not a regular file", name)
	}
	if info.Size() > maxRevisionSize {
		return nil, fmt.Errorf("revision %q exceeds maximum size", name)
	}
	b, err := root.ReadFile(name)
	if err != nil {
		return nil, err
	}
	rev, err := parseRevision(b, name)
	if err != nil {
		return nil, fmt.Errorf("can't use revision %s: %w", name, err)
	}
	return rev, nil
}

// listValidatedRevisions reads and validates the entire ordered revision chain in dir.
func listValidatedRevisions(dir string) ([]RevisionSummary, error) {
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
	var out []RevisionSummary
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".yaml") {
			return nil, fmt.Errorf("unexpected entry %q in revision store", name)
		}
		rev, err := readRevisionFile(root, name)
		if err != nil {
			return nil, err
		}
		out = append(out, RevisionSummary{
			Seq:          rev.Seq,
			At:           rev.At,
			Cluster:      rev.Cluster,
			ParentDigest: rev.ParentDigest,
			Digest:       rev.Digest,
			Note:         rev.Note,
			Policies:     len(rev.Record.Policies),
			File:         name,
		})
	}
	slices.SortFunc(out, func(a, b RevisionSummary) int { return a.Seq - b.Seq })
	for i, s := range out {
		if i == 0 {
			if s.Seq != 1 || s.ParentDigest != "" {
				return nil, fmt.Errorf("revision chain must start at sequence 1 without a parent (got %d)", s.Seq)
			}
			continue
		}
		prev := out[i-1]
		if s.Cluster != prev.Cluster {
			return nil, fmt.Errorf("revision %d belongs to another cluster", s.Seq)
		}
		if s.Seq != prev.Seq+1 {
			return nil, fmt.Errorf("revision chain gap or duplicate between %d and %d", prev.Seq, s.Seq)
		}
		if s.ParentDigest != prev.Digest {
			return nil, fmt.Errorf("revision %d parent digest does not match revision %d", s.Seq, prev.Seq)
		}
	}
	return out, nil
}

// ListRevisions validates the store and returns summaries newest first.
// An absent store returns nil, nil.
func ListRevisions(dir string) ([]RevisionSummary, error) {
	asc, err := listValidatedRevisions(dir)
	if err != nil || len(asc) == 0 {
		return asc, err
	}
	slices.Reverse(asc)
	return asc, nil
}

// LoadRevision validates the store chain and returns the full Revision for seq.
func LoadRevision(dir string, seq int) (*Revision, error) {
	if seq < 1 {
		return nil, errors.New("revision sequence must be positive")
	}
	asc, err := listValidatedRevisions(dir)
	if err != nil {
		return nil, err
	}
	for _, s := range asc {
		if s.Seq != seq {
			continue
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		return readRevisionFile(root, s.File)
	}
	return nil, fmt.Errorf("revision %d not found in %s: %w", seq, dir, fs.ErrNotExist)
}

// SaveRevision appends an immutable validated Revision to dir, never overwriting an existing file
// or mixing records from different clusters.
func SaveRevision(dir string, r *Record, note string) (*RevisionSummary, error) {
	cleanNote, err := cleanRevisionNote(note)
	if err != nil {
		return nil, err
	}
	digest, err := recordDigest(r)
	if err != nil {
		return nil, err
	}
	raw, err := r.Bytes()
	if err != nil {
		return nil, err
	}
	cleanRecord, err := ParseRecord(raw)
	if err != nil {
		return nil, err
	}
	existing, err := listValidatedRevisions(dir)
	if err != nil {
		return nil, err
	}
	seq := 1
	parent := ""
	if len(existing) > 0 {
		last := existing[len(existing)-1]
		if last.Cluster != cleanRecord.Cluster {
			return nil, fmt.Errorf("revision store %s belongs to another cluster", dir)
		}
		seq, parent = last.Seq+1, last.Digest
	}
	rev := &Revision{
		Version:      revisionVersion,
		Seq:          seq,
		At:           time.Now().UTC(),
		Cluster:      cleanRecord.Cluster,
		ParentDigest: parent,
		Digest:       digest,
		Note:         cleanNote,
		Record:       cleanRecord,
	}
	name := revisionFile(rev.Seq, rev.Digest)
	b, err := yaml.Marshal(rev)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	target := filepath.Join(dir, name)
	if _, err := os.Lstat(target); err == nil {
		return nil, fmt.Errorf("revision %s already exists", name)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	tmp, err := os.CreateTemp(dir, ".revision-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return nil, err
	}
	if err = errors.Join(tmp.Chmod(0o600), tmp.Close()); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp.Name(), target); err != nil {
		return nil, err
	}
	return &RevisionSummary{
		Seq:          rev.Seq,
		At:           rev.At,
		Cluster:      rev.Cluster,
		ParentDigest: rev.ParentDigest,
		Digest:       rev.Digest,
		Note:         rev.Note,
		Policies:     len(rev.Record.Policies),
		File:         name,
	}, nil
}

// RevisionDiff describes the answer and policy differences between two validated revisions.
type RevisionDiff struct {
	From      int          `json:"from"`
	To        int          `json:"to"`
	Answers   []Difference `json:"answers"`
	Added     []string     `json:"added"`
	Removed   []string     `json:"removed"`
	Changed   []string     `json:"changed"`
	Unchanged int          `json:"unchanged"`
}

// Empty reports whether both revisions have identical answers and policy contents.
func (d *RevisionDiff) Empty() bool {
	return len(d.Answers) == 0 && len(d.Added) == 0 && len(d.Removed) == 0 && len(d.Changed) == 0
}

// Text formats the revision diff for terminal output.
func (d *RevisionDiff) Text() string {
	if d.Empty() {
		return fmt.Sprintf("Revisions %d and %d are identical.\n", d.From, d.To)
	}
	var b strings.Builder
	if len(d.Answers) > 0 {
		b.WriteString(CompareText(fmt.Sprintf("revision %d", d.From), fmt.Sprintf("revision %d", d.To), d.Answers))
		b.WriteByte('\n')
	}
	for _, group := range []struct {
		label string
		items []string
	}{
		{"Added", d.Added},
		{"Removed", d.Removed},
		{"Changed", d.Changed},
	} {
		for _, item := range group.items {
			fmt.Fprintf(&b, "%-8s %s\n", group.label, item)
		}
	}
	fmt.Fprintf(&b, "\n%d unchanged.\n", d.Unchanged)
	return b.String()
}

// DiffRevisions compares answers and policy fingerprints between two validated revisions
// from the same cluster.
func DiffRevisions(a, b *Revision) (*RevisionDiff, error) {
	if a == nil || b == nil || a.Record == nil || b.Record == nil {
		return nil, errors.New("diff requires two valid revisions")
	}
	if a.Cluster != b.Cluster {
		return nil, fmt.Errorf("cannot diff revisions from different clusters (%s vs %s)", a.Cluster, b.Cluster)
	}
	fingerprints := func(r *Record) (map[string]string, error) {
		out := make(map[string]string, len(r.Policies))
		for _, o := range r.policies() {
			digest, err := policyContentDigest(o)
			if err != nil {
				return nil, err
			}
			out[key(o)] = digest
		}
		return out, nil
	}
	left, err := fingerprints(a.Record)
	if err != nil {
		return nil, err
	}
	right, err := fingerprints(b.Record)
	if err != nil {
		return nil, err
	}
	diff := &RevisionDiff{
		From:    a.Seq,
		To:      b.Seq,
		Answers: Compare(a.Record, b.Record),
		Added:   []string{},
		Removed: []string{},
		Changed: []string{},
	}
	for k, rf := range right {
		lf, ok := left[k]
		switch {
		case !ok:
			diff.Added = append(diff.Added, k)
		case lf != rf:
			diff.Changed = append(diff.Changed, k)
		default:
			diff.Unchanged++
		}
	}
	for k := range left {
		if _, ok := right[k]; !ok {
			diff.Removed = append(diff.Removed, k)
		}
	}
	slices.Sort(diff.Added)
	slices.Sort(diff.Removed)
	slices.Sort(diff.Changed)
	return diff, nil
}

// RestoreRevision loads and validates a saved revision, verifies it belongs to this cluster,
// and restores its policies through the protected mutation lifecycle.
func (c *Cluster) RestoreRevision(ctx context.Context, dir string, seq int) (*Revision, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rev, err := LoadRevision(dir, seq)
	if err != nil {
		return nil, err
	}
	same, err := c.Is(ctx, rev.Record)
	if err != nil {
		return nil, err
	}
	if !same {
		return nil, errors.New("revision belongs to another cluster")
	}
	if err := c.Restore(ctx, Snapshot(rev.Record.policies())); err != nil {
		return nil, err
	}
	return rev, nil
}
