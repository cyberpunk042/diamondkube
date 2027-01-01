package guard

import (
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
