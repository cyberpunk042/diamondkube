package guard

import (
	"crypto/sha256"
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
	// IntentRevisionsFolder holds immutable unified ControlRevision records next to diamondkube.yaml.
	IntentRevisionsFolder  = "diamondkube-intent-revisions"
	controlRevisionVersion = 1
	maxControlRevisionSize = 2 * 1024 * 1024
)

// ControlRevision binds a declarative SecurityIntent, compiler capabilities, generated plan
// digest, quorum/single approval provenance, mutation journal reference, evidence bundle digest,
// and earned effective assurance level into one immutable, hash-chained revision record.
type ControlRevision struct {
	Version           int                `json:"version"`
	Seq               int                `json:"seq"`
	At                time.Time          `json:"at"`
	Cluster           string             `json:"cluster"`
	ParentDigest      string             `json:"parentDigest,omitempty"`
	IntentDigest      string             `json:"intentDigest"`
	Intent            *SecurityIntent    `json:"intent,omitempty"`
	CompilerVersion   int                `json:"compilerVersion,omitempty"`
	Capabilities      IntentCapabilities `json:"capabilities,omitempty"`
	Gaps              []IntentGap        `json:"gaps,omitempty"`
	PlanDigest        string             `json:"planDigest,omitempty"`
	ApprovalDigests   []string           `json:"approvalDigests,omitempty"`
	Approvers         []string           `json:"approvers,omitempty"`
	JournalRef        string             `json:"journalRef,omitempty"`
	EvidenceDigest    string             `json:"evidenceDigest,omitempty"`
	VerificationLevel string             `json:"verificationLevel"`
	Digest            string             `json:"digest"`
}

// ControlRevisionDiff summarizes deterministic changes between two ControlRevisions.
type ControlRevisionDiff struct {
	FromSeq           int      `json:"fromSeq"`
	ToSeq             int      `json:"toSeq"`
	IntentChanged     bool     `json:"intentChanged"`
	PlanChanged       bool     `json:"planChanged"`
	AssuranceChanged  bool     `json:"assuranceChanged"`
	GapsChanged       bool     `json:"gapsChanged"`
	ApproversChanged  bool     `json:"approversChanged"`
	CapabilitiesDelta []string `json:"capabilitiesDelta,omitempty"`
}

// IntentRevisionsNextTo returns the unified ControlRevision store directory alongside setupPath.
func IntentRevisionsNextTo(setupPath string) string {
	return filepath.Join(filepath.Dir(setupPath), IntentRevisionsFolder)
}

// controlRevisionFile returns the deterministic filename for one validated ControlRevision.
func controlRevisionFile(seq int, digest string) string {
	return fmt.Sprintf("%06d-%s.json", seq, digest[:12])
}

// controlRevisionHash computes the canonical SHA-256 of r without its Digest field.
func (r *ControlRevision) controlRevisionHash() (string, error) {
	c := *r
	c.Digest = ""
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum), nil
}

// Verify checks required fields, optional digest links, embedded intent integrity, and Digest.
func (r *ControlRevision) Verify() error {
	if r == nil {
		return errors.New("control revision is required")
	}
	if r.Version != controlRevisionVersion || r.Seq < 1 || r.At.IsZero() || r.Cluster == "" {
		return errors.New("control revision is missing required version, seq, timestamp or cluster")
	}
	if !validFingerprint(r.IntentDigest) {
		return errors.New("control revision requires a valid intentDigest")
	}
	for _, link := range []struct{ name, val string }{
		{"parentDigest", r.ParentDigest},
		{"planDigest", r.PlanDigest},
		{"evidenceDigest", r.EvidenceDigest},
	} {
		if link.val != "" && !validFingerprint(link.val) {
			return fmt.Errorf("control revision %s must be a valid SHA-256 digest", link.name)
		}
	}
	for _, ad := range r.ApprovalDigests {
		if !validFingerprint(ad) {
			return errors.New("control revision approvalDigests must contain valid SHA-256 digests")
		}
	}
	if r.Intent != nil {
		d, err := r.Intent.Digest()
		if err != nil {
			return fmt.Errorf("control revision embedded intent invalid: %w", err)
		}
		if d != r.IntentDigest {
			return errors.New("control revision embedded intent digest does not match intentDigest")
		}
	}
	want, err := r.controlRevisionHash()
	if err != nil {
		return err
	}
	if r.Digest != want {
		return errors.New("control revision digest does not match its contents")
	}
	return nil
}

// SealControlRevision validates, normalizes timestamps/slices, and seals a ControlRevision digest.
func SealControlRevision(r ControlRevision) (*ControlRevision, error) {
	r.Version = controlRevisionVersion
	r.At = r.At.UTC()
	if r.VerificationLevel == "" {
		r.VerificationLevel = AssuranceUnknown
	}
	r.Approvers = slices.Clone(r.Approvers)
	slices.Sort(r.Approvers)
	r.ApprovalDigests = slices.Clone(r.ApprovalDigests)
	slices.Sort(r.ApprovalDigests)
	d, err := r.controlRevisionHash()
	if err != nil {
		return nil, err
	}
	r.Digest = d
	if err := r.Verify(); err != nil {
		return nil, err
	}
	return &r, nil
}

// VerifyControlRevisionChain validates every revision's integrity, single-cluster scope,
// contiguous sequence numbers, ParentDigest links, and non-decreasing timestamps.
func VerifyControlRevisionChain(chain []*ControlRevision) error {
	for i, r := range chain {
		if err := r.Verify(); err != nil {
			return fmt.Errorf("control revision %d: %w", i+1, err)
		}
		if r.Seq != i+1 {
			return fmt.Errorf("control revision sequence gap at index %d (got %d, want %d)", i, r.Seq, i+1)
		}
		if i == 0 {
			if r.ParentDigest != "" {
				return errors.New("control revision 1 cannot have a parentDigest")
			}
			continue
		}
		prev := chain[i-1]
		if r.Cluster != prev.Cluster {
			return fmt.Errorf("control revision %d belongs to another cluster (%q != %q)", r.Seq, r.Cluster, prev.Cluster)
		}
		if r.ParentDigest != prev.Digest {
			return fmt.Errorf("control revision %d parentDigest does not match revision %d", r.Seq, prev.Seq)
		}
		if r.At.Before(prev.At) {
			return fmt.Errorf("control revision %d timestamp precedes revision %d", r.Seq, prev.Seq)
		}
	}
	return nil
}

// LoadControlRevisionChain strictly reads and verifies every ControlRevision in dir via os.OpenRoot.
func LoadControlRevisionChain(dir string) ([]*ControlRevision, error) {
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

	type parsed struct {
		seq int
		rev *ControlRevision
	}
	var items []parsed
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".json") {
			return nil, fmt.Errorf("unexpected entry %q in intent-revisions store", name)
		}
		prefix, _, ok := strings.Cut(name, "-")
		if !ok || len(prefix) != 6 {
			return nil, fmt.Errorf("invalid intent revision file name %q", name)
		}
		seq, err := strconv.Atoi(prefix)
		if err != nil || seq < 1 {
			return nil, fmt.Errorf("invalid intent revision sequence in %q", name)
		}
		info, err := root.Lstat(name)
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("intent revision entry %q is not a regular file", name)
		}
		if info.Size() > maxControlRevisionSize {
			return nil, fmt.Errorf("intent revision file %q exceeds maximum size", name)
		}
		data, err := root.ReadFile(name)
		if err != nil {
			return nil, err
		}
		rev := &ControlRevision{}
		unknown, err := kjson.UnmarshalStrict(data, rev)
		if err := errors.Join(append(unknown, err)...); err != nil {
			return nil, fmt.Errorf("intent revision file %s is invalid: %w", name, err)
		}
		if err := rev.Verify(); err != nil {
			return nil, fmt.Errorf("intent revision file %s: %w", name, err)
		}
		if rev.Seq != seq || name != controlRevisionFile(rev.Seq, rev.Digest) {
			return nil, fmt.Errorf("intent revision file %s does not match its sequence/digest", name)
		}
		items = append(items, parsed{seq: seq, rev: rev})
	}
	slices.SortFunc(items, func(a, b parsed) int { return a.seq - b.seq })
	chain := make([]*ControlRevision, len(items))
	for i, it := range items {
		chain[i] = it.rev
	}
	if err := VerifyControlRevisionChain(chain); err != nil {
		return nil, err
	}
	return chain, nil
}

// AppendControlRevision verifies the existing chain in dir, assigns Seq and ParentDigest,
// seals r, and writes it exclusively (0600) through os.OpenRoot without overwriting.
func AppendControlRevision(dir string, r ControlRevision) (*ControlRevision, error) {
	chain, err := LoadControlRevisionChain(dir)
	if err != nil {
		return nil, err
	}
	r.Seq = len(chain) + 1
	r.ParentDigest = ""
	if len(chain) > 0 {
		last := chain[len(chain)-1]
		if r.Cluster != last.Cluster {
			return nil, fmt.Errorf("control revision belongs to another cluster (%q != %q)", r.Cluster, last.Cluster)
		}
		if r.At.Before(last.At) {
			return nil, errors.New("control revision timestamp precedes latest stored revision")
		}
		r.ParentDigest = last.Digest
	}
	sealed, err := SealControlRevision(r)
	if err != nil {
		return nil, err
	}
	path := filepath.Join(dir, controlRevisionFile(sealed.Seq, sealed.Digest))
	if err := writeExclusiveJSON(path, sealed, maxControlRevisionSize); err != nil {
		return nil, err
	}
	return sealed, nil
}

// DiffControlRevisions compares two verified ControlRevisions deterministically.
func DiffControlRevisions(a, b *ControlRevision) (*ControlRevisionDiff, error) {
	if err := a.Verify(); err != nil {
		return nil, fmt.Errorf("from revision: %w", err)
	}
	if err := b.Verify(); err != nil {
		return nil, fmt.Errorf("to revision: %w", err)
	}
	d := &ControlRevisionDiff{
		FromSeq:          a.Seq,
		ToSeq:            b.Seq,
		IntentChanged:    a.IntentDigest != b.IntentDigest,
		PlanChanged:      a.PlanDigest != b.PlanDigest,
		AssuranceChanged: a.VerificationLevel != b.VerificationLevel,
		GapsChanged:      len(a.Gaps) != len(b.Gaps),
		ApproversChanged: !slices.Equal(a.Approvers, b.Approvers),
	}
	if !d.GapsChanged {
		for i := range a.Gaps {
			if a.Gaps[i] != b.Gaps[i] {
				d.GapsChanged = true
				break
			}
		}
	}
	for _, field := range []struct{ name, av, bv string }{
		{"network", a.Capabilities.Network, b.Capabilities.Network},
		{"mesh", a.Capabilities.Mesh, b.Capabilities.Mesh},
		{"runtime", a.Capabilities.Runtime, b.Capabilities.Runtime},
		{"scanner", a.Capabilities.Scanner, b.Capabilities.Scanner},
	} {
		if field.av != field.bv {
			d.CapabilitiesDelta = append(d.CapabilitiesDelta, fmt.Sprintf("%s:%s->%s", field.name, field.av, field.bv))
		}
	}
	return d, nil
}
