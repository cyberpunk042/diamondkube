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
	// ProvenanceFolder holds immutable unified provenance records next to diamondkube.yaml.
	ProvenanceFolder  = "diamondkube-provenance"
	provenanceVersion = 1
	maxProvenanceSize = 1024 * 1024
)

// ProvenanceRecord binds a security intent, compiler capabilities, saved record digest,
// remediation plan, approval actor/digest, mutation journal ref, evidence bundle, and
// assurance tier into one tamper-evident, hash-chained revision record.
type ProvenanceRecord struct {
	Version           int                `json:"version"`
	Seq               int                `json:"seq"`
	At                time.Time          `json:"at"`
	Cluster           string             `json:"cluster"`
	PreviousDigest    string             `json:"previousDigest,omitempty"`
	IntentDigest      string             `json:"intentDigest"`
	CompilerVersion   int                `json:"compilerVersion,omitempty"`
	Capabilities      IntentCapabilities `json:"capabilities,omitempty"`
	RecordDigest      string             `json:"recordDigest,omitempty"`
	PlanDigest        string             `json:"planDigest,omitempty"`
	ApprovalDigest    string             `json:"approvalDigest,omitempty"`
	Approver          string             `json:"approver,omitempty"`
	JournalRef        string             `json:"journalRef,omitempty"`
	EvidenceDigest    string             `json:"evidenceDigest,omitempty"`
	VerificationLevel string             `json:"verificationLevel"`
	Digest            string             `json:"digest"`
}

// ProvenanceNextTo returns the local provenance store directory alongside a saved setup file.
func ProvenanceNextTo(setupPath string) string {
	return filepath.Join(filepath.Dir(setupPath), ProvenanceFolder)
}

// provenanceFile returns the deterministic file name for a validated provenance entry.
func provenanceFile(seq int, digest string) string {
	return fmt.Sprintf("%06d-%s.json", seq, digest[:12])
}

// provenanceHash computes the canonical SHA-256 of p without its Digest field.
func (p *ProvenanceRecord) provenanceHash() (string, error) {
	c := *p
	c.Digest = ""
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum), nil
}

// validateFields verifies required metadata, optional SHA-256 links, and assurance enum.
func (p *ProvenanceRecord) validateFields() error {
	if p == nil {
		return errors.New("provenance record is required")
	}
	if p.Version != provenanceVersion || p.Seq < 1 || p.Cluster == "" || p.At.IsZero() {
		return errors.New("provenance record is missing required version, sequence, cluster or timestamp")
	}
	if !validFingerprint(p.IntentDigest) {
		return errors.New("provenance record requires a valid intent SHA-256 digest")
	}
	for _, link := range []struct{ name, val string }{
		{"previousDigest", p.PreviousDigest},
		{"recordDigest", p.RecordDigest},
		{"planDigest", p.PlanDigest},
		{"approvalDigest", p.ApprovalDigest},
		{"evidenceDigest", p.EvidenceDigest},
	} {
		if link.val != "" && !validFingerprint(link.val) {
			return fmt.Errorf("provenance record has invalid %s", link.name)
		}
	}
	if !slices.Contains([]string{AssuranceUnknown, AssuranceConfigured, AssuranceOperational, AssuranceObserved, AssuranceVerified}, p.VerificationLevel) {
		return fmt.Errorf("invalid verification level %q", p.VerificationLevel)
	}
	return nil
}

// Verify checks structural invariants and confirms Digest matches canonical contents.
func (p *ProvenanceRecord) Verify() error {
	if err := p.validateFields(); err != nil {
		return err
	}
	want, err := p.provenanceHash()
	if err != nil {
		return err
	}
	if p.Digest != want {
		return errors.New("provenance digest does not match its contents")
	}
	return nil
}

// SealProvenance validates p, normalizes At to UTC, and computes Digest.
func SealProvenance(p ProvenanceRecord) (*ProvenanceRecord, error) {
	p.Version = provenanceVersion
	if p.At.IsZero() {
		p.At = time.Now().UTC()
	} else {
		p.At = p.At.UTC()
	}
	if err := p.validateFields(); err != nil {
		return nil, err
	}
	digest, err := p.provenanceHash()
	if err != nil {
		return nil, err
	}
	p.Digest = digest
	return &p, nil
}

// ProvenanceFromExecution builds an unsealed ProvenanceRecord from compilation, approval,
// and ExecuteApprovedPlan outputs. Call AppendProvenance to assign sequence, link, and seal.
func ProvenanceFromExecution(intentDigest string, compiled *CompiledIntent, approval *PlanApproval, res *ExecuteResult) (ProvenanceRecord, error) {
	if res == nil || res.Evidence == nil {
		return ProvenanceRecord{}, errors.New("provenance requires an ExecuteResult with sealed evidence")
	}
	p := ProvenanceRecord{
		At:                res.Evidence.At,
		Cluster:           res.Evidence.Cluster,
		IntentDigest:      intentDigest,
		PlanDigest:        res.Evidence.PlanDigest,
		ApprovalDigest:    res.Evidence.ApprovalDigest,
		JournalRef:        res.Evidence.JournalRef,
		EvidenceDigest:    res.Evidence.Digest,
		VerificationLevel: res.Evidence.VerificationLevel,
	}
	if compiled != nil {
		p.CompilerVersion = compiled.CompilerVersion
		p.Capabilities = compiled.Capabilities
	}
	if approval != nil {
		p.Approver = approval.Approver
	}
	return p, nil
}

// VerifyProvenanceChain verifies per-record digests, contiguous sequence numbers,
// single-cluster scope, PreviousDigest links, and non-decreasing timestamps.
func VerifyProvenanceChain(chain []*ProvenanceRecord) error {
	for i, p := range chain {
		if err := p.Verify(); err != nil {
			return fmt.Errorf("provenance entry %d: %w", i+1, err)
		}
		if p.Seq != i+1 {
			return fmt.Errorf("provenance sequence gap or duplicate at %d (got %d)", i+1, p.Seq)
		}
		if i == 0 {
			if p.PreviousDigest != "" {
				return errors.New("provenance entry 1 cannot have a previous digest")
			}
			continue
		}
		prev := chain[i-1]
		if p.Cluster != prev.Cluster {
			return fmt.Errorf("provenance entry %d belongs to another cluster (%q != %q)", i+1, p.Cluster, prev.Cluster)
		}
		if p.PreviousDigest != prev.Digest {
			return fmt.Errorf("provenance entry %d previous digest does not match entry %d", i+1, i)
		}
		if p.At.Before(prev.At) {
			return fmt.Errorf("provenance entry %d timestamp precedes entry %d", i+1, i)
		}
	}
	return nil
}

// LoadProvenanceChain strictly reads and validates the ordered provenance chain in dir.
// An absent directory returns nil, nil.
func LoadProvenanceChain(dir string) ([]*ProvenanceRecord, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var chain []*ProvenanceRecord
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") {
			return nil, fmt.Errorf("unexpected entry %q in provenance store", name)
		}
		prefix, _, ok := strings.Cut(name, "-")
		if !ok || len(prefix) != 6 {
			return nil, fmt.Errorf("invalid provenance file name %q", name)
		}
		seq, err := strconv.Atoi(prefix)
		if err != nil || seq < 1 {
			return nil, fmt.Errorf("invalid provenance sequence in %q", name)
		}
		data, err := readBoundedFile("provenance", filepath.Join(dir, name), maxProvenanceSize)
		if err != nil {
			return nil, err
		}
		rec := &ProvenanceRecord{}
		unknown, err := kjson.UnmarshalStrict(data, rec)
		if err := errors.Join(append(unknown, err)...); err != nil {
			return nil, fmt.Errorf("provenance file %s is invalid: %w", name, err)
		}
		if err := rec.Verify(); err != nil {
			return nil, fmt.Errorf("can't use provenance %s: %w", name, err)
		}
		if want := provenanceFile(seq, rec.Digest); name != want || rec.Seq != seq {
			return nil, fmt.Errorf("provenance file name %q does not match expected %q", name, want)
		}
		chain = append(chain, rec)
	}
	slices.SortFunc(chain, func(a, b *ProvenanceRecord) int { return a.Seq - b.Seq })
	if err := VerifyProvenanceChain(chain); err != nil {
		return nil, err
	}
	return chain, nil
}

// AppendProvenance links p to the existing chain in dir, seals it, and writes it exclusively (0600).
func AppendProvenance(dir string, p ProvenanceRecord) (*ProvenanceRecord, error) {
	existing, err := LoadProvenanceChain(dir)
	if err != nil {
		return nil, err
	}
	p.Seq = len(existing) + 1
	p.PreviousDigest = ""
	if len(existing) > 0 {
		last := existing[len(existing)-1]
		if p.Cluster != last.Cluster {
			return nil, fmt.Errorf("provenance store belongs to another cluster (%q != %q)", p.Cluster, last.Cluster)
		}
		p.PreviousDigest = last.Digest
	}
	sealed, err := SealProvenance(p)
	if err != nil {
		return nil, err
	}
	if err := VerifyProvenanceChain(append(slices.Clone(existing), sealed)); err != nil {
		return nil, err
	}
	if err := writeExclusiveJSON(filepath.Join(dir, provenanceFile(sealed.Seq, sealed.Digest)), sealed, maxProvenanceSize); err != nil {
		return nil, err
	}
	return sealed, nil
}
