package guard

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"time"

	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

const (
	evidenceAnchorVersion = 1
	maxAnchorSize         = 64 * 1024
)

// EvidenceAnchor signs the cluster, length, head digest, and timestamp of a validated
// EvidenceBundle chain with Ed25519 so truncating or rebuilding an entire chain is detectable.
type EvidenceAnchor struct {
	Version    int       `json:"version"`
	Cluster    string    `json:"cluster"`
	Count      int       `json:"count"`
	HeadDigest string    `json:"headDigest"`
	AnchoredAt time.Time `json:"anchoredAt"`
	SignerKey  string    `json:"signerKey"`
	Signature  string    `json:"signature"`
}

// anchorPayload returns the canonical byte sequence signed for an EvidenceAnchor.
func (a *EvidenceAnchor) anchorPayload() []byte {
	return []byte(a.Cluster + "\x00" + strconv.Itoa(a.Count) + "\x00" + a.HeadDigest + "\x00" + a.AnchoredAt.UTC().Format(time.RFC3339Nano))
}

// validateFields checks structural invariants on an EvidenceAnchor before signature checks.
func (a *EvidenceAnchor) validateFields() error {
	if a == nil {
		return errors.New("evidence anchor is required")
	}
	if a.Version != evidenceAnchorVersion || a.Cluster == "" || a.Count < 1 || a.AnchoredAt.IsZero() {
		return errors.New("evidence anchor is missing required version, cluster, count or timestamp")
	}
	if !validFingerprint(a.HeadDigest) {
		return errors.New("evidence anchor requires a valid head SHA-256 digest")
	}
	return nil
}

// AnchorEvidenceChain validates chain and produces an Ed25519-signed EvidenceAnchor over its head.
func AnchorEvidenceChain(chain []*EvidenceBundle, priv ed25519.PrivateKey, now time.Time) (*EvidenceAnchor, error) {
	if len(chain) == 0 {
		return nil, errors.New("evidence anchor requires at least one bundle")
	}
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("evidence anchoring requires a valid Ed25519 private key")
	}
	if err := VerifyEvidenceChain(chain); err != nil {
		return nil, err
	}
	last := chain[len(chain)-1]
	at := now.UTC()
	if at.IsZero() {
		at = time.Now().UTC()
	}
	a := &EvidenceAnchor{
		Version:    evidenceAnchorVersion,
		Cluster:    last.Cluster,
		Count:      len(chain),
		HeadDigest: last.Digest,
		AnchoredAt: at,
		SignerKey:  base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey)),
	}
	a.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, a.anchorPayload()))
	return a, nil
}

// VerifyChain validates the anchor signature against trusted, verifies chain continuity,
// and confirms the anchor's cluster, length, and head digest match chain.
func (a *EvidenceAnchor) VerifyChain(chain []*EvidenceBundle, trusted []ed25519.PublicKey) error {
	if err := a.validateFields(); err != nil {
		return err
	}
	if err := matchTrustedEd25519("evidence anchor", a.SignerKey, a.Signature, a.anchorPayload(), trusted); err != nil {
		return err
	}
	if len(chain) == 0 {
		return errors.New("evidence chain is empty")
	}
	if err := VerifyEvidenceChain(chain); err != nil {
		return err
	}
	last := chain[len(chain)-1]
	if last.Cluster != a.Cluster {
		return fmt.Errorf("evidence anchor cluster mismatch (%q != %q)", last.Cluster, a.Cluster)
	}
	if len(chain) != a.Count {
		return fmt.Errorf("evidence anchor count mismatch (got %d, anchored %d)", len(chain), a.Count)
	}
	if last.Digest != a.HeadDigest {
		return errors.New("evidence anchor head digest does not match chain")
	}
	return nil
}

// ParseEvidenceAnchor strictly decodes a YAML or JSON EvidenceAnchor file.
func ParseEvidenceAnchor(b []byte) (*EvidenceAnchor, error) {
	if len(b) > maxAnchorSize {
		return nil, errors.New("evidence anchor file exceeds maximum size")
	}
	j, err := yaml.YAMLToJSONStrict(b)
	if err != nil {
		return nil, fmt.Errorf("evidence anchor is not valid YAML: %w", err)
	}
	a := &EvidenceAnchor{}
	unknown, err := kjson.UnmarshalStrict(j, a)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return nil, fmt.Errorf("evidence anchor is invalid: %w", err)
	}
	if err := a.validateFields(); err != nil {
		return nil, err
	}
	return a, nil
}

// SaveEvidenceAnchor writes a validated anchor exclusively (0600) without overwriting.
func SaveEvidenceAnchor(path string, a *EvidenceAnchor) error {
	if err := a.validateFields(); err != nil {
		return err
	}
	if a.SignerKey == "" || a.Signature == "" {
		return errors.New("evidence anchor must be signed before saving")
	}
	return writeExclusiveJSON(path, a, maxAnchorSize)
}

// LoadEvidenceAnchor reads a regular bounded anchor file through os.Root and parses it strictly.
func LoadEvidenceAnchor(path string) (*EvidenceAnchor, error) {
	b, err := readBoundedFile("evidence anchor", path, maxAnchorSize)
	if err != nil {
		return nil, err
	}
	return ParseEvidenceAnchor(b)
}
