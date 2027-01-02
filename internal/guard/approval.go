package guard

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
	approvalVersion = 1
	maxApprovalTTL  = 7 * 24 * time.Hour
	maxApprovalText = 256
	maxApprovalSize = 64 * 1024
)

// PlanApproval is an immutable, digest-bound authorization for one exact RemediationPlan.
// Optional SignerKey and Signature hold a base64 Ed25519 public key and signature over Digest.
type PlanApproval struct {
	Version    int       `json:"version"`
	PlanDigest string    `json:"planDigest"`
	Cluster    string    `json:"cluster"`
	Namespaces []string  `json:"namespaces,omitempty"` // empty means cluster-wide scope
	Approver   string    `json:"approver"`
	Elevated   bool      `json:"elevated,omitempty"`
	ApprovedAt time.Time `json:"approvedAt"`
	ExpiresAt  time.Time `json:"expiresAt"`
	Reason     string    `json:"reason,omitempty"`
	Digest     string    `json:"digest"`
	SignerKey  string    `json:"signerKey,omitempty"`
	Signature  string    `json:"signature,omitempty"`
}

// AuthorizationPolicy configures optional allowlists, separation-of-duties, quorum,
// managed exception enforcement, and Ed25519 signature checks.
type AuthorizationPolicy struct {
	AuthorizedApprovers    []string             `json:"authorizedApprovers,omitempty"`
	Executor               string               `json:"executor,omitempty"`
	RequireSeparation      bool                 `json:"requireSeparation,omitempty"`
	RequireSignature       bool                 `json:"requireSignature,omitempty"`
	MinApprovers           int                  `json:"minApprovers,omitempty"`
	Exceptions             []*SecurityException `json:"exceptions,omitempty"`
	RequireValidExceptions bool                 `json:"requireValidExceptions,omitempty"`
	TrustedApprovers       []ed25519.PublicKey  `json:"-"`
}

// AuthorizationResult records the deterministic allow/deny outcome for executing a RemediationPlan.
type AuthorizationResult struct {
	Allowed         bool                  `json:"allowed"`
	Decision        string                `json:"decision"`
	PlanDigest      string                `json:"planDigest"`
	ApprovalDigest  string                `json:"approvalDigest,omitempty"`
	ApprovalDigests []string              `json:"approvalDigests,omitempty"`
	Approvers       []string              `json:"approvers,omitempty"`
	Exceptions      []ExceptionEvaluation `json:"exceptions,omitempty"`
	Reason          string                `json:"reason"`
}

// cleanApprovalText trims a short single-line metadata string and rejects control characters.
func cleanApprovalText(field, s string, required bool) (string, error) {
	s = strings.TrimSpace(s)
	if required && s == "" {
		return "", fmt.Errorf("%s is required", field)
	}
	if utf8.RuneCountInString(s) > maxApprovalText {
		return "", fmt.Errorf("%s must be at most %d characters", field, maxApprovalText)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("%s cannot contain control characters", field)
		}
	}
	return s, nil
}

// approvalDigest hashes the canonical approval fields without Digest or detached signature metadata.
func (a *PlanApproval) approvalDigest() (string, error) {
	copy := *a
	copy.Digest, copy.SignerKey, copy.Signature = "", "", ""
	b, err := json.Marshal(copy)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum), nil
}

// Sign attaches an Ed25519 signature over the approval's canonical Digest.
func (a *PlanApproval) Sign(priv ed25519.PrivateKey) error {
	if err := a.Verify(); err != nil {
		return err
	}
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("approval signing requires a valid Ed25519 private key")
	}
	pub := priv.Public().(ed25519.PublicKey)
	a.SignerKey = base64.StdEncoding.EncodeToString(pub)
	a.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(a.Digest)))
	return nil
}

// matchTrustedEd25519 checks base64 Ed25519 signerKey and signature against trusted and verifies payload.
func matchTrustedEd25519(label, signerKey, signature string, payload []byte, trusted []ed25519.PublicKey) error {
	if len(trusted) == 0 {
		return errors.New("signature verification requires at least one trusted public key")
	}
	if signerKey == "" || signature == "" {
		return fmt.Errorf("%s is not signed", label)
	}
	pub, err := base64.StdEncoding.DecodeString(signerKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%s signerKey is not a valid Ed25519 public key", label)
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%s signature is malformed", label)
	}
	matched := false
	for _, tk := range trusted {
		if len(tk) == ed25519.PublicKeySize && subtle.ConstantTimeCompare(pub, tk) == 1 {
			matched = true
			break
		}
	}
	if !matched {
		return fmt.Errorf("%s signer key is not trusted", label)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), payload, sig) {
		return fmt.Errorf("%s signature does not match digest", label)
	}
	return nil
}

// writeExclusiveJSON writes v as indented JSON (0600) through os.OpenRoot without overwriting.
func writeExclusiveJSON(path string, v any, maxSize int) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if maxSize > 0 && len(data) > maxSize {
		return fmt.Errorf("file %q exceeds maximum size", filepath.Base(path))
	}
	dir, base := filepath.Dir(path), filepath.Base(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile(base, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(base)
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(base)
		return err
	}
	return nil
}

// readBoundedFile reads a regular file through os.OpenRoot, refusing symlinks and oversized files.
func readBoundedFile(label, path string, maxSize int64) ([]byte, error) {
	dir, base := filepath.Dir(path), filepath.Base(path)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	info, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s path %q is not a regular file", label, base)
	}
	if info.Size() > maxSize {
		return nil, fmt.Errorf("%s file %q exceeds maximum size", label, base)
	}
	return root.ReadFile(base)
}

// VerifySignature checks the approval's digest, ensures SignerKey is in trusted,
// and confirms the Ed25519 signature over Digest.
func (a *PlanApproval) VerifySignature(trusted []ed25519.PublicKey) error {
	if err := a.Verify(); err != nil {
		return err
	}
	return matchTrustedEd25519("approval", a.SignerKey, a.Signature, []byte(a.Digest), trusted)
}

// ParsePlanApproval strictly decodes and verifies a YAML or JSON PlanApproval file.
func ParsePlanApproval(b []byte) (*PlanApproval, error) {
	if len(b) > maxApprovalSize {
		return nil, errors.New("approval file exceeds maximum size")
	}
	j, err := yaml.YAMLToJSONStrict(b)
	if err != nil {
		return nil, fmt.Errorf("approval is not valid YAML: %w", err)
	}
	a := &PlanApproval{}
	unknown, err := kjson.UnmarshalStrict(j, a)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return nil, fmt.Errorf("approval is invalid: %w", err)
	}
	if err := a.Verify(); err != nil {
		return nil, err
	}
	return a, nil
}

// SavePlanApproval writes a verified approval exclusively (0600) without overwriting or following symlinks.
func SavePlanApproval(path string, a *PlanApproval) error {
	if err := a.Verify(); err != nil {
		return err
	}
	return writeExclusiveJSON(path, a, maxApprovalSize)
}

// LoadPlanApproval reads a regular bounded approval file through os.Root and verifies it.
func LoadPlanApproval(path string) (*PlanApproval, error) {
	b, err := readBoundedFile("approval", path, maxApprovalSize)
	if err != nil {
		return nil, err
	}
	return ParsePlanApproval(b)
}

// Verify checks structural invariants, TTL bounds and the embedded canonical Digest.
func (a *PlanApproval) Verify() error {
	if a == nil {
		return errors.New("approval is required")
	}
	if a.Version != approvalVersion || !validFingerprint(a.PlanDigest) || a.Cluster == "" {
		return errors.New("approval is missing required version, cluster or plan digest")
	}
	if _, err := cleanApprovalText("approver", a.Approver, true); err != nil {
		return err
	}
	if _, err := cleanApprovalText("reason", a.Reason, false); err != nil {
		return err
	}
	if _, err := canonicalNamespaces("approval.namespaces", a.Namespaces); err != nil {
		return err
	}
	if a.ApprovedAt.IsZero() || a.ExpiresAt.IsZero() || !a.ExpiresAt.After(a.ApprovedAt) {
		return errors.New("approval timestamps are invalid")
	}
	if a.ExpiresAt.Sub(a.ApprovedAt) > maxApprovalTTL {
		return fmt.Errorf("approval TTL exceeds maximum of %s", maxApprovalTTL)
	}
	want, err := a.approvalDigest()
	if err != nil {
		return err
	}
	if a.Digest != want {
		return errors.New("approval digest does not match its contents")
	}
	return nil
}

// NewPlanApproval builds a validated, digest-bound approval for plan on cluster.
func NewPlanApproval(plan *RemediationPlan, cluster, approver string, namespaces []string, elevated bool, ttl time.Duration, reason string, now time.Time) (*PlanApproval, error) {
	if plan == nil || !validFingerprint(plan.Digest) {
		return nil, errors.New("approval requires a remediation plan with a valid digest")
	}
	if cluster == "" {
		return nil, errors.New("approval requires a target cluster identity")
	}
	cleanApprover, err := cleanApprovalText("approver", approver, true)
	if err != nil {
		return nil, err
	}
	cleanReason, err := cleanApprovalText("reason", reason, false)
	if err != nil {
		return nil, err
	}
	if ttl <= 0 || ttl > maxApprovalTTL {
		return nil, fmt.Errorf("approval TTL must be between 1s and %s", maxApprovalTTL)
	}
	cleanNS, err := canonicalNamespaces("approval.namespaces", namespaces)
	if err != nil {
		return nil, err
	}
	at := now.UTC()
	a := &PlanApproval{
		Version:    approvalVersion,
		PlanDigest: plan.Digest,
		Cluster:    cluster,
		Namespaces: cleanNS,
		Approver:   cleanApprover,
		Elevated:   elevated,
		ApprovedAt: at,
		ExpiresAt:  at.Add(ttl),
		Reason:     cleanReason,
	}
	digest, err := a.approvalDigest()
	if err != nil {
		return nil, err
	}
	a.Digest = digest
	return a, nil
}

// namespaceOfKey extracts the namespace from a 3-segment policy key (Kind/Namespace/Name),
// or returns "" for cluster-scoped keys (Kind/Name).
func namespaceOfKey(k string) string {
	parts := strings.Split(k, "/")
	if len(parts) == 3 {
		return parts[1]
	}
	return ""
}

// AuthorizeRemediation deterministically decides whether plan may execute at now under policy.
// It fails closed on stop decisions, missing/expired/tampered approvals, scope mismatches,
// missing elevated approval, unauthorized approvers, and separation-of-duties violations.
func AuthorizeRemediation(plan *RemediationPlan, cluster string, approval *PlanApproval, now time.Time, policy AuthorizationPolicy) (*AuthorizationResult, error) {
	if plan == nil {
		return nil, errors.New("authorization requires a remediation plan")
	}
	res := &AuthorizationResult{
		Decision:   plan.Decision,
		PlanDigest: plan.Digest,
	}
	deny := func(reason string) (*AuthorizationResult, error) {
		res.Allowed = false
		res.Reason = reason
		return res, nil
	}
	if err := plan.VerifyDigest(); err != nil {
		return deny("invalid plan: " + err.Error())
	}
	if len(policy.Exceptions) > 0 {
		res.Exceptions = EvaluateSecurityExceptions(policy.Exceptions, now)
		if policy.RequireValidExceptions {
			for _, ev := range res.Exceptions {
				if !ev.Usable {
					return deny(fmt.Sprintf("unusable managed exception blocks execution: %s (%s)", ev.Name, ev.Status))
				}
			}
		}
	}
	if policy.MinApprovers > 1 && (plan.Decision == DecisionApprovalRequired || plan.Decision == DecisionElevatedApproval) {
		return deny(fmt.Sprintf("plan requires %d distinct approvers; use AuthorizeRemediationWithQuorum", policy.MinApprovers))
	}
	switch plan.Decision {
	case DecisionNone:
		res.Allowed, res.Reason = true, "no changes required"
		return res, nil
	case DecisionStop:
		return deny("plan decision is stop (observe mode, unknown risk, or conflict)")
	case DecisionAutoEligible:
		res.Allowed, res.Reason = true, "low-risk step is auto-eligible under controlled mode"
		return res, nil
	case DecisionApprovalRequired, DecisionElevatedApproval:
	default:
		return deny("unknown plan decision")
	}

	if err := approval.Verify(); err != nil {
		return deny("invalid approval: " + err.Error())
	}
	res.ApprovalDigest = approval.Digest
	if approval.Cluster != cluster {
		return deny("approval belongs to another cluster")
	}
	if approval.PlanDigest != plan.Digest {
		return deny("approval digest does not match remediation plan")
	}
	if now.Before(approval.ApprovedAt) {
		return deny("approval is not yet valid")
	}
	if !now.Before(approval.ExpiresAt) {
		return deny("approval has expired")
	}
	if len(approval.Namespaces) > 0 {
		for _, step := range plan.Steps {
			ns := namespaceOfKey(step.Key)
			if ns == "" {
				return deny("cluster-scoped change requires cluster-wide approval")
			}
			if !slices.Contains(approval.Namespaces, ns) {
				return deny(fmt.Sprintf("step %s is outside approved namespace scope", step.Key))
			}
		}
	}
	if plan.Decision == DecisionElevatedApproval && !approval.Elevated {
		return deny("critical change requires elevated approval")
	}
	if policy.RequireSignature {
		if err := approval.VerifySignature(policy.TrustedApprovers); err != nil {
			return deny("signature verification failed: " + err.Error())
		}
	}
	if len(policy.AuthorizedApprovers) > 0 && !slices.Contains(policy.AuthorizedApprovers, approval.Approver) {
		return deny("approver is not authorized by policy")
	}
	if policy.RequireSeparation && policy.Executor != "" && policy.Executor == approval.Approver {
		return deny("separation of duties violation: approver cannot execute their own approval")
	}
	res.ApprovalDigests = []string{approval.Digest}
	res.Approvers = []string{approval.Approver}
	res.Allowed, res.Reason = true, "approved"
	return res, nil
}
