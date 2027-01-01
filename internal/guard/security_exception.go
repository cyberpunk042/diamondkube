package guard

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	kjson "sigs.k8s.io/json"
	"sigs.k8s.io/yaml"
)

// Schema identifiers for first-class managed SecurityException declarations.
const (
	SecurityExceptionAPIVersion = IntentAPIVersion
	SecurityExceptionKind       = "SecurityException"

	exceptionExpiringWindow = 14 * 24 * time.Hour
	maxExceptionDuration    = 365 * 24 * time.Hour
)

// Machine-readable evaluation statuses for managed SecurityException objects.
const (
	ExceptionActive       = "active"
	ExceptionExpiringSoon = "expiring-soon"
	ExceptionOverlyBroad  = "overly-broad"
	ExceptionUnapproved   = "unapproved"
	ExceptionExpired      = "expired"
	ExceptionInvalid      = "invalid"
)

// SecurityException is a first-class, owned, expiring exception to a security control.
type SecurityException struct {
	APIVersion string                `json:"apiVersion"`
	Kind       string                `json:"kind"`
	Metadata   IntentMetadata        `json:"metadata"`
	Spec       SecurityExceptionSpec `json:"spec"`
}

// SecurityExceptionSpec declares what control is exempted, for which workload, why, by whom, and until when.
type SecurityExceptionSpec struct {
	Workload         string     `json:"workload"`
	Control          string     `json:"control"`
	Justification    string     `json:"justification"`
	Owner            string     `json:"owner"`
	ExpiresAt        *time.Time `json:"expiresAt,omitempty"`
	ApprovalRequired bool       `json:"approvalRequired,omitempty"`
	ApprovedBy       string     `json:"approvedBy,omitempty"`
}

// ExceptionEvaluation records the deterministic governance assessment of one SecurityException.
type ExceptionEvaluation struct {
	Name     string   `json:"name"`
	Status   string   `json:"status"`
	Usable   bool     `json:"usable"`
	Findings []string `json:"findings,omitempty"`
}

// Validate checks schema identifiers, metadata and required exception fields.
func (e *SecurityException) Validate() error {
	if e == nil {
		return errors.New("security exception is required")
	}
	if e.APIVersion != SecurityExceptionAPIVersion {
		return fmt.Errorf("unsupported apiVersion %q (expected %q)", e.APIVersion, SecurityExceptionAPIVersion)
	}
	if e.Kind != SecurityExceptionKind {
		return fmt.Errorf("unsupported kind %q (expected %q)", e.Kind, SecurityExceptionKind)
	}
	if !dnsLabel.MatchString(e.Metadata.Name) {
		return fmt.Errorf("invalid metadata.name %q", e.Metadata.Name)
	}
	if err := validateLabelMap(e.Metadata.Labels); err != nil {
		return err
	}
	if _, err := cleanApprovalText("spec.workload", e.Spec.Workload, true); err != nil {
		return err
	}
	if _, err := cleanApprovalText("spec.control", e.Spec.Control, true); err != nil {
		return err
	}
	if _, err := cleanApprovalText("spec.justification", e.Spec.Justification, true); err != nil {
		return err
	}
	if _, err := cleanApprovalText("spec.owner", e.Spec.Owner, true); err != nil {
		return err
	}
	if _, err := cleanApprovalText("spec.approvedBy", e.Spec.ApprovedBy, false); err != nil {
		return err
	}
	parts := strings.Split(e.Spec.Workload, "/")
	if len(parts) < 2 || len(parts) > 3 {
		return fmt.Errorf("invalid spec.workload %q: use namespace/name or namespace/kind/name", e.Spec.Workload)
	}
	for _, p := range parts {
		if p == "" {
			return fmt.Errorf("invalid spec.workload %q: empty segment", e.Spec.Workload)
		}
	}
	return nil
}

// Digest returns the hex SHA-256 of the validated exception's canonical JSON representation.
func (e *SecurityException) Digest() (string, error) {
	if err := e.Validate(); err != nil {
		return "", err
	}
	b, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%x", sum), nil
}

// ParseSecurityException strictly decodes YAML or JSON into a validated SecurityException.
func ParseSecurityException(b []byte) (*SecurityException, error) {
	j, err := yaml.YAMLToJSONStrict(b)
	if err != nil {
		return nil, fmt.Errorf("security exception is not valid YAML: %w", err)
	}
	ex := &SecurityException{}
	unknown, err := kjson.UnmarshalStrict(j, ex)
	if err := errors.Join(append(unknown, err)...); err != nil {
		return nil, fmt.Errorf("security exception is invalid: %w", err)
	}
	if err := ex.Validate(); err != nil {
		return nil, err
	}
	return ex, nil
}

// exceptionStatusRank orders evaluation severity so the worst finding determines Status.
func exceptionStatusRank(status string) int {
	switch status {
	case ExceptionActive:
		return 0
	case ExceptionExpiringSoon:
		return 1
	case ExceptionOverlyBroad:
		return 2
	case ExceptionUnapproved:
		return 3
	case ExceptionExpired:
		return 4
	case ExceptionInvalid:
		return 5
	default:
		return 5
	}
}

// EvaluateSecurityExceptions checks each exception for expiry, missing approval, and overly
// broad scope or lifetime at now. Only active and expiring-soon exceptions are marked Usable.
func EvaluateSecurityExceptions(list []*SecurityException, now time.Time) []ExceptionEvaluation {
	out := make([]ExceptionEvaluation, 0, len(list))
	for _, ex := range list {
		ev := ExceptionEvaluation{Status: ExceptionActive}
		if ex != nil {
			ev.Name = ex.Metadata.Name
		}
		record := func(status, finding string) {
			ev.Findings = append(ev.Findings, finding)
			if exceptionStatusRank(status) > exceptionStatusRank(ev.Status) {
				ev.Status = status
			}
		}
		if err := ex.Validate(); err != nil {
			record(ExceptionInvalid, err.Error())
			out = append(out, ev)
			continue
		}
		if ex.Spec.ExpiresAt == nil {
			record(ExceptionOverlyBroad, "exception has no expiration timestamp")
		} else {
			if !now.Before(*ex.Spec.ExpiresAt) {
				record(ExceptionExpired, "exception expired at "+ex.Spec.ExpiresAt.UTC().Format(time.RFC3339))
			} else if ex.Spec.ExpiresAt.Sub(now) > maxExceptionDuration {
				record(ExceptionOverlyBroad, "exception expiration exceeds 1 year")
			} else if ex.Spec.ExpiresAt.Sub(now) <= exceptionExpiringWindow {
				record(ExceptionExpiringSoon, "exception expires within 14 days")
			}
		}
		if ex.Spec.ApprovalRequired && strings.TrimSpace(ex.Spec.ApprovedBy) == "" {
			record(ExceptionUnapproved, "approval is required but spec.approvedBy is empty")
		}
		if strings.Contains(ex.Spec.Workload, "*") {
			record(ExceptionOverlyBroad, "spec.workload uses a wildcard")
		}
		if strings.Contains(ex.Spec.Control, "*") {
			record(ExceptionOverlyBroad, "spec.control uses a wildcard")
		}
		ev.Usable = ev.Status == ExceptionActive || ev.Status == ExceptionExpiringSoon
		out = append(out, ev)
	}
	return out
}
