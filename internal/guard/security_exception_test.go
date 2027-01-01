package guard

import (
	"strings"
	"testing"
	"time"
)

func TestSecurityExceptionParseAndEvaluate(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 1, 18, 0, 0, 0, time.UTC)

	valid, err := ParseSecurityException([]byte(`
apiVersion: diamondkube.io/v1alpha1
kind: SecurityException
metadata:
  name: payments-legacy-non-root
spec:
  workload: payments/legacy-service
  control: non-root
  justification: Legacy dependency
  owner: payments-team
  expiresAt: 2027-03-01T00:00:00Z
  approvalRequired: true
  approvedBy: security-lead
`))
	if err != nil {
		t.Fatal(err)
	}
	digest, err := valid.Digest()
	if err != nil || len(digest) != 64 {
		t.Fatalf("unexpected digest: %q err=%v", digest, err)
	}

	expiringSoon := *valid
	expiringSoon.Metadata.Name = "expiring-soon"
	soonTime := now.Add(5 * 24 * time.Hour)
	expiringSoon.Spec.ExpiresAt = &soonTime

	expired := *valid
	expired.Metadata.Name = "expired"
	pastTime := now.Add(-time.Hour)
	expired.Spec.ExpiresAt = &pastTime

	unapproved := *valid
	unapproved.Metadata.Name = "unapproved"
	unapproved.Spec.ApprovedBy = ""

	broad := *valid
	broad.Metadata.Name = "broad"
	broad.Spec.Workload = "payments/*"
	broad.Spec.Control = "*"
	broad.Spec.ExpiresAt = nil

	tooLong := *valid
	tooLong.Metadata.Name = "too-long"
	farTime := now.Add(400 * 24 * time.Hour)
	tooLong.Spec.ExpiresAt = &farTime

	evals := EvaluateSecurityExceptions([]*SecurityException{valid, &expiringSoon, &expired, &unapproved, &broad, &tooLong, nil}, now)
	want := []struct {
		name   string
		status string
		usable bool
	}{
		{"payments-legacy-non-root", ExceptionActive, true},
		{"expiring-soon", ExceptionExpiringSoon, true},
		{"expired", ExceptionExpired, false},
		{"unapproved", ExceptionUnapproved, false},
		{"broad", ExceptionOverlyBroad, false},
		{"too-long", ExceptionOverlyBroad, false},
		{"", ExceptionInvalid, false},
	}
	if len(evals) != len(want) {
		t.Fatalf("got %d evaluations, want %d", len(evals), len(want))
	}
	for i, w := range want {
		if evals[i].Name != w.name || evals[i].Status != w.status || evals[i].Usable != w.usable {
			t.Errorf("[%d] got %+v, want %+v", i, evals[i], w)
		}
	}
	if len(evals[4].Findings) != 3 {
		t.Fatalf("expected 3 findings for broad wildcard+no-expiry exception, got %+v", evals[4].Findings)
	}
}

func TestSecurityExceptionRejectsInvalidInputs(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		yaml string
		want string
	}{
		{
			name: "unknown field",
			yaml: "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityException\nmetadata: {name: ex}\nspec: {workload: a/b, control: non-root, justification: x, owner: t, extra: 1}\n",
			want: "invalid",
		},
		{
			name: "bad workload format",
			yaml: "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityException\nmetadata: {name: ex}\nspec: {workload: only-one, control: non-root, justification: x, owner: t}\n",
			want: "spec.workload",
		},
		{
			name: "empty workload segment",
			yaml: "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityException\nmetadata: {name: ex}\nspec: {workload: a//b, control: non-root, justification: x, owner: t}\n",
			want: "empty segment",
		},
		{
			name: "missing owner",
			yaml: "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityException\nmetadata: {name: ex}\nspec: {workload: a/b, control: non-root, justification: x}\n",
			want: "spec.owner",
		},
		{
			name: "wrong kind",
			yaml: "apiVersion: diamondkube.io/v1alpha1\nkind: SecurityIntent\nmetadata: {name: ex}\nspec: {workload: a/b, control: non-root, justification: x, owner: t}\n",
			want: "kind",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseSecurityException([]byte(tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}
