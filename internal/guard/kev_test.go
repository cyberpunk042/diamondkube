package guard

import (
	"strings"
	"testing"
)

func TestKEVAddressRules(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		address string
		ok      bool
	}{
		{"https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json", true},
		{"https://mirror.example.com/kev.json", true},
		{"http://localhost:8080/kev.json", true},
		{"http://127.0.0.1:8080/kev.json", true},
		{"http://10.0.0.5/kev.json", true},
		{"http://192.168.1.9/kev.json", true},
		{"http://[::1]/kev.json", true},
		{"http://example.com/kev.json", false},
		{"http://mirror.example.com/kev.json", false},
		{"http://169.254.169.254/latest/meta-data/", false},
		{"https://user:secret@example.com/kev.json", false},
		{"https://example.com/kev.json?token=1", false},
		{"ftp://example.com/kev.json", false},
		{"not a url", false},
		{"", false},
	} {
		t.Run(tc.address, func(t *testing.T) {
			if err := checkKEVAddress(tc.address); (err == nil) != tc.ok {
				t.Errorf("checkKEVAddress(%q) err = %v, want ok=%v", tc.address, err, tc.ok)
			}
		})
	}
}

// A stored reason must never carry a password from the environment.
func TestScrubKEVAddress(t *testing.T) {
	t.Parallel()
	for _, in := range []string{
		"https://user:secret@example.com/kev.json",
		"https://example.com/kev.json?token=abc",
	} {
		got := scrubKEVAddress(in)
		if strings.Contains(got, "secret") || strings.Contains(got, "abc") || strings.Contains(got, "user:") {
			t.Errorf("scrubKEVAddress(%q) = %q, still carries credentials", in, got)
		}
		if !strings.HasPrefix(got, "https://example.com") {
			t.Errorf("scrubKEVAddress(%q) = %q, lost the host", in, got)
		}
	}
}
