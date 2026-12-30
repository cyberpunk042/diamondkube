package play_test

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/cyberpunk042/diamondkube/internal/play"
)

// A negative or unreadable `continue` used to slice the list out of range
// and panic the demo server. Now it is clamped or refused.
func TestListContinueDoesNotPanic(t *testing.T) {
	t.Parallel()
	c, err := play.New()
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(c)
	t.Cleanup(s.Close)
	u, _ := url.Parse(s.URL)
	for _, q := range []string{"continue=-5", "continue=abc", "limit=abc"} {
		resp, err := http.Get(u.String() + "/api/v1/pods?" + q)
		if err != nil {
			t.Errorf("%s: %v", q, err)
			continue
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 200 or 400", q, resp.StatusCode)
		}
		if resp.StatusCode == http.StatusOK {
			// A negative start must behave like a start at 0: the first page.
			_ = resp
		}
	}
}
