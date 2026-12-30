//go:build !js

package assist

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The environment's Anthropic key is for api.anthropic.com only. This looks at what is really sent, because the
// library also reads the environment by itself.
func TestEnvironmentKeyStaysWithAnthropic(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "env-key")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "env-token")
	var sent http.Header
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"m","type":"model"}],"has_more":false}`))
	}))
	defer s.Close()
	for _, key := range []string{"", "typed"} {
		if _, err := newClaude(Settings{Kind: "claude", URL: s.URL, Key: key}).models(t.Context()); err != nil {
			t.Error(err)
		}
		all := sent.Get("X-Api-Key") + sent.Get("Authorization")
		if strings.Contains(all, "env-") {
			t.Errorf("the environment's key went to another address: %q", all)
		}
		if key != "" && !strings.Contains(all, key) {
			t.Errorf("the key that you typed wasn't used: %q", all)
		}
	}
}

func TestIsAnthropic(t *testing.T) {
	for address, want := range map[string]bool{"https://api.anthropic.com": true, "https://api.anthropic.com/v1": true, "https://notanthropic.example.com": false,
		"https://api.anthropic.com.evil.example.com": false, "https://sub.api.anthropic.com": false, "http://api.anthropic.com": false, "::": false} {
		if got := isAnthropic(address); got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
}
