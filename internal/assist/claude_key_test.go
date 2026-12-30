//go:build !js

package assist

import (
	"testing"
)

// The environment's Anthropic key answers api.anthropic.com only. A
// custom address must never inherit it (the SDK's environment defaults
// would have sent it to any host).
func TestClaudeEnvKeyOnlyForAnthropic(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "env-key-123")
	t.Setenv("ANTHROPIC_AUTH_TOKEN", "")
	for _, x := range []struct{ url, want string }{
		{"https://api.anthropic.com", "env-key-123"},
		{"https://api.anthropic.com/v1", "env-key-123"},
		{"https://notanthropic.example.com", ""},
		{"https://api.anthropic.com.evil.example.com", ""},
		{"https://sub.api.anthropic.com", ""},
	} {
		if got := claudeEnvKeyFor(x.url); got != x.want {
			t.Errorf("%s: %q, want %q", x.url, got, x.want)
		}
	}
}
