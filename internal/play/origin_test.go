package play

import (
	"net/http"
	"testing"
)

// exec's WebSocket must not let any web page drive the pretend cluster:
// only a Host on this computer may upgrade.
func TestLocalOrigin(t *testing.T) {
	for host, want := range map[string]bool{
		"127.0.0.1:0":       true,
		"[::1]:8080":        true,
		"localhost:8080":    true,
		"localhost":         true,
		"192.168.1.10:8080": false,
		"example.com:8080":  false,
		"10.0.0.1":          false,
		"":                  false,
	} {
		r := &http.Request{Host: host}
		if got := localOrigin(r); got != want {
			t.Errorf("localOrigin(%q) = %v, want %v", host, got, want)
		}
	}
}
