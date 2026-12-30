package play

import (
	"net/http"
	"testing"
)

// No other web page may drive the pretend cluster, even though it calls 127.0.0.1 like everyone else.
func TestLocalOrigin(t *testing.T) {
	for from, want := range map[string]bool{
		"":                             true, // kubectl
		"http://127.0.0.1:8080":        true,
		"http://[::1]:8080":            true,
		"http://localhost:8080":        true,
		"https://example.com":          false,
		"http://localhost.example.com": false,
		"http://192.168.1.10:8080":     false,
		"null":                         false,
		"::":                           false,
	} {
		r := &http.Request{Host: "127.0.0.1:8080", Header: http.Header{"Origin": {from}}}
		if got := localOrigin(r); got != want {
			t.Errorf("a page of %q: %v, want %v", from, got, want)
		}
	}
}
