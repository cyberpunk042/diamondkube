package guard

import "testing"

// Prometheus rejects a whole scrape if a label value carries a raw
// control character. label must escape every one of them.
func TestLabelEscapesControlCharacters(t *testing.T) {
	t.Parallel()
	in := "a\\b\"c\nd\re\tf"
	want := `"a\\b\"c\nd\re\tf"`
	if got := label(in); got != want {
		t.Errorf("label(%q) = %s, want %s", in, got, want)
	}
}
