package guard

import (
	"strings"
	"testing"
)

// CI installs Kyverno with exactly what the wizard shows, through this
// test rather than by scraping the source. The chart is pinned: the
// same version on every run, and a change is a deliberate edit here.
func TestKyvernoCommand(t *testing.T) {
	t.Parallel()
	if got := kyvernoInstall(); !strings.Contains(got, "--version "+kyvernoChartVersion) {
		t.Errorf("install command is not pinned: %q", got)
	}
	t.Log("COMMAND " + kyvernoInstall())
}
