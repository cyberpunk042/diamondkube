package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cyberpunk042/diamondkube/internal/guard"
)

// main_test.go covers the subcommands that need no cluster, the ones that
// decide what runs before any flag is parsed. Exit codes are the contract:
// compare returns 0 when the setups match, 1 when they differ, 2 when it
// cannot tell; clusters returns 2 for an unknown level or context.

func saveRecord(t *testing.T, name, cluster, profile string) string {
	t.Helper()
	r := &guard.Record{Version: 1, Cluster: cluster, // recordVersion in internal/guard, unexported
		Answers: guard.Choices{Profile: profile, Strictness: guard.Enforce, Runtime: "Off", Network: "Off", Images: "Off"},
		Places:  []string{}, Policies: []map[string]any{}}
	path := filepath.Join(t.TempDir(), name)
	if err := r.Save(path); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCompareIdenticalRecords(t *testing.T) {
	a := saveRecord(t, "a.yaml", "one", guard.Dev)
	b := saveRecord(t, "b.yaml", "one", guard.Dev)
	if got := compare([]string{a, b}); got != 0 {
		t.Errorf("identical records: got %d, want 0", got)
	}
	if got := compare([]string{"-json", a, b}); got != 0 {
		t.Errorf("identical records with -json: got %d, want 0", got)
	}
}

func TestCompareDifferentRecords(t *testing.T) {
	a := saveRecord(t, "a.yaml", "one", guard.Dev)
	b := saveRecord(t, "b.yaml", "one", guard.Production)
	if got := compare([]string{a, b}); got != 1 {
		t.Errorf("different records: got %d, want 1", got)
	}
}

func TestCompareCannotTell(t *testing.T) {
	if got := compare([]string{"only-one.yaml"}); got != 2 {
		t.Errorf("one file: got %d, want 2", got)
	}
	if got := compare([]string{filepath.Join(t.TempDir(), "missing.yaml"), filepath.Join(t.TempDir(), "also.yaml")}); got != 2 {
		t.Errorf("missing files: got %d, want 2", got)
	}
}

func TestClustersRejectsUnknownLevel(t *testing.T) {
	if got := clusters([]string{"-least", "sideways"}); got != 2 {
		t.Errorf("unknown level: got %d, want 2", got)
	}
	if got := clusters([]string{"-least", "zero-trust", "-kubeconfig", filepath.Join(t.TempDir(), "missing")}); got != 2 {
		t.Errorf("missing kubeconfig: got %d, want 2", got)
	}
}

func TestExportNeedsOneFolder(t *testing.T) {
	if err := export(nil); err == nil {
		t.Error("export with no folder should fail")
	}
	if err := export([]string{"a", "b"}); err == nil {
		t.Error("export with two folders should fail")
	}
}

func TestExportNamesMissingSavedFile(t *testing.T) {
	err := export([]string{"-file", filepath.Join(t.TempDir(), "no-such.yaml"), "out"})
	if err == nil {
		t.Fatal("export with no saved file should fail")
	}
	if !strings.Contains(err.Error(), "there is no") {
		t.Errorf("error should name the missing file, got %v", err)
	}
}

// The usage text, the unknown-command error, and the dispatch in main()
// are three hand-written lists of the same commands; this keeps them
// agreeing when a subcommand is added.
func TestUsageListsEveryCommand(t *testing.T) {
	commands := []string{"check", "export", "watch", "learn", "clusters", "compare", "report", "version"}
	for _, c := range commands {
		if !strings.Contains(usage, "diamondkube "+c+" ") && !strings.Contains(usage, "diamondkube "+c+"\n") {
			t.Errorf("usage does not list %q", c)
		}
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range commands {
		if !strings.Contains(string(src), `args[0] == "`+c+`"`) {
			t.Errorf("main() does not dispatch %q", c)
		}
	}
}
