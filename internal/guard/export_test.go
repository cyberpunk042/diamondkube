package guard

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func exportRecord() *Record {
	p := func(kind, api, ns, name string) map[string]any {
		m := map[string]any{"name": name, "labels": map[string]any{managedByLabel: managedBy}}
		if ns != "" {
			m["namespace"] = ns
		}
		return map[string]any{"apiVersion": api, "kind": kind, "metadata": m, "spec": map[string]any{"n": int64(1)}}
	}
	return &Record{Version: recordVersion, Cluster: "x", Answers: Choices{Profile: Dev, Strictness: Enforce, Runtime: "Off", Network: "Off", Images: "Off"}, Places: []string{}, Policies: []map[string]any{
		p("NetworkPolicy", "networking.k8s.io/v1", "shop", policyPrefix+"deny"),
		p("ValidatingPolicy", "policies.kyverno.io/v1", "", policyPrefix+"no-root"),
		p("ValidatingPolicy", "policies.kyverno.io/v1", "", policyPrefix+"fixed-image-version-watch"),
	}}
}

func TestExport(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	run := func(r *Record, fixes map[string]string) (map[string][]string, error) {
		t.Helper()
		files, err := exportFiles(r, "#!/bin/sh\n", fixes, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := compareExport(root, files)
		if err != nil {
			t.Fatal(err)
		}
		by := map[string][]string{}
		for _, f := range plan {
			by[f.State] = append(by[f.State], f.Path)
		}
		return by, writeExport(root, files, plan)
	}
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join(dir, p))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	r := exportRecord()
	if by, err := run(r, map[string]string{"a.yaml": "x: 1\n"}); err != nil || len(by[FileNew]) != 8 || len(by) != 1 {
		t.Fatal(by, err)
	}
	for _, p := range []string{"policies/network/shop/diamondkube-deny.yaml", "policies/starting/diamondkube-no-root.yaml", "policies/images/diamondkube-fixed-image-version-watch.yaml"} {
		if !strings.Contains(read("kustomization.yaml"), p) || read(p) == "" {
			t.Error("missing", p)
		}
	}
	if strings.Contains(read("kustomization.yaml"), "fixes") {
		t.Error("patches aren't whole objects, so they can't be resources")
	}
	if _, err := LoadRecord(filepath.Join(dir, "diamondkube.yaml")); err != nil {
		t.Error("the check can't read the exported setup:", err)
	}
	// Windows doesn't know such a permission.
	if i, _ := os.Stat(filepath.Join(dir, "tools/install.sh")); runtime.GOOS != "windows" && i.Mode().Perm()&0o100 == 0 {
		t.Error("the script can't be run")
	}

	// The same setup gives the same files, also after Git changed the line endings.
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte(strings.ReplaceAll(read("README.md"), "\n", "\r\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	if by, err := run(r, map[string]string{"a.yaml": "x: 1\n"}); err != nil || len(by[FileSame]) != 8 {
		t.Fatal(by, err)
	}

	// A policy and a fix that are gone.
	r.Policies = r.Policies[1:]
	by, err := run(r, nil)
	if err != nil || !slices.Equal(by[FileGone], []string{"fixes/a.yaml", "policies/network/shop/diamondkube-deny.yaml"}) || !slices.Contains(by[FileChanged], "kustomization.yaml") {
		t.Fatal(by, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "fixes/a.yaml")); !os.IsNotExist(err) {
		t.Error("the old fix is still there")
	}

	// Someone's edit stops everything, also when the file isn't needed any more.
	edited := "policies/starting/diamondkube-no-root.yaml"
	if err := os.WriteFile(filepath.Join(dir, edited), []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	before := read("kustomization.yaml")
	r.Policies = r.Policies[1:]
	if by, err := run(r, nil); err == nil || !slices.Equal(by[FileEdited], []string{edited}) {
		t.Error(by, err)
	}
	if read(edited) != "mine" || read("kustomization.yaml") != before {
		t.Error("it wrote something anyway")
	}
}

func TestExportStaysInItsFolder(t *testing.T) {
	t.Parallel()
	r := exportRecord()
	r.Policies[1]["metadata"].(map[string]any)["name"] = "../../evil"
	if _, err := exportFiles(r, "", nil, nil, nil); err == nil {
		t.Error("a name with a path was accepted")
	}
	dir, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "policies")); err != nil {
		t.Skip(err)
	}
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	files, _ := exportFiles(exportRecord(), "", nil, nil, nil)
	plan, err := compareExport(root, files)
	if err == nil {
		err = writeExport(root, files, plan)
	}
	if l, _ := os.ReadDir(outside); err == nil || len(l) > 0 {
		t.Error("it followed a link out of the folder", err, l)
	}
}

func TestExportUsesBrandedWatcherNames(t *testing.T) {
	t.Parallel()
	r := exportRecord()
	r.Answers.Name = "acme"
	watcher := map[string]string{watcherFile: "kind: List\n"}
	files, err := exportFiles(r, "", nil, watcher, nil)
	if err != nil {
		t.Fatal(err)
	}
	kustom := files["kustomization.yaml"]
	if !strings.Contains(kustom, "name: acme-setup") || !strings.Contains(kustom, "namespace: acme") || strings.Contains(kustom, WatcherSetup) {
		t.Fatalf("kustomization.yaml used unbranded watcher setup:\n%s", kustom)
	}
	readme := files["README.md"]
	for _, want := range []string{"acme-alerts", "-n acme", "deployment/acme-watcher"} {
		if !strings.Contains(readme, want) {
			t.Errorf("README.md missing %q:\n%s", want, readme)
		}
	}
	for _, bad := range []string{WatcherSecret, WatcherNotes, "-n " + WatcherSpace} {
		if strings.Contains(readme, bad) {
			t.Errorf("README.md still referenced %q:\n%s", bad, readme)
		}
	}
}
