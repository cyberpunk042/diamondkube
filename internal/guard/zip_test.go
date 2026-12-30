package guard

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"path"
	"strings"
	"testing"
)

// unzip reads a .zip back: the text of each file, and which ones you can run.
func unzip(t *testing.T, b []byte) (files map[string]string, runs []string) {
	t.Helper()
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	files = map[string]string{}
	for _, f := range z.File {
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		text, err := io.ReadAll(r)
		if err != nil {
			t.Fatal(err)
		}
		files[f.Name] = string(text)
		if f.Mode()&0o100 != 0 {
			runs = append(runs, f.Name)
		}
	}
	return files, runs
}

// A downloaded setup, unpacked, must count as an earlier export. Otherwise the next one would refuse to touch it.
func TestZipIsAnExport(t *testing.T) {
	t.Parallel()
	files, err := exportFiles(exportRecord(), "#!/bin/sh\n", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := zipFiles("infra", files)
	if err != nil {
		t.Fatal(err)
	}
	if _, runs := unzip(t, b); len(runs) != 1 || runs[0] != "infra/tools/install.sh" {
		t.Error("only the script can be run, not", runs)
	}
	files[lockFile] = lockText(files)
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	for p, text := range files {
		if err := root.MkdirAll(path.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := root.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	less := exportRecord()
	less.Policies = less.Policies[1:]
	next, err := exportFiles(less, "#!/bin/sh\n", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	plan, err := compareExport(root, next)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]int{}
	for _, f := range plan {
		seen[f.State]++
	}
	if seen[FileEdited] != 0 || seen[FileGone] != 1 || seen[FileSame] == 0 {
		t.Error("an unpacked download should be an earlier export:", plan)
	}
}

func TestZipFixes(t *testing.T) {
	t.Parallel()
	b, err := ZipFixes("fixes", []Fix{
		{Kind: "Deployment", Namespace: "shop", Name: "web", File: "web.yaml", Patch: "spec: {}\n"},
		{Kind: "Job", Namespace: "shop", Name: "once", File: "once.yaml", Patch: "spec: {}\n"},
		{Kind: "Deployment", Namespace: "shop", Name: "yours", File: "yours.yaml"},
	})
	if err != nil {
		t.Fatal(err)
	}
	files, _ := unzip(t, b)
	help := files["fixes/README.md"]
	if len(files) != 3 || files["fixes/web.yaml"] != "spec: {}\n" || !strings.Contains(help, "kubectl patch deployment -n shop web --patch-file web.yaml\n") || strings.Contains(help, "patch job") || !strings.Contains(help, "a Job or a Pod") {
		t.Error(files)
	}
	if _, err := ZipFixes("fixes", []Fix{{File: "yours.yaml"}}); err == nil {
		t.Error("there was nothing to download")
	}
}
