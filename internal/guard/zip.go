package guard

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"
)

// zipFiles packs files into one folder, as a .zip. Scripts stay programs that you can run.
func zipFiles(folder string, files map[string]string) ([]byte, error) {
	b := &bytes.Buffer{}
	z := zip.NewWriter(b)
	now := time.Now()
	for _, p := range slices.Sorted(maps.Keys(files)) {
		h := &zip.FileHeader{Name: folder + "/" + p, Method: zip.Deflate, Modified: now}
		h.SetMode(0o644)
		if strings.HasSuffix(p, ".sh") {
			h.SetMode(0o755)
		}
		w, err := z.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(files[p])); err != nil {
			return nil, err
		}
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// ExportZip packs what Export would write to a new folder, for someone who downloads it. It holds the saved fixes
// from the folder saved, and those that were written but not saved.
func (c *Cluster) ExportZip(ctx context.Context, r *Record, folder, saved string, fixes []Fix) ([]byte, error) {
	patches, err := allFixes(saved, fixes)
	if err != nil {
		return nil, err
	}
	files, err := c.setupFiles(ctx, r, patches, gitPlace{noRepo, "."}) // nobody knows yet where it will be unpacked
	if err != nil {
		return nil, err
	}
	files[lockFile] = lockText(files) // so that a later export into the same folder knows these files
	return zipFiles(folder, files)
}

// allFixes are the saved ones, and those that weren't saved yet.
func allFixes(saved string, fixes []Fix) (map[string]string, error) {
	patches, err := savedFixes(saved)
	if err != nil {
		return nil, err
	}
	for _, x := range fixes {
		if _, there := patches[x.File]; x.Patch != "" && !there { // someone may have edited the saved one
			patches[x.File] = x.Patch
		}
	}
	return patches, nil
}

// ZipFixes packs patches for weak apps, with a page that says how to use them.
func ZipFixes(folder string, fixes []Fix) ([]byte, error) {
	files := map[string]string{}
	var commands []string
	for _, x := range fixes {
		if x.Patch == "" {
			continue
		}
		files[x.File] = x.Patch
		if x.Kind != "Job" && x.Kind != "Pod" { // Kubernetes doesn't let anyone change those
			commands = append(commands, fmt.Sprintf("kubectl patch %s -n %s %s --patch-file %s", strings.ToLower(x.Kind), x.Namespace, x.Name, x.File))
		}
	}
	if len(files) == 0 {
		return nil, errors.New("there are no fixes to download")
	}
	b := &strings.Builder{}
	b.WriteString("# Fixes for your apps\n\nWritten by [DiamondKube](https://github.com/cyberpunk042/diamondkube). Nothing was applied. " +
		"Each file starts with what to check first.\n\nThey belong with the apps themselves. If you use Kustomize, put them next to the app, and list them under `patches`.\n")
	if len(commands) > 0 {
		b.WriteString("\nTo try them directly, from this folder:\n\n```sh\n" + strings.Join(commands, "\n") + "\n```\n")
	}
	if len(commands) < len(files) {
		b.WriteString("\nKubernetes can't change a Job or a Pod that already exists. For those, change the file that it's made from.\n")
	}
	files["README.md"] = b.String()
	return zipFiles(folder, files)
}
