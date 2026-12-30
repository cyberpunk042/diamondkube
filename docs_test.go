package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

// Longer functions than this need a comment, also when only their own package uses them.
const explainAfter = 5

// Everything that another package can use, every type, every long function and every package says what
// it's for. And the guide in internal/guard/doc.go knows every file.
func TestCodeIsExplained(t *testing.T) {
	guide, err := os.ReadFile("internal/guard/doc.go")
	if err != nil {
		t.Fatal(err)
	}
	files, explained := token.NewFileSet(), map[string]bool{}
	missing := func(n ast.Node, what string) { t.Errorf("%s: %s has no comment", files.Position(n.Pos()), what) }
	err = filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "node_modules" || strings.HasPrefix(d.Name(), ".") && p != ".") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(files, p, nil, parser.ParseComments)
		if err != nil {
			return err
		}
		explained[filepath.Dir(p)] = explained[filepath.Dir(p)] || f.Doc != nil
		if name := filepath.Base(p); filepath.Dir(p) == filepath.Join("internal", "guard") && name != "doc.go" && !strings.Contains(string(guide), name) {
			t.Errorf("internal/guard/doc.go doesn't say what %s is for", name)
		}
		if ast.IsGenerated(f) {
			return nil
		}
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				lines := files.Position(d.End()).Line - files.Position(d.Pos()).Line
				if d.Doc == nil && (d.Name.IsExported() || lines > explainAfter) {
					missing(d, d.Name.Name)
				}
			case *ast.GenDecl:
				for _, s := range d.Specs {
					switch s := s.(type) {
					case *ast.TypeSpec:
						if d.Doc == nil && s.Doc == nil {
							missing(s, s.Name.Name)
						}
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if n.IsExported() && d.Doc == nil && s.Doc == nil && s.Comment == nil {
								missing(n, n.Name)
							}
						}
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for dir, ok := range explained {
		if !ok {
			t.Errorf("the package in %s has no comment", dir)
		}
	}
}

// The same for the page: every file says what it's for, and so does every function.
func TestPageIsExplained(t *testing.T) {
	files, err := filepath.Glob("internal/web/static/*.js")
	if err != nil || len(files) == 0 {
		t.Fatal("no scripts found:", err)
	}
	function := regexp.MustCompile(`^(?:async )?function (\w+)`)
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(string(b), "'use strict';\n\n// ") {
			t.Errorf("%s doesn't start with 'use strict' and what it's for", name)
		}
		lines := strings.Split(string(b), "\n")
		for i, l := range lines {
			if m := function.FindStringSubmatch(l); m != nil && !strings.HasPrefix(lines[i-1], "// ") {
				t.Errorf("%s:%d: %s has no comment", name, i+1, m[1])
			}
		}
	}
}

// The pages in docs/code explain every file of the repository, and only name functions that exist.
func TestEveryFileIsExplained(t *testing.T) {
	list, err := exec.Command("git", "ls-files", "--cached", "--others", "--exclude-standard").Output()
	if err != nil {
		t.Skip("this isn't a Git repository:", err)
	}
	pages, err := filepath.Glob("docs/code/*.md")
	if err != nil || len(pages) == 0 {
		t.Fatal("no pages found:", err)
	}
	link, call := regexp.MustCompile(`\]\(([^)#]+)`), regexp.MustCompile("`(\\w+)\\(\\)`")
	explained, named := map[string]bool{}, map[string]string{}
	for _, p := range pages {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range link.FindAllStringSubmatch(string(b), -1) {
			explained[filepath.ToSlash(filepath.Join(filepath.Dir(p), m[1]))] = true
		}
		for _, m := range call.FindAllStringSubmatch(string(b), -1) {
			named[m[1]] = p
		}
	}
	functions := map[string]bool{}
	function := regexp.MustCompile(`(?m)^func (?:\([^)]*\) )?(\w+)`)
	for _, name := range strings.Fields(string(list)) {
		if _, err := os.Stat(name); err != nil {
			continue // deleted, but not committed yet
		}
		if !explained[name] {
			t.Errorf("no page in docs/code explains %s", name)
		}
		if strings.HasSuffix(name, ".go") {
			b, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range function.FindAllStringSubmatch(string(b), -1) {
				functions[m[1]] = true
			}
		}
	}
	for name, page := range named {
		if !functions[name] {
			t.Errorf("%s names %s(), which doesn't exist", page, name)
		}
	}
}

// Every job of the pipeline is explained, with its variants and the tests that it runs. And nothing is
// published unless all of them passed.
func TestPipelineIsExplained(t *testing.T) {
	b, err := os.ReadFile(".github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	var pipeline struct {
		Jobs map[string]struct {
			Needs    []string
			Strategy struct{ Matrix map[string][]any }
			Steps    []struct{ Run string }
		}
	}
	if err := yaml.Unmarshal(b, &pipeline); err != nil {
		t.Fatal(err)
	}
	if b, err = os.ReadFile("docs/code/pipelines.md"); err != nil {
		t.Fatal(err)
	}
	page := string(b)
	tests := regexp.MustCompile(`\bTest\w+|run (e2e[\w-]*)`)
	for name, job := range pipeline.Jobs {
		if name == "publish" {
			continue
		}
		if name == "pages" {
			if !slices.Contains(job.Needs, "publish") {
				t.Error("the demo could be published although a test failed")
			}
			continue
		}
		if !slices.Contains(pipeline.Jobs["publish"].Needs, name) {
			t.Errorf("an image could be published although %s failed", name)
		}
		row := regexp.MustCompile("(?m)^\\| `"+name+"` \\|.*$").FindAllString(page, -1)
		if len(row) != 2 {
			t.Errorf("docs/code/pipelines.md must have %s in two tables: what it does, and which tests it runs", name)
			continue
		}
		for _, s := range job.Steps {
			for _, m := range tests.FindAllString(s.Run, -1) {
				if m = strings.TrimPrefix(m, "run "); !strings.Contains(row[1], "`"+m+"`") {
					t.Errorf("docs/code/pipelines.md doesn't say that %s runs %s", name, m)
				}
			}
		}
		// A variant is a word such as "ambient", or a set of settings, of which one gives it its name.
		for _, l := range job.Strategy.Matrix {
			for _, v := range l {
				values := []any{v}
				if set, ok := v.(map[string]any); ok {
					values = slices.Collect(maps.Values(set))
				}
				if !slices.ContainsFunc(values, func(v any) bool { return strings.Contains(page, fmt.Sprintf("| `%s (%v)` |", name, v)) }) {
					t.Errorf("docs/code/pipelines.md doesn't explain a variant of %s: %v", name, v)
				}
			}
		}
	}
}
