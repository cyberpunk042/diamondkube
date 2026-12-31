//go:build corpus

package rewrite

import (
	"cmp"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/yaml"
)

// report is what Kyverno's command line says about policies and objects.
type report struct {
	Results []struct {
		Policy, Rule, Result, Message string
		Resources                     []struct{ Kind, Namespace, Name string }
	}
}

// judge runs one version of Kyverno's command line on policies and objects.
func judge(cli, dir, policies string, more ...string) (report, error) {
	c := exec.Command(cli, append([]string{"apply", policies, "-r", "res.yaml", "-p", "--audit-warn=false"}, more...)...)
	c.Dir = dir
	var stderr strings.Builder
	c.Stderr = &stderr
	out, _ := c.Output() // it also fails when something is refused
	i := strings.Index(string(out), "apiVersion:")
	if i < 0 && strings.TrimSpace(string(out)) == "" && !strings.Contains(stderr.String(), "rror") {
		return report{}, nil // no object that the policy is about
	}
	if i < 0 {
		return report{}, fmt.Errorf("no report: %.900s %s", out, stderr.String())
	}
	var r report
	return r, yaml.Unmarshal(out[i:], &r)
}

// documents reads every object of a file of YAML, except what can't be read.
func documents(file string) (out []map[string]any) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil
	}
	d := yamlutil.NewYAMLOrJSONDecoder(strings.NewReader(string(b)), 4096)
	for {
		o := map[string]any{}
		if d.Decode(&o) != nil {
			return out
		}
		if len(o) > 0 {
			out = append(out, o)
		}
	}
}

func save(t *testing.T, file string, all []map[string]any) {
	var parts []string
	for _, o := range all {
		b, err := yaml.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, string(b))
	}
	if err := os.WriteFile(file, []byte(strings.Join(parts, "---\n")), 0o600); err != nil {
		t.Fatal(err)
	}
}

// cases collects old policies from a folder, each with the objects of its own tests, which lie in hidden
// folders next to it. It gives every case a folder.
func cases(t *testing.T, root string) (dirs []string) {
	var files []string
	if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && path != root && d.Name()[0] == '.' {
			return filepath.SkipDir
		}
		if strings.HasSuffix(path, ".yaml") {
			files = append(files, path)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	for _, f := range files {
		var old, res []map[string]any
		for _, o := range documents(f) {
			if strings.HasPrefix(text(o["apiVersion"]), "kyverno.io/") && (o["kind"] == "ClusterPolicy" || o["kind"] == "Policy") {
				old = append(old, o)
			}
		}
		if len(old) == 0 {
			continue
		}
		names := map[string]bool{}
		hidden, _ := filepath.Glob(filepath.Join(filepath.Dir(f), ".*"))
		for _, h := range hidden {
			_ = filepath.WalkDir(h, func(path string, _ fs.DirEntry, err error) error {
				if err != nil || !strings.HasSuffix(path, ".yaml") {
					return err
				}
				for _, o := range documents(path) {
					group := text(o["apiVersion"])
					m := object(o["metadata"])
					if o["kind"] == nil || m == nil || strings.HasPrefix(group, "cli.kyverno") || strings.HasPrefix(group, "chainsaw") || strings.HasPrefix(group, "kyverno.io") || strings.HasPrefix(group, "policies.kyverno") {
						continue
					}
					name := cmp.Or(text(m["name"]), "made")
					id := func() string { return text(o["kind"]) + "/" + text(m["namespace"]) + "/" + name }
					for names[id()] { // so that answers can be told apart
						name += fmt.Sprint("-", len(names))
					}
					names[id()], m["name"] = true, name
					res = append(res, o)
				}
				return nil
			})
		}
		// Some policies ask about the namespace, which the command line then wants to have.
		for _, o := range slices.Clone(res) {
			ns := text(object(o["metadata"])["namespace"])
			if id := "Namespace//" + ns; ns != "" && !names[id] {
				names[id] = true
				res = append(res, map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": map[string]any{"name": ns, "labels": map[string]any{"kubernetes.io/metadata.name": ns}}})
			}
		}
		dir := filepath.Join(work, fmt.Sprintf("%03d", len(dirs)))
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		save(t, filepath.Join(dir, "old.yaml"), old)
		save(t, filepath.Join(dir, "res.yaml"), res)
		src, _ := filepath.Rel(root, f)
		if err := os.WriteFile(filepath.Join(dir, "src"), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, dir)
	}
	return dirs
}

var autogen = regexp.MustCompile(`^autogen-(cronjob-)?`)

// TestCorpus rewrites real policies, and lets Kyverno itself be the judge: the last version that runs the
// old kind, and one that only runs the new kind, must say the same about the same objects.
func TestCorpus(t *testing.T) {
	work, before, after := os.Getenv("CORPUS"), os.Getenv("KYVERNO_OLD"), os.Getenv("KYVERNO_NEW")
	if work == "" || before == "" || after == "" {
		t.Fatal("needs CORPUS, KYVERNO_OLD and KYVERNO_NEW, see corpus.sh")
	}
	dirs := cases(t, work)
	if len(dirs) == 0 {
		t.Fatal("no policies in " + work)
	}
	var mu sync.Mutex
	var rules, rewritten, compared, refused, tried int
	reasons, where := map[string]int{}, map[string]string{}
	free := make(chan bool, 4)
	var wg sync.WaitGroup
	for _, f := range dirs {
		wg.Go(func() {
			free <- true
			defer func() { <-free }()
			dir := f
			if only := os.Getenv("ONLY"); only != "" && !slices.Contains(strings.Split(only, ","), filepath.Base(dir)) {
				return
			}
			src, _ := os.ReadFile(filepath.Join(dir, "src"))
			old := documents(filepath.Join(dir, "old.yaml"))
			var next []string
			var made []map[string]any
			whose := map[string]string{} // new policy to old policy/rule
			for _, p := range old {
				for _, r := range Policy(p, nil) {
					mu.Lock()
					rules++
					if r.Policies == nil {
						reasons[r.Does+": "+r.Why]++
						where[r.Does+": "+r.Why] = string(src)
					} else {
						rewritten++
					}
					mu.Unlock()
					for _, n := range r.Policies {
						made = append(made, n)
						m := n["metadata"].(map[string]any)
						whose[m["name"].(string)] = object(p["metadata"])["name"].(string) + "/" + r.Name
						y, err := yaml.Marshal(n)
						if err != nil {
							t.Error(err)
						}
						next = append(next, string(y))
					}
				}
			}
			if len(next) == 0 {
				return
			}
			_ = os.WriteFile(filepath.Join(dir, "new.yaml"), []byte(strings.Join(next, "---\n")), 0o600)
			if data, err := os.ReadFile(filepath.Join(dir, "res.yaml")); err != nil || len(data) < 10 {
				return
			}
			was, err := judge(before, dir, "old.yaml")
			if err != nil {
				if !strings.Contains(err.Error(), "panic") {
					t.Logf("%s: the old version gives %v", src, err)
				}
				return
			}
			is, err := judge(after, dir, "new.yaml")
			if err != nil {
				t.Errorf("%s (%s): %v", src, dir, err)
				return
			}
			bad := func(r report, name func(policy, rule string) string) map[string]string {
				out := map[string]string{}
				for _, x := range r.Results {
					if n := name(x.Policy, x.Rule); n != "" && (x.Result == "fail" || x.Result == "error" || x.Result == "warn") {
						for _, o := range x.Resources {
							out[n+" on "+o.Kind+" "+o.Namespace+"/"+o.Name] = x.Result + ": " + x.Message
						}
					}
				}
				return out
			}
			done := map[string]bool{}
			for _, w := range whose {
				done[w] = true
			}
			a := bad(was, func(p, r string) string {
				if n := p[strings.LastIndex(p, "/")+1:] + "/" + autogen.ReplaceAllString(r, ""); done[n] {
					return n
				}
				return ""
			})
			b := bad(is, func(p, _ string) string { return whose[p[strings.LastIndex(p, "/")+1:]] })
			// What the trial says without a cluster must be what Kyverno says.
			trial, err := NewTrial()
			if err != nil {
				t.Error(err)
				return
			}
			things := documents(filepath.Join(dir, "res.yaml"))
			spaces := map[string]map[string]any{}
			for _, o := range things {
				if o["kind"] == "Namespace" {
					spaces[text(object(o["metadata"])["name"])] = o
				}
			}
			for _, n := range made {
				rules := anyList(object(object(n["spec"])["matchConstraints"])["resourceRules"])
				if len(rules) != 1 || list(object(rules[0])["resources"])[0] != "pods" || n["kind"] != "ValidatingPolicy" || !slices.Contains(list(object(rules[0])["operations"]), "CREATE") {
					continue
				}
				id := whose[text(object(n["metadata"])["name"])]
				for _, o := range things {
					if o["kind"] != "Pod" {
						continue
					}
					ns := text(object(o["metadata"])["namespace"])
					no, _, err := trial.Refuses(n, o, spaces[ns])
					if err != nil {
						continue
					}
					mu.Lock()
					tried++
					mu.Unlock()
					key := id + " on Pod " + cmp.Or(ns, "default") + "/" + text(object(o["metadata"])["name"])
					if strings.Contains(b[key], "no such key: metadata") && strings.Contains(strings.Join(next, ""), "namespaceObject") {
						continue // as above
					}
					if _, says := b[key]; no && !says {
						t.Errorf("%s (%s): only the trial refuses %s", src, filepath.Base(dir), key)
					} else if says && !no && one(whose, id) {
						t.Errorf("%s (%s): the trial lets through %s: %s", src, filepath.Base(dir), key, b[key])
					}
				}
			}
			mu.Lock()
			compared += len(done)
			refused += len(a)
			mu.Unlock()
			for k, v := range a {
				if _, ok := b[k]; !ok {
					t.Errorf("%s (%s): only the old one refuses %s: %.300s", src, filepath.Base(dir), k, v)
				}
			}
			for k, v := range b {
				if strings.Contains(v, "no such key: metadata") && strings.Contains(strings.Join(next, ""), "namespaceObject") {
					continue // the command line doesn't know namespaces, a cluster does
				}
				if _, ok := a[k]; !ok {
					t.Errorf("%s (%s): only the new one refuses %s: %.300s", src, filepath.Base(dir), k, v)
				}
			}
		})
	}
	wg.Wait()
	t.Logf("%d rules, %d rewritten, %d compared, with %d refusals, and %d tries without a cluster", rules, rewritten, compared, refused, tried)
	var list []string
	for r, n := range reasons {
		list = append(list, fmt.Sprintf("%4d %s (%s)", n, r, where[r]))
	}
	slices.Sort(list)
	slices.Reverse(list)
	t.Log("not rewritten:\n" + strings.Join(list, "\n"))
}

// one tells whether an old rule became a single policy for pods, besides the one for "kubectl debug".
func one(whose map[string]string, rule string) bool {
	n := 0
	for name, of := range whose {
		if of == rule && !strings.HasSuffix(name, "-debug") {
			n++
		}
	}
	return n == 1
}

// Both versions of Kyverno agree with what rewrite_test.go says about its examples, also with exceptions.
func TestBothVersions(t *testing.T) {
	before, after := os.Getenv("KYVERNO_OLD"), os.Getenv("KYVERNO_NEW")
	for _, e := range examples {
		t.Run(e.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			policies, exception := e.next(t)
			save(t, filepath.Join(dir, "old.yaml"), []map[string]any{e.policy(t)})
			save(t, filepath.Join(dir, "new.yaml"), policies)
			save(t, filepath.Join(dir, "res.yaml"), e.objects(t))
			var old, now []string
			if exception != nil {
				save(t, filepath.Join(dir, "x-old.yaml"), []map[string]any{e.letIn(t)})
				save(t, filepath.Join(dir, "x-new.yaml"), []map[string]any{exception})
				old, now = []string{"--exception", "x-old.yaml"}, []string{"--exception", "x-new.yaml"}
			}
			for _, x := range []struct {
				cli, file string
				more      []string
			}{{before, "old.yaml", old}, {after, "new.yaml", now}} {
				r, err := judge(x.cli, dir, x.file, x.more...)
				if err != nil {
					t.Fatal(err)
				}
				var refused, want []string
				for _, res := range r.Results {
					if res.Result == "fail" || res.Result == "error" {
						for _, o := range res.Resources {
							refused = append(refused, o.Name)
						}
					}
				}
				for _, o := range e.objects(t) {
					if n := text(object(o["metadata"])["name"]); strings.HasPrefix(n, "bad") {
						want = append(want, n)
					}
				}
				if slices.Sort(refused); !slices.Equal(refused, want) {
					t.Errorf("%s refuses %q instead of %q", x.file, refused, want)
				}
			}
		})
	}
}
