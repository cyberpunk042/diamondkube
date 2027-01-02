package guard

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

func TestProposeGitOpsRemediationValidation(t *testing.T) {
	t.Parallel()
	if _, err := ProposeGitOpsRemediation(t.Context(), "https://github.com/org/repo.git", ".", nil, ""); err == nil {
		t.Fatal("expected nil proposal rejection")
	}
	gp := &GitOpsProposal{PlanDigest: strings.Repeat("a", 64), Title: "t", Body: "b"}
	if _, err := ProposeGitOpsRemediation(t.Context(), "http://github.com/org/repo.git", ".", gp, ""); err == nil {
		t.Fatal("expected insecure http rejection")
	}
	if _, err := ProposeGitOpsRemediation(t.Context(), "https://github.com/org/repo.git", "../escape", gp, ""); err == nil {
		t.Fatal("expected path traversal rejection")
	}
	if _, err := ProposeGitOpsRemediation(t.Context(), "https://github.com/org/repo.git", ".git/hooks", gp, ""); err == nil {
		t.Fatal("expected .git folder rejection")
	}
}

// gitServer makes a repository with these files. The real git reaches it through a stand-in for SSH, which
// runs the command here instead of on a server.
func gitServer(t *testing.T, files map[string]string) (address string, git func(args ...string) string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in for SSH is a shell script")
	}
	top := t.TempDir()
	for k, v := range map[string]string{"GIT_CONFIG_GLOBAL": filepath.Join(top, "config"), "GIT_CONFIG_NOSYSTEM": "1", "GIT_SSH_VARIANT": "simple",
		"GIT_SSH_COMMAND": `f() { for x; do :; done; cd "$REPOS" && eval "git ${x#git-}"; }; f`, "REPOS": top} {
		t.Setenv(k, v)
	}
	run := func(dir string, args ...string) string {
		b, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, b)
		}
		return string(b)
	}
	run(top, "config", "--global", "user.name", "Test")
	run(top, "config", "--global", "user.email", "test@example.com")
	run(top, "init", "-q", "-b", "trunk", "work")
	work := filepath.Join(top, "work")
	for p, text := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(work, p)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(work, p), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/etc", filepath.Join(work, "outside")); err != nil {
		t.Fatal(err)
	}
	run(work, "add", "-A")
	run(work, "commit", "-qm", "first")
	run(top, "clone", "-q", "--bare", "work", "infra.git")
	return "git@git.example.com:infra.git", func(args ...string) string { return run(filepath.Join(top, "infra.git"), args...) }
}

const proposeApp = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: %n # the shop\nspec:\n  template:\n    spec:\n      containers:\n        - name: web\n          image: %i\n"

// appFile is a small definition of an app.
func appFile(name, image string) string {
	return strings.NewReplacer("%n", name, "%i", image).Replace(proposeApp)
}

// A fix lands in the file that defines the app, on a branch of its own, and only after a person has seen it.
func TestProposeFixes(t *testing.T) {
	address, git := gitServer(t, map[string]string{
		"base/api.yaml":      appFile("api", "api:1"),
		"base/newer.yml":     appFile("newer", "newer:2"),
		"dev/twice.yaml":     appFile("twice", "x"),
		"prod/twice.yaml":    appFile("twice", "x"),
		"charts/t.yaml":      "kind: Deployment\nmetadata: {name: {{ .Name }}}\n",
		"overlay/patch.yaml": "kind: Deployment\nmetadata: {name: api}\nspec: {replicas: 3}\n",
		"clever/cron.yaml":   "kind: Deployment\nmetadata: {name: clever}\nspec:\n  template:\n    spec:\n      containers: # these\n      - &web {name: web, image: x}\n",
	})
	fix := func(name string) Fix {
		b, err := yaml.Marshal(map[string]any{"kind": "Deployment", "metadata": map[string]any{"name": name}, "spec": map[string]any{"template": map[string]any{"spec": map[string]any{
			"containers": []any{map[string]any{"name": "web", "image": name + ":1@sha256:abc", "securityContext": map[string]any{"runAsNonRoot": true}}}}}}})
		if err != nil {
			t.Fatal(err)
		}
		return Fix{Namespace: "shop", Kind: "Deployment", Name: name, Patch: string(b), Changes: []Change{{Level: FixReady, Text: "It runs as an ordinary user."}, {Level: FixCheck, Text: "Files become read-only."}}}
	}
	fixes := []Fix{fix("api"), fix("newer"), fix("twice"), fix("clever"), fix("gone")}
	images := map[string]map[string]string{"shop/Deployment/api": {"web": "api:1"}, "shop/Deployment/newer": {"web": "newer:1"}}
	try := func(digest string) (*Proposal, error) {
		return propose(context.Background(), Proposal{Repository: address, Title: "Fix it", Text: fixesText(fixes)}, "fixes", digest, func(g clone) ([]string, error) {
			root, err := os.OpenRoot(g.dir)
			if err != nil {
				return nil, err
			}
			defer root.Close()
			return fixInFiles(root, fixes, images)
		})
	}
	p, err := try("")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Files, []string{"base/api.yaml", "base/newer.yml"}) || len(p.Left) != 5 {
		t.Errorf("files %q, left %q", p.Files, p.Left)
	}
	for _, want := range []string{"-          image: api:1\n+          image: api:1@sha256:abc\n+          securityContext:\n+            runAsNonRoot: true\n"} {
		if !strings.Contains(p.Diff, want) {
			t.Errorf("no %q in\n%s", want, p.Diff)
		}
	}
	if strings.Contains(p.Diff, "newer:1") || !strings.Contains(p.Text, "- [ ] Check first: Files") {
		t.Errorf("%s\n%s", p.Diff, p.Text)
	}
	if p.Pushed || strings.Contains(git("branch"), "diamondkube") {
		t.Error("it pushed before anyone agreed")
	}
	if _, err := try("something else"); err == nil || !strings.Contains(err.Error(), "look again") {
		t.Errorf("another difference: %v", err)
	}
	for range 2 { // a second time finds the branch
		q, err := try(p.Digest)
		if err != nil {
			t.Fatal(err)
		}
		if !q.Pushed || q.Link != "https://git.example.com/infra" {
			t.Errorf("%+v", q)
		}
	}
	if got := git("log", "--format=%an %s", p.Branch); got != "Test Fix it\nTest first\n" {
		t.Errorf("the branch has %q", got)
	}
	if got := git("show", p.Branch+":base/api.yaml"); !strings.Contains(got, "  name: api # the shop\n") {
		t.Errorf("the comment is gone:\n%s", got)
	}
	if got := git("log", "--format=%s", "trunk"); got != "first\n" {
		t.Errorf("the main branch has %q", got)
	}
	if got := git("show", "--format=", "--name-only", p.Branch); got != "base/api.yaml\nbase/newer.yml\n" {
		t.Errorf("the commit has %q", got)
	}
}

// An address may not hold a password, send one in the open, or start a program.
func TestAddressesOfRepositories(t *testing.T) {
	for address, ok := range map[string]bool{
		" https://github.com/me/infra ": true, "git@github.com:me/infra.git": true, "ssh://git@example.com:22/me/infra": true,
		"https://me:secret@github.com/me/infra": false, "https://token@github.com/me/infra": false, "http://example.com/x": false,
		"ext::sh -c id": false, "--upload-pack=id": false, "/etc": false, "file:///etc": false, "": false,
	} {
		if _, err := cleanAddress(address); (err == nil) != ok {
			t.Errorf("%q: %v", address, err)
		}
	}
}

// The link leads to a page where one click opens the request, or to the request that's there already.
func TestLinksToRequests(t *testing.T) {
	p := Proposal{Title: "A & B", Text: "one\ntwo", Branch: "diamondkube/fixes-1"}
	for _, x := range []struct {
		address, said, want string
		opened              bool
	}{
		{"git@github.com:me/infra.git", "", "https://github.com/me/infra/compare/main...diamondkube/fixes-1?body=one%0Atwo&quick_pull=1&title=A+%26+B", false},
		{"https://gitlab.com/me/infra.git", "remote: View merge request for x:\nremote:   https://gitlab.com/me/infra/-/merge_requests/7\n", "https://gitlab.com/me/infra/-/merge_requests/7", true},
		{"ssh://git@code.example.com:2222/me/infra", "remote: https://evil.example.com/x\nremote: https://code.example.com/me/infra/compare/main...x\n", "https://code.example.com/me/infra/compare/main...x", false},
		{"https://code.example.com/me/infra", "", "https://code.example.com/me/infra", false},
	} {
		if link, opened := requestLink(x.address, "main", x.said, p); link != x.want || opened != x.opened {
			t.Errorf("%s: %s %v", x.address, link, opened)
		}
	}
}

// A folder must stay inside the repository.
func TestProposeSetupStaysInside(t *testing.T) {
	c := &Cluster{}
	for _, folder := range []string{"..", "a/../../b", ".git/hooks", "a/.GIT"} {
		if _, err := c.ProposeSetup(t.Context(), &Record{}, "https://github.com/me/infra", folder, "", nil, ""); err == nil || !strings.Contains(err.Error(), "isn't a folder") {
			t.Errorf("%s: %v", folder, err)
		}
	}
}

// Real files of ours: whatever we would fix in them, only the lines of that fix change.
func TestEditRealFiles(t *testing.T) {
	files, err := filepath.Glob("../../demo/*.yaml")
	if err != nil || len(files) == 0 {
		t.Fatal(err)
	}
	n := 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		docs, err := readNodes(string(b))
		if err != nil {
			continue
		}
		for i, d := range docs {
			kind := ""
			for k := range kinds {
				if name := inside(d, "metadata", "name"); name != nil && isApp(d, k, name.Value) {
					kind = k
				}
			}
			if kind == "" {
				continue
			}
			spec := map[string]any{"containers": []any{map[string]any{"name": inside(d, append(podPath(kind), "containers")...).Content[0].Content[1].Value,
				"securityContext": map[string]any{"readOnlyRootFilesystem": true}, "volumeMounts": []any{map[string]any{"name": "t", "mountPath": "/t"}}}},
				"volumes": []any{map[string]any{"name": "t", "emptyDir": map[string]any{}}}}
			path := podPath(kind)
			var patch map[string]any
			for _, p := range slices.Backward(path) {
				patch = map[string]any{p: spec}
				spec = patch
			}
			text, err := editManifest(string(b), i, kind, patch)
			if err != nil {
				t.Errorf("%s, object %d: %v", f, i, err)
				continue
			}
			n++
			if gone := len(strings.Split(string(b), "\n")) - common(string(b), text); gone > 3 {
				t.Errorf("%s, object %d: %d lines changed", f, i, gone)
			}
		}
	}
	t.Log(n, "apps")
	if n < 5 {
		t.Errorf("only %d apps", n)
	}
}

// common counts the lines of a text that are still there, in the same order.
func common(before, after string) (n int) {
	rest := strings.Split(after, "\n")
	for l := range strings.SplitSeq(before, "\n") {
		if i := slices.Index(rest, l); i >= 0 {
			rest, n = rest[i+1:], n+1
		}
	}
	return n
}
