package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	yamlv3 "go.yaml.in/yaml/v3"
	"sigs.k8s.io/yaml"
)

// Changes as a pull request. This uses the git that you already have, with your own rights. So DiamondKube
// needs no token, and it works with every place that keeps repositories.

// gitProtocols are the ways to reach a repository. The others send passwords in the open, or run programs.
const gitProtocols = "https:ssh"

// maxDiff is how much of a difference the page shows. A person can read the rest on the branch.
const maxDiff = 400_000

// Proposal is a change to a repository, for people to review.
type Proposal struct {
	Repository string   `json:"repository"`
	Branch     string   `json:"branch"`
	Title      string   `json:"title"`
	Text       string   `json:"text"`
	Diff       string   `json:"diff"`  // empty if there's nothing to change
	Files      []string `json:"files"` // what it changes
	Left       []string `json:"left"`  // what it couldn't change, and why
	Digest     string   `json:"digest"`
	Pushed     bool     `json:"pushed"`
	Link       string   `json:"link,omitempty"` // where to open the pull request, or to see it
	Opened     bool     `json:"opened"`         // it's there already
}

// clone is a copy of a repository that only lives for a moment.
type clone struct{ dir, address string }

// git runs one command in the copy. It never asks for a password, because nobody would see the question.
func (g clone) git(ctx context.Context, args ...string) (out, said string, err error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", g.dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL="+gitProtocols, "GIT_LFS_SKIP_SMUDGE=1", "LC_ALL=C")
	if os.Getenv("GIT_SSH_COMMAND") == "" {
		cmd.Env = append(cmd.Env, "GIT_SSH_COMMAND=ssh -o BatchMode=yes")
	}
	var a, b bytes.Buffer
	cmd.Stdout, cmd.Stderr = &a, &b
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	if errors.Is(err, exec.ErrNotFound) {
		return "", "", errors.New("this needs git on your computer")
	}
	if err != nil {
		text := strings.TrimSpace(b.String())
		err = fmt.Errorf("git %s: %w. It says: %s", args[0], err, text[max(0, len(text)-600):])
	}
	return a.String(), b.String(), err
}

// cleanAddress refuses what isn't an ordinary address of a repository.
func cleanAddress(address string) (string, error) {
	address = strings.TrimSpace(address)
	if u, err := url.Parse(address); err == nil && u.User != nil {
		if _, secret := u.User.Password(); secret || u.Scheme != "ssh" {
			return "", errors.New("leave the password out of the address. Git uses the one that you set up for it")
		}
	}
	if strings.HasPrefix(address, "http://") {
		return "", errors.New("this address sends your password without encryption. Use https:// or SSH")
	}
	if !gitAddress.MatchString(address) {
		return "", errors.New("write the address like https://github.com/me/infra or git@github.com:me/infra.git")
	}
	return address, nil
}

// propose copies a repository, lets change edit the copy, and shows the difference. Only with the digest of
// what a person has seen, it pushes that as a branch of its own.
func propose(ctx context.Context, p Proposal, name, digest string, change func(g clone) (left []string, err error)) (*Proposal, error) {
	address, err := cleanAddress(p.Repository)
	if err != nil {
		return nil, err
	}
	p.Repository = address
	top, err := os.MkdirTemp("", "diamondkube-git-")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(top) }()
	g := clone{top, address}
	// Links in the repository become plain files, so nothing can lead us out of the copy.
	if _, _, err := g.git(ctx, "clone", "-q", "--depth", "1", "-c", "core.symlinks=false", "-c", "core.autocrlf=false", "--", address, "copy"); err != nil {
		return nil, err
	}
	g.dir = filepath.Join(top, "copy")
	if _, _, err := g.git(ctx, "rev-parse", "--verify", "-q", "HEAD"); err != nil {
		return nil, errors.New("this repository is empty. Put a first commit in it, so that there is something to compare with")
	}
	if p.Left, err = change(g); err != nil {
		return nil, err
	}
	if _, _, err := g.git(ctx, "add", "-A"); err != nil {
		return nil, err
	}
	if p.Diff, _, err = g.git(ctx, "diff", "--cached", "--no-color", "--no-ext-diff", "--no-textconv"); err != nil {
		return nil, err
	}
	p.Digest = fmt.Sprintf("%x", sha256.Sum256([]byte(p.Repository+"\n"+p.Diff)))
	if len(p.Diff) > maxDiff {
		p.Diff = p.Diff[:strings.LastIndex(p.Diff[:maxDiff], "\n")+1] + "…and more\n"
	}
	names, _, err := g.git(ctx, "diff", "--cached", "--name-only", "-z")
	if err != nil {
		return nil, err
	}
	p.Files = strings.FieldsFunc(names, func(r rune) bool { return r == 0 })
	if len(p.Files) == 0 {
		return &p, nil
	}
	p.Branch = "diamondkube/" + name + "-" + p.Digest[:8] // the same change gives the same branch
	if digest == "" {
		return &p, nil
	}
	if digest != p.Digest {
		return nil, errors.New("this isn't what you saw any more. The repository or your cluster changed, so look again")
	}
	there, _, err := g.git(ctx, "ls-remote", "--heads", "origin", "refs/heads/"+p.Branch)
	if err != nil {
		return nil, err
	}
	base, _, err := g.git(ctx, "rev-parse", "--abbrev-ref", "HEAD")
	if err != nil {
		return nil, err
	}
	said := ""
	if there == "" {
		if _, _, err := g.git(ctx, "commit", "-q", "-m", p.Title, "-m", p.Text); err != nil {
			return nil, err
		}
		args := []string{"push"}
		if host, _, _ := strings.Cut(strings.TrimPrefix(repositoryPage(address), "https://"), "/"); strings.Contains(host, "gitlab") { // it can open one by itself
			args = append(args, "-o", "merge_request.create", "-o", "merge_request.title="+p.Title, "-o", "merge_request.target="+strings.TrimSpace(base))
		}
		if _, said, err = g.git(ctx, append(args, "origin", "HEAD:refs/heads/"+p.Branch)...); err != nil {
			return nil, err
		}
	}
	p.Pushed = true
	p.Link, p.Opened = requestLink(address, strings.TrimSpace(base), said, p)
	return &p, nil
}

// repositoryPage is the page of a repository, or "" if it has none that we know.
func repositoryPage(address string) string {
	if m := regexp.MustCompile(`^(?:ssh://)?(?:[A-Za-z0-9_.-]+@)([A-Za-z0-9.-]+)(?::\d+)?[:/](.+)$`).FindStringSubmatch(address); m != nil {
		address = "https://" + m[1] + "/" + m[2]
	}
	if !strings.HasPrefix(address, "https://") {
		return ""
	}
	return strings.TrimSuffix(strings.TrimSuffix(address, "/"), ".git")
}

var webAddress = regexp.MustCompile(`https://[^\s"'<>]+`)

// requestLink finds the page where the pull request is, or where one click opens it. Most servers print it
// after a push. We only believe an address at the same place as the repository.
func requestLink(address, base, said string, p Proposal) (link string, opened bool) {
	page := repositoryPage(address)
	home, err := url.Parse(page)
	if err != nil || page == "" {
		return "", false
	}
	if home.Host == "github.com" {
		q := url.Values{"quick_pull": {"1"}, "title": {p.Title}, "body": {p.Text}}
		return page + "/compare/" + url.PathEscape(base) + "..." + p.Branch + "?" + q.Encode(), false
	}
	for _, l := range webAddress.FindAllString(said, -1) {
		if u, err := url.Parse(l); err == nil && u.Host == home.Host {
			return l, regexp.MustCompile(`/merge_requests/\d+$`).MatchString(u.Path)
		}
	}
	return page, false
}

// ProposeGitOpsRemediation writes a GitOpsProposal's JSON and Markdown summary into a repository
// folder on a digest-named branch. Without confirmDigest, it only computes the diff and digest.
func ProposeGitOpsRemediation(ctx context.Context, address, folder string, gp *GitOpsProposal, confirmDigest string) (*Proposal, error) {
	return ProposeGitOpsRemediationWithArtifacts(ctx, address, folder, gp, nil, confirmDigest)
}

// ProposeGitOpsRemediationWithArtifacts writes a full GitOpsArtifactSet (rendered Kubernetes policy
// YAML, Kustomize index, optional Flux Kustomization, and summary JSON/Markdown) into a repository
// folder on a digest-named branch. Without confirmDigest, it only computes the diff and digest.
func ProposeGitOpsRemediationWithArtifacts(ctx context.Context, address, folder string, gp *GitOpsProposal, artifacts *GitOpsArtifactSet, confirmDigest string) (*Proposal, error) {
	if gp == nil || !validFingerprint(gp.PlanDigest) {
		return nil, errors.New("GitOps remediation push requires a valid GitOpsProposal")
	}
	folder = filepath.FromSlash(strings.Trim(strings.TrimSpace(folder), "/"))
	if folder == "" {
		folder = "."
	}
	if !filepath.IsLocal(folder) || slices.Contains(strings.Split(strings.ToLower(filepath.ToSlash(folder)), "/"), ".git") {
		return nil, fmt.Errorf("%q isn't a folder inside the repository", folder)
	}
	if artifacts == nil {
		var err error
		if artifacts, err = BuildGitOpsArtifacts(gp, nil, nil); err != nil {
			return nil, err
		}
	}
	p := Proposal{
		Repository: address,
		Title:      gp.Title,
		Text:       gp.Body,
	}
	return propose(ctx, p, "remediate", confirmDigest, func(g clone) ([]string, error) {
		if err := WriteGitOpsArtifacts(filepath.Join(g.dir, folder), artifacts); err != nil {
			return nil, err
		}
		return nil, nil
	})
}

// ProposeSetup puts a setup into a folder of a repository. Without a digest, it only shows the difference.
func (c *Cluster) ProposeSetup(ctx context.Context, r *Record, address, folder, saved string, fixes []Fix, digest string) (*Proposal, error) {
	folder = filepath.FromSlash(strings.Trim(strings.TrimSpace(folder), "/"))
	if folder == "" {
		folder = "."
	}
	if !filepath.IsLocal(folder) || slices.Contains(strings.Split(strings.ToLower(filepath.ToSlash(folder)), "/"), ".git") {
		return nil, fmt.Errorf("%q isn't a folder inside the repository", folder)
	}
	patches, err := allFixes(saved, fixes)
	if err != nil {
		return nil, err
	}
	p := Proposal{Repository: address, Title: "Protect the cluster with DiamondKube",
		Text: fmt.Sprintf("The rules that protect this cluster, as files: %s.\n\nThey're on in the cluster already. Its README says how to apply them to a new one, and what to do with Argo CD or Flux.\n\n`diamondkube check` in that folder tells whether they still hold.", folderWords(folder))}
	return propose(ctx, p, "setup", digest, func(g clone) ([]string, error) {
		dir := filepath.Join(g.dir, folder)
		files, err := c.setupFiles(ctx, r, patches, repositoryOf(ctx, dir))
		if err != nil {
			return nil, err
		}
		_, err = exportTo(dir, files, true)
		return nil, err
	})
}

// folderWords names a folder in a sentence.
func folderWords(folder string) string {
	if folder == "." {
		return "at the top of the repository"
	}
	return "in the folder `" + filepath.ToSlash(folder) + "`"
}

// manifest is one app that a repository defines.
type manifest struct {
	file string
	at   int // which object of the file
	ns   string
}

// ProposeFixes puts fixes into the files that define the apps. Without a digest, it only shows the difference.
func (c *Cluster) ProposeFixes(ctx context.Context, address string, fixes []Fix, digest string) (*Proposal, error) {
	fixes = slices.DeleteFunc(slices.Clone(fixes), func(x Fix) bool { return x.Patch == "" })
	if len(fixes) == 0 {
		return nil, errors.New("there are no fixes. Write them in step 4 first")
	}
	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	images := map[string]map[string]string{} // what runs now, for each app and container
	for _, w := range ws {
		m := map[string]string{}
		if spec, err := podSpec(w); err == nil {
			for _, ct := range slices.Concat(spec.InitContainers, spec.Containers) {
				m[ct.Name] = ct.Image
			}
		}
		images[w.Namespace+"/"+w.Kind+"/"+w.Name] = m
	}
	p := Proposal{Repository: address, Title: "Fix weak settings of our apps", Text: fixesText(fixes)}
	return propose(ctx, p, "fixes", digest, func(g clone) (left []string, err error) {
		root, err := os.OpenRoot(g.dir)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		return fixInFiles(root, fixes, images)
	})
}

// fixesText is what reviewers read first.
func fixesText(fixes []Fix) string {
	b := &strings.Builder{}
	b.WriteString("DiamondKube looked at how these apps run, and wrote only what must change. Nothing was applied to the cluster.\n")
	for i, x := range fixes {
		if i == 12 { // the address of the page holds all of this
			fmt.Fprintf(b, "\n…and %d more apps.\n", len(fixes)-i)
			break
		}
		fmt.Fprintf(b, "\n**%s** in %s\n", x.Name, x.Namespace)
		for _, ch := range x.Changes {
			switch ch.Level {
			case FixReady:
				fmt.Fprintf(b, "- %s\n", ch.Text)
			case FixCheck:
				fmt.Fprintf(b, "- [ ] Check first: %s\n", ch.Text)
			}
		}
	}
	if s := b.String(); len(s) > 4000 {
		return s[:strings.LastIndex(s[:4000], "\n")] + "\n\n…and more. The changes themselves show everything.\n"
	}
	return b.String()
}

// fixInFiles puts each fix into the file that defines the app. It returns the ones that it couldn't.
func fixInFiles(root *os.Root, fixes []Fix, images map[string]map[string]string) (left []string, err error) {
	texts, found := map[string]string{}, map[string][]manifest{}
	err = fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && d.Name() == ".git" {
			return fs.SkipDir
		}
		if ext := filepath.Ext(p); !d.Type().IsRegular() || ext != ".yaml" && ext != ".yml" {
			return nil
		}
		if i, err := d.Info(); err != nil || i.Size() > 1<<20 {
			return err
		}
		b, err := root.ReadFile(p)
		if err != nil {
			return err
		}
		docs, err := readNodes(string(b))
		if err != nil {
			return nil // a template of Helm, for example
		}
		for i, n := range docs {
			k, name := inside(n, "kind"), inside(n, "metadata", "name")
			if k == nil || name == nil || !isApp(n, k.Value, name.Value) {
				continue
			}
			m := manifest{file: p, at: i}
			if ns := inside(n, "metadata", "namespace"); ns != nil {
				m.ns = ns.Value
			}
			texts[p] = string(b)
			found[k.Value+"/"+name.Value] = append(found[k.Value+"/"+name.Value], m)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	changed := map[string]bool{}
	for _, x := range fixes {
		app := x.Name + " in " + x.Namespace
		all := found[x.Kind+"/"+x.Name]
		here := slices.DeleteFunc(slices.Clone(all), func(m manifest) bool { return m.ns != x.Namespace })
		if len(here) == 0 { // Kustomize and Argo CD can add the namespace later
			here = slices.DeleteFunc(slices.Clone(all), func(m manifest) bool { return m.ns != "" })
		}
		switch len(here) {
		case 0:
			left = append(left, app+": no file here defines it. A Helm chart needs the change in its values")
			continue
		case 1:
		default:
			var files []string
			for _, m := range here {
				files = append(files, m.file)
			}
			left = append(left, app+": more than one file defines it, "+few3(files))
			continue
		}
		var patch map[string]any
		if err := yaml.Unmarshal([]byte(x.Patch), &patch); err != nil {
			return nil, err
		}
		m := here[0]
		docs, err := readNodes(texts[m.file])
		if err != nil {
			return nil, err
		}
		if skipped := keepImages(docs[m.at], x.Kind, patch, images[x.Namespace+"/"+x.Kind+"/"+x.Name]); len(skipped) > 0 {
			left = append(left, app+": the image of "+few3(skipped)+" isn't the one that runs, so it stays as it is")
		}
		text, err := editManifest(texts[m.file], m.at, x.Kind, patch)
		if errors.Is(err, errTooClever) {
			left = append(left, app+": "+m.file+" is written in a way that we can't change safely")
			continue
		}
		if err != nil {
			return nil, err
		}
		changed[m.file] = changed[m.file] || text != texts[m.file]
		texts[m.file] = text
	}
	for _, p := range slices.Sorted(maps.Keys(changed)) {
		if changed[p] {
			i, err := root.Stat(p)
			if err != nil {
				return nil, err
			}
			if err := root.WriteFile(p, []byte(texts[p]), i.Mode().Perm()); err != nil {
				return nil, err
			}
		}
	}
	return left, nil
}

// keepImages takes a new image out of a patch if the file names another one than what runs now. The file may be
// newer, or a tool fills in the real name. Ours would then be a step back.
func keepImages(n *yamlv3.Node, kind string, patch map[string]any, running map[string]string) (skipped []string) {
	path := podPath(kind)
	pod := patch
	for _, f := range path {
		pod, _ = pod[f].(map[string]any)
	}
	for _, field := range []string{"initContainers", "containers"} {
		items, _ := pod[field].([]any)
		l := inside(n, append(slices.Clone(path), field)...)
		for _, x := range items {
			ct, _ := x.(map[string]any)
			if ct["image"] == nil || l == nil {
				continue
			}
			for _, have := range l.Content {
				name, image := inside(have, "name"), inside(have, "image")
				if name != nil && image != nil && name.Value == ct["name"] && image.Value != running[name.Value] && image.Value != ct["image"] {
					delete(ct, "image")
					skipped = append(skipped, name.Value)
				}
			}
		}
	}
	return skipped
}
