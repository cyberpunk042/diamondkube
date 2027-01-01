package guard

import (
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

// What happens to a file of an export.
const (
	FileNew     = "new"
	FileChanged = "changed"
	FileSame    = "same"
	FileGone    = "gone"   // from an earlier export, and not needed any more
	FileEdited  = "edited" // someone else wrote or changed it, so it stays
)

// ExportFile is one file of an export, and what happens to it.
type ExportFile struct {
	Path  string `json:"path"`
	State string `json:"state"`
}

// lockFile remembers what the last export wrote. That's how edits by others are recognised.
const lockFile = "diamondkube.lock"

const exportHeader = "# Written by DiamondKube. To change it, use the wizard, save, and export again.\n"

// chart is a Helm chart that the cluster runs.
type chart struct{ version, release, namespace string }

// charts reads which charts are installed from the labels they put on their own objects.
// Helm's own records say more, but they can hold passwords.
func (c *Cluster) charts(ctx context.Context) (map[string]chart, error) {
	l, err := c.kube.AppsV1().Deployments("").List(ctx, metav1.ListOptions{LabelSelector: "helm.sh/chart"})
	if err != nil {
		return nil, fmt.Errorf("list deployments: %w", err)
	}
	out := map[string]chart{}
	for _, d := range l.Items {
		label := d.Labels["helm.sh/chart"]
		for _, name := range []string{"kyverno", "kubearmor-operator", "tetragon", "trivy-operator"} {
			if v, ok := strings.CutPrefix(label, name+"-"); ok && v != "" && v[0] >= '0' && v[0] <= '9' {
				// A label can't hold a plus sign, so Helm charts write an underscore.
				out[name] = chart{strings.ReplaceAll(v, "_", "+"), d.Labels["app.kubernetes.io/instance"], d.Namespace}
			}
		}
	}
	return out, nil
}

// standardPolicies reads which of Kyverno's standard policies are there: the highest level that is
// complete, and the highest that also blocks.
func (c *Cluster) standardPolicies(ctx context.Context) (found map[string]unstructured.Unstructured, installed, blocking int, err error) {
	found = map[string]unstructured.Unstructured{}
	_, err = c.each(ctx, policyGVR, func(o unstructured.Unstructured) {
		if strings.HasPrefix(o.GetAnnotations()["policies.kyverno.io/category"], chartCategory) {
			found[o.GetName()] = o
		}
	})
	for _, level := range []int{LevelBaseline, LevelIntermediary} {
		has, deny := true, true
		for _, n := range chartPolicies[level] {
			o, ok := found[n]
			has, deny = has && ok, deny && ok && blocks(&o)
		}
		if has && installed == level-1 {
			installed = level
		}
		if deny && blocking == level-1 {
			blocking = level
		}
	}
	return found, installed, blocking, err
}

// installScript lists the tools this cluster has, for building it again somewhere else.
func (c *Cluster) installScript(ctx context.Context) (string, error) {
	charts, err := c.charts(ctx)
	if err != nil {
		return "", err
	}
	kyverno, err := c.kyverno(ctx)
	if err != nil {
		return "", err
	}
	k, armor, err := c.keeper(ctx)
	if err != nil {
		return "", err
	}
	_, installed, blocking, err := c.standardPolicies(ctx)
	if err != nil {
		return "", err
	}
	b := &strings.Builder{}
	b.WriteString(`#!/bin/sh
# Written by DiamondKube. Installs the tools that your policies need, on a new cluster.
# A tool that is already there is left alone.
#
# It can't know which settings you changed. To see them: helm get values NAME -n NAMESPACE
set -eu

# install NAME NAMESPACE [options of helm install]
install() {
  name=$1 namespace=$2
  shift 2
  if helm status "$name" -n "$namespace" >/dev/null 2>&1; then
    echo "$name is already installed"
  else
    helm install "$name" "$@" -n "$namespace" --create-namespace --wait
  fi
}
`)
	add := func(name, title, namespace, app, source string) {
		x, known := charts[name]
		if x.release == "" {
			x.release = name
		}
		if x.namespace == "" {
			x.namespace = namespace
		}
		fmt.Fprintf(b, "\n# %s\n", title)
		version := ""
		if known {
			version = " --version " + x.version
		} else {
			fmt.Fprintf(b, "# It wasn't installed with this chart, so we don't know the chart's version. Your cluster runs %s.\n", app)
		}
		fmt.Fprintf(b, "install %s %s %s%s\n", x.release, x.namespace, source, version)
	}
	some := false
	if kyverno.Installed {
		some = true
		add("kyverno", "Kyverno", "kyverno", "Kyverno "+kyverno.Version, "oci://ghcr.io/kyverno/charts/kyverno")
	}
	if installed > LevelNone {
		level, action, note := "baseline", "Audit", "They only report."
		if installed == LevelIntermediary {
			level = "restricted"
		}
		if blocking == installed {
			action, note = "Enforce", "They block."
		}
		version := ""
		if strings.HasPrefix(kyverno.Version, policiesChartFor) {
			version = " --version " + policiesChartVersion
		}
		fmt.Fprintf(b, "\n# Kyverno's standard policies. %s\ninstall kyverno-policies kyverno %s%s --set podSecurityStandard=%s --set validationFailureAction=%s\n", note, policiesChart, version, level, action)
	}
	if armor.Installed && k == tetragon {
		some = true
		add("tetragon", "Tetragon", "kube-system", "Tetragon "+armor.Version, "tetragon --repo https://helm.cilium.io "+tetragonLogs)
	} else if armor.Installed {
		some = true
		add("kubearmor-operator", "KubeArmor", "kubearmor", "KubeArmor "+armor.Version,
			"kubearmor-operator --repo https://kubearmor.github.io/charts --version 1.7.8 --set autoDeploy=true --set kubearmorConfig.enableStdOutAlerts=true")
	}
	if _, ok := charts["trivy-operator"]; ok {
		some = true
		source := trivyChart
		if charts["trivy-operator"].version == trivyChartVersion { // the exact copies that we know
			source += " \\\n  " + strings.Join(trivySettings, " \\\n  ") + " \\\n "
		}
		add("trivy-operator", "Trivy Operator", "trivy-system", "", source)
	}
	if !some {
		b.WriteString("\necho 'There were no tools to install.'\n")
	}
	return b.String(), nil
}

// facetOf says which side of the diamond a policy belongs to.
func facetOf(o *unstructured.Unstructured) string {
	rule := strings.TrimPrefix(o.GetName(), policyPrefix)
	switch {
	case strings.HasSuffix(o.GetKind(), "NetworkPolicy"), o.GetKind() == "GeneratingPolicy", o.GetKind() == "HTTPRoute", o.GetKind() == "Ingress",
		o.GetKind() == "Namespace", o.GetNamespace() == egressSpace:
		return "network"
	case keeperOf(o) != nil:
		return "running"
	case o.GetKind() == "AuthorizationPolicy", o.GetKind() == "PeerAuthentication", byLinkerd(o):
		return "identity"
	case strings.HasPrefix(rule, exploitedRule), strings.HasPrefix(rule, scannedRule):
		return "vulnerabilities"
	case o.GetKind() == "ImageValidatingPolicy", strings.HasPrefix(rule, "fixed-image-version"), strings.HasPrefix(rule, knownRule), strings.HasPrefix(rule, signedRule):
		return "images"
	}
	return "starting"
}

// exportFiles makes the files for a saved setup. The same setup always gives the same files.
func exportFiles(r *Record, install string, fixes, watcher map[string]string, argo map[string]any) (map[string]string, error) {
	if len(r.Policies) == 0 {
		return nil, errors.New("your saved setup has no policies, so there's nothing to export")
	}
	b, err := yaml.Marshal(r)
	if err != nil {
		return nil, err
	}
	out := map[string]string{"diamondkube.yaml": recordHeader + string(b), "tools/install.sh": install}
	var policies, spaces []string
	for _, o := range r.policies() {
		for _, s := range []string{o.GetName(), o.GetNamespace()} {
			if strings.ContainsAny(s, `/\`) || s == ".." || s == "." {
				return nil, fmt.Errorf("unexpected name %q", s)
			}
		}
		if argo != nil && closes(o) { // what stays open comes first, so that nothing is cut off in between
			o = o.DeepCopy()
			a := o.GetAnnotations()
			if a == nil {
				a = map[string]string{}
			}
			a[argoWave] = "1"
			o.SetAnnotations(a)
		}
		b, err := yaml.Marshal(o.Object)
		if err != nil {
			return nil, err
		}
		p := path.Join("policies", facetOf(o), o.GetNamespace(), o.GetName()+".yaml")
		if isLock(o) { // Kubernetes' own copy, and what switches it on, have the same name as Kyverno's rule
			p = path.Join("policies", facetOf(o), "kubernetes", o.GetName()+map[string]string{lockBindKind: "-on"}[o.GetKind()]+".yaml")
		}
		if _, twice := out[p]; twice {
			return nil, fmt.Errorf("two policies are called %s", p)
		}
		out[p] = exportHeader + string(b)
		policies = append(policies, p)
		if ns := o.GetNamespace(); ns != "" && !slices.Contains(spaces, ns) {
			spaces = append(spaces, ns)
		}
	}
	slices.Sort(policies)
	slices.Sort(spaces)
	if r.Answers.refusesExploited() && len(watcher) == 0 { // otherwise it comes with the watcher
		text, err := refusedListFile(r.Answers.Name)
		if err != nil {
			return nil, err
		}
		const p = "policies/vulnerabilities/list.yaml"
		out[p] = exportHeader + text
		policies = append([]string{p}, policies...)
	}
	if r.Answers.scansFirst() {
		text, err := gateFile(r.Answers.Name)
		if err != nil {
			return nil, err
		}
		if len(watcher) > 0 { // it already brings the namespace
			_, text, _ = strings.Cut(text, "---\n")
		}
		const p = "policies/vulnerabilities/scanned.yaml"
		out[p] = exportHeader + text
		policies = append([]string{p}, policies...)
	}
	all := map[string]any{"apiVersion": "kustomize.config.k8s.io/v1beta1", "kind": "Kustomization"}
	for p, text := range watcher {
		out[p] = text
		if p == watcherFile || p == monitoringFile {
			policies = append(policies, p)
		}
	}
	brand := cmp.Or(r.Answers.Name, brandDefault)
	setupName := WatcherSetup
	if brand != brandDefault {
		setupName = brand + "-" + strings.TrimPrefix(WatcherSetup, brandDefault+"-")
	}
	if len(watcher) > 0 {
		slices.Sort(policies)
		// The watcher compares the cluster with the same file.
		file := setupKey
		if len(out[setupKey]) > 150<<10 { // kubectl apply also keeps a copy, with room for 256 KB
			b, err := pack([]byte(out[setupKey]))
			if err != nil {
				return nil, err
			}
			file, out[packedKey] = packedKey, string(b)
		}
		all["configMapGenerator"] = []any{map[string]any{"name": setupName, "namespace": brand, "files": []any{file},
			"options": map[string]any{"disableNameSuffixHash": true, "labels": map[string]any{managedByLabel: managedBy}}}}
	}
	all["resources"] = policies
	k, err := yaml.Marshal(all)
	if err != nil {
		return nil, err
	}
	out["kustomization.yaml"] = exportHeader + string(k)
	for name, text := range fixes {
		out["fixes/"+name] = text
	}
	if argo != nil {
		b, err := yaml.Marshal(argo)
		if err != nil {
			return nil, err
		}
		out[argoFile] = exportHeader + string(b)
	}
	out["README.md"] = exportReadme(spaces, len(fixes), watcher, argo, out[packedKey] != "", brand)
	if r.Answers.refusesExploited() {
		how := "The watcher fills it within minutes, once the scanner has looked at your apps."
		if len(watcher) == 0 {
			how = "Run the wizard there to fill it, or start the watcher, which also keeps it up to date."
		}
		out["README.md"] += "- The list of refused images isn't in here, because it changes with every scan. On a new cluster it starts empty, and refuses nothing. " + how + "\n"
	}
	if r.Answers.scansFirst() {
		how := "The watcher fills it."
		if len(watcher) == 0 {
			how = "**Start the watcher there.** It fills the list, and lets new pods start after their scan. Nothing else does."
		}
		out["README.md"] += "- New images wait for their scan. The list of scanned ones isn't in here. On a new cluster it starts empty, and as long as it's empty nothing waits. " + how + "\n"
	}
	return out, nil
}

// exportReadme explains the exported folder, for the colleague who finds it in Git.
func exportReadme(spaces []string, fixes int, watcher map[string]string, argo map[string]any, packed bool, brand string) string {
	b := &strings.Builder{}
	b.WriteString(`# Kubernetes protection

Written by [DiamondKube](https://github.com/cyberpunk042/diamondkube).

| Path | What it is |
|---|---|
| ` + "`diamondkube.yaml`" + ` | Your answers, and the policies as your cluster keeps them. ` + "`diamondkube check`" + ` reads it |
| ` + "`tools/install.sh`" + ` | Installs the tools that the policies need, on a new cluster |
| ` + "`policies/`" + ` | The policies, by the side of your cluster that they protect |
| ` + "`kustomization.yaml`" + ` | All the policies together, for kubectl, Argo CD or Flux |
| ` + "`diamondkube.lock`" + ` | What the last export wrote, so that DiamondKube never overwrites your edits |
`)
	if fixes > 0 {
		b.WriteString("| `fixes/` | Patches for your apps. They belong with the apps themselves, so `kustomization.yaml` leaves them out |\n")
	}
	if len(watcher) > 0 {
		b.WriteString("| `watcher/` | The watcher, which checks by itself and tells you |\n")
		if watcher[monitoringFile] != "" {
			b.WriteString("| `monitoring/` | Alert rules for Prometheus, and a dashboard for Grafana |\n")
		} else {
			b.WriteString("| `monitoring/` | Alert rules and a dashboard, to load into Prometheus and Grafana yourself. `kustomization.yaml` leaves them out |\n")
		}
	}
	if packed {
		b.WriteString("| `diamondkube.yaml.gz` | The same file, packed so that it fits in the cluster. The watcher reads this one |\n")
	}
	if argo != nil {
		b.WriteString("| `argocd/` | Tells Argo CD to keep the cluster like this folder. `kustomization.yaml` leaves it out |\n")
	}
	b.WriteString("\n## Use it\n\n1. On a new cluster, install the tools: `sh tools/install.sh`\n")
	if len(spaces) > 0 {
		fmt.Fprintf(b, "2. Some policies protect one namespace, so these must exist: `%s`\n", strings.Join(spaces, "`, `"))
	} else {
		b.WriteString("2. None of the policies need a namespace of their own.\n")
	}
	b.WriteString("3. See what would change, then apply it:\n\n```sh\nkubectl diff -k .\nkubectl apply -k .\n```\n\n" +
		argoHelp(argo) +
		"## Check it\n\n```sh\ndiamondkube check -file diamondkube.yaml\n```\n\n" +
		"This works for the cluster that the setup was saved for. On another cluster, run the wizard there and save.\n\n" +
		secretHelp(watcher, brand) + "## Good to know\n\n" +
		"- To remove a policy, turn it off in the wizard too. `kubectl apply` doesn't delete what's no longer here.\n" +
		"- There are no secrets in here. But it does show your apps' names and what protects them, so think twice before making it public.\n")
	return b.String()
}

// argoHelp is the part of the folder's README about Argo CD.
func argoHelp(argo map[string]any) string {
	if argo == nil {
		return "With Argo CD or Flux, point it at this folder instead.\n\n"
	}
	change := ""
	if address, _, _ := unstructured.NestedString(argo, "spec", "source", "repoURL"); address == noRepo {
		change = "First put your repository's address, and this folder's place in it, into `" + argoFile + "`. "
	}
	return "## With Argo CD\n\n" + change + "Commit and push this folder, then run this once:\n\n```sh\nkubectl apply -f " + argoFile + "\n```\n\n" +
		"- Argo CD applies the folder, and puts back what someone changes or deletes in the cluster. It also deletes a policy that you delete here.\n" +
		"- It adds the rules that open something first, and the ones that close last.\n" +
		"- **From then on, change things here.** If you turn on something else in the wizard, Argo CD undoes it until you save, export, commit and push.\n" +
		"- If the repository is private, Argo CD needs its own access to it.\n\n"
}

// secretHelp is the part of the folder's README about the one thing that isn't in the folder.
func secretHelp(watcher map[string]string, brand string) string {
	if len(watcher) == 0 {
		return ""
	}
	space := cmp.Or(brand, brandDefault)
	secret, notes := WatcherSecret, WatcherNotes
	if space != brandDefault {
		secret = space + "-" + strings.TrimPrefix(WatcherSecret, brandDefault+"-")
		notes = space + "-" + strings.TrimPrefix(WatcherNotes, brandDefault+"-")
	}
	return "## The watcher's secret\n\n" +
		"The address and keys for its messages aren't in here. On a new cluster, make the secret yourself. This asks for the address, so it doesn't end up in your shell's history:\n\n" +
		"```bash\nread -rsp 'Slack webhook address: ' address\nprintf %s \"$address\" | kubectl create secret generic " + secret + " -n " + space + " --from-file=slack-webhook=/dev/stdin\n" +
		"kubectl rollout restart deployment/" + notes + " -n " + space + "\n```\n\n" +
		"For email with Resend, the secret needs `resend-key`, `email-from` and `email-to` instead.\n\n"
}

// hash notices an edit to an exported file.
func hash(b []byte) string {
	// Git on Windows can change line endings. That isn't an edit.
	return fmt.Sprintf("%x", sha256.Sum256([]byte(strings.ReplaceAll(string(b), "\r\n", "\n"))))
}

// compareExport says what writing the files to a folder would do. It returns the files of an
// earlier export that someone edited as FileEdited.
func compareExport(root *os.Root, files map[string]string) ([]ExportFile, error) {
	lock := map[string]string{}
	b, err := root.ReadFile(lockFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for line := range strings.Lines(string(b)) {
		if h, p, ok := strings.Cut(strings.TrimSpace(line), "  "); ok && !strings.HasPrefix(line, "#") {
			lock[p] = h
		}
	}
	var out []ExportFile
	all := maps.Clone(files)
	for p := range lock {
		if _, ok := all[p]; !ok {
			all[p] = ""
		}
	}
	for _, p := range slices.Sorted(maps.Keys(all)) {
		text, wanted := files[p]
		b, err := root.ReadFile(filepath.FromSlash(p))
		state := FileEdited
		switch {
		case errors.Is(err, fs.ErrNotExist) && !wanted:
			continue
		case errors.Is(err, fs.ErrNotExist):
			state = FileNew
		case err != nil:
			return nil, err
		case wanted && hash(b) == hash([]byte(text)):
			state = FileSame
		case lock[p] != hash(b):
		case wanted:
			state = FileChanged
		default:
			state = FileGone
		}
		out = append(out, ExportFile{p, state})
	}
	return out, nil
}

// writeExport writes the files. If any of them was edited by someone else, it writes nothing.
func writeExport(root *os.Root, files map[string]string, plan []ExportFile) error {
	var edited []string
	for _, f := range plan {
		if f.State == FileEdited {
			edited = append(edited, f.Path)
		}
	}
	if len(edited) > 0 {
		return fmt.Errorf("nothing was written, because DiamondKube didn't write %s this way. Move %s away, or export to another folder",
			few3(edited), map[bool]string{true: "it", false: "them"}[len(edited) == 1])
	}
	put := func(p, text string, mode os.FileMode) error {
		p = filepath.FromSlash(p)
		if err := root.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		// Whole or not at all.
		t := p + ".diamondkube-new"
		if err := root.WriteFile(t, []byte(text), mode); err != nil {
			return errors.Join(err, root.Remove(t))
		}
		return root.Rename(t, p)
	}
	for _, f := range plan {
		p := filepath.FromSlash(f.Path)
		switch f.State {
		case FileGone:
			if err := root.Remove(p); err != nil {
				return err
			}
		case FileNew, FileChanged:
			mode := os.FileMode(0o644)
			if strings.HasSuffix(p, ".sh") {
				mode = 0o755
			}
			if err := put(f.Path, files[f.Path], mode); err != nil {
				return err
			}
		}
	}
	return put(lockFile, lockText(files), 0o644)
}

// lockText is the lock file for these files.
func lockText(files map[string]string) string {
	b := &strings.Builder{}
	b.WriteString("# What DiamondKube's last export wrote. Keep it in Git with the rest.\n")
	for _, p := range slices.Sorted(maps.Keys(files)) {
		fmt.Fprintf(b, "%s  %s\n", hash([]byte(files[p])), p)
	}
	return b.String()
}

// setupFiles makes every file of an export. Some depend on what the cluster runs now, such as the watcher.
func (c *Cluster) setupFiles(ctx context.Context, r *Record, patches map[string]string, place gitPlace) (map[string]string, error) {
	if ok, err := c.Is(ctx, r); err != nil {
		return nil, err
	} else if !ok {
		return nil, ErrOtherCluster
	}
	install, err := c.installScript(ctx)
	if err != nil {
		return nil, err
	}
	watcher, err := c.exportWatcher(ctx)
	if err != nil {
		return nil, fmt.Errorf("export the watcher: %w", err)
	}
	var argo map[string]any
	if home, err := c.argoHome(ctx); err != nil {
		return nil, err
	} else if home != "" {
		argo = argoApplication(home, place)
	}
	return exportFiles(r, install, patches, watcher, argo)
}

// Export writes a saved setup as files for an infrastructure repository. Without write, it only
// says what it would do. fixes is the folder with saved fixes, if there is one.
func (c *Cluster) Export(ctx context.Context, r *Record, dir, fixes string, write bool) ([]ExportFile, error) {
	patches, err := savedFixes(fixes)
	if err != nil {
		return nil, err
	}
	files, err := c.setupFiles(ctx, r, patches, repositoryOf(ctx, dir))
	if err != nil {
		return nil, err
	}
	return exportTo(dir, files, write)
}

// exportTo writes the files to a folder, or only says what it would do.
func exportTo(dir string, files map[string]string, write bool) ([]ExportFile, error) {
	if write {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	root, err := os.OpenRoot(dir) // nothing can be written outside it, whatever links are inside
	if errors.Is(err, fs.ErrNotExist) {
		var plan []ExportFile
		for _, p := range slices.Sorted(maps.Keys(files)) {
			plan = append(plan, ExportFile{p, FileNew})
		}
		return plan, nil
	}
	if err != nil {
		return nil, err
	}
	defer root.Close()
	plan, err := compareExport(root, files)
	if err != nil || !write {
		return plan, err
	}
	return plan, writeExport(root, files, plan)
}
