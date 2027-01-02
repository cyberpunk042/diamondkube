package guard

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"sigs.k8s.io/yaml"
)

const (
	defaultFluxNamespace  = "flux-system"
	defaultFluxSourceKind = "GitRepository"
	defaultFluxInterval   = 5 * time.Minute
	maxGitOpsArtifactSize = 4 * 1024 * 1024
)

// FluxKustomizationConfig configures a native Flux v1 Kustomization pointing at
// DiamondKube's generated manifests directory. Prune defaults to false for safety.
type FluxKustomizationConfig struct {
	Name            string
	Namespace       string
	SourceName      string
	SourceKind      string
	Path            string
	Interval        time.Duration
	Prune           bool
	Wait            *bool
	TargetNamespace string
	Brand           string
}

// RenderFluxKustomization emits a strict kustomization.toolkit.fluxcd.io/v1 Kustomization YAML.
func RenderFluxKustomization(cfg FluxKustomizationConfig) (string, error) {
	name := strings.TrimSpace(cfg.Name)
	sourceName := strings.TrimSpace(cfg.SourceName)
	relPath := strings.TrimSpace(cfg.Path)
	if name == "" {
		return "", errors.New("Flux Kustomization requires a name")
	}
	if sourceName == "" {
		return "", errors.New("Flux Kustomization requires a sourceName")
	}
	if relPath == "" {
		return "", errors.New("Flux Kustomization requires a repository path")
	}
	cleanPath := filepath.FromSlash(strings.TrimPrefix(relPath, "./"))
	if !filepath.IsLocal(cleanPath) {
		return "", fmt.Errorf("Flux Kustomization path %q must stay inside the repository", relPath)
	}
	if cfg.Interval < 0 {
		return "", errors.New("Flux Kustomization interval must be positive")
	}
	if cfg.Interval == 0 {
		cfg.Interval = defaultFluxInterval
	}
	sourceKind := cmp.Or(strings.TrimSpace(cfg.SourceKind), defaultFluxSourceKind)
	if sourceKind != "GitRepository" && sourceKind != "OCIRepository" && sourceKind != "Bucket" {
		return "", fmt.Errorf("unsupported Flux sourceKind %q", sourceKind)
	}
	wait := true
	if cfg.Wait != nil {
		wait = *cfg.Wait
	}
	brand := cmp.Or(strings.TrimSpace(cfg.Brand), brandDefault)
	ns := cmp.Or(strings.TrimSpace(cfg.Namespace), defaultFluxNamespace)
	fluxPath := "./" + strings.TrimPrefix(filepath.ToSlash(cleanPath), "./")

	spec := map[string]any{
		"interval": cfg.Interval.String(),
		"path":     fluxPath,
		"prune":    cfg.Prune,
		"wait":     wait,
		"sourceRef": map[string]any{
			"kind": sourceKind,
			"name": sourceName,
		},
	}
	if target := strings.TrimSpace(cfg.TargetNamespace); target != "" {
		spec["targetNamespace"] = target
	}
	doc := map[string]any{
		"apiVersion": "kustomization.toolkit.fluxcd.io/v1",
		"kind":       "Kustomization",
		"metadata": map[string]any{
			"name":      name,
			"namespace": ns,
			"labels": map[string]any{
				"app.kubernetes.io/name": brandedName(name, brand),
				managedByLabel:           managedBy,
			},
		},
		"spec": spec,
	}
	b, err := yaml.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("marshal Flux Kustomization: %w", err)
	}
	return string(b), nil
}

// GitOpsArtifactSet holds the exact repository files for a digest-linked GitOps remediation PR:
// summary JSON/Markdown, rendered Kubernetes policy YAML, manifests/kustomization.yaml, and
// an optional native Flux Kustomization manifest.
type GitOpsArtifactSet struct {
	PlanDigest string
	Scope      string
	Manifests  []string
	Files      map[string][]byte
}

// BuildGitOpsArtifacts renders native Kubernetes policy YAML (verified against each step's
// DesiredSHA256), a Kustomize index, and an optional Flux Kustomization alongside gp's summaries.
func BuildGitOpsArtifacts(gp *GitOpsProposal, desired *Plan, fluxCfg *FluxKustomizationConfig) (*GitOpsArtifactSet, error) {
	if gp == nil || !validFingerprint(gp.PlanDigest) {
		return nil, errors.New("GitOps artifacts require a valid GitOpsProposal")
	}
	files := make(map[string][]byte)
	summaryJSON, err := json.MarshalIndent(gp, "", "  ")
	if err != nil {
		return nil, err
	}
	files["diamondkube-remediation.json"] = append(summaryJSON, '\n')
	files["diamondkube-remediation.md"] = []byte(gp.Body)

	byKey := map[string]*unstructured.Unstructured{}
	if desired != nil {
		for _, o := range desired.policies {
			byKey[key(o)] = o
		}
	}

	var manifests []string
	for _, step := range gp.Steps {
		if step.Action == "delete" {
			continue
		}
		obj, ok := byKey[step.Key]
		if !ok {
			continue
		}
		gotDigest, err := policyContentDigest(obj)
		if err != nil {
			return nil, fmt.Errorf("digest desired policy %s: %w", step.Key, err)
		}
		if step.DesiredSHA256 != "" && gotDigest != step.DesiredSHA256 {
			return nil, fmt.Errorf("desired policy %s digest mismatch (%s != %s)", step.Key, shortDigest(gotDigest), shortDigest(step.DesiredSHA256))
		}
		raw, err := yaml.Marshal(obj.Object)
		if err != nil {
			return nil, fmt.Errorf("marshal desired policy %s: %w", step.Key, err)
		}
		nsPart := obj.GetNamespace()
		if nsPart == "" {
			nsPart = "cluster"
		}
		fileName := fmt.Sprintf("%s-%s-%s.yaml", sanitizeFilePart(obj.GetKind()), sanitizeFilePart(nsPart), sanitizeFilePart(obj.GetName()))
		files["manifests/"+fileName] = raw
		manifests = append(manifests, fileName)
	}
	slices.Sort(manifests)
	manifests = slices.Compact(manifests)
	if len(manifests) > 0 {
		resources := make([]string, len(manifests))
		copy(resources, manifests)
		kustom := map[string]any{
			"apiVersion": "kustomize.config.k8s.io/v1beta1",
			"kind":       "Kustomization",
			"resources":  resources,
		}
		kb, err := yaml.Marshal(kustom)
		if err != nil {
			return nil, fmt.Errorf("marshal kustomization.yaml: %w", err)
		}
		files["manifests/kustomization.yaml"] = kb
	}
	if fluxCfg != nil {
		fluxYAML, err := RenderFluxKustomization(*fluxCfg)
		if err != nil {
			return nil, err
		}
		files["flux-kustomization.yaml"] = []byte(fluxYAML)
	}
	return &GitOpsArtifactSet{
		PlanDigest: gp.PlanDigest,
		Scope:      gp.Scope,
		Manifests:  manifests,
		Files:      files,
	}, nil
}

// WriteGitOpsArtifacts writes every file in set inside dir through os.OpenRoot,
// refusing path traversal, .git targets, symlinks and oversized payloads.
func WriteGitOpsArtifacts(dir string, set *GitOpsArtifactSet) error {
	if set == nil || len(set.Files) == 0 {
		return errors.New("GitOps artifact set is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()

	names := make([]string, 0, len(set.Files))
	for name := range set.Files {
		names = append(names, name)
	}
	slices.Sort(names)

	for _, name := range names {
		rel := filepath.FromSlash(strings.TrimPrefix(name, "./"))
		if !filepath.IsLocal(rel) || slices.Contains(strings.Split(strings.ToLower(filepath.ToSlash(rel)), "/"), ".git") {
			return fmt.Errorf("refusing unsafe GitOps artifact path %q", name)
		}
		content := set.Files[name]
		if len(content) > maxGitOpsArtifactSize {
			return fmt.Errorf("GitOps artifact %q exceeds maximum size", name)
		}
		if sub := filepath.Dir(rel); sub != "." {
			if err := root.MkdirAll(sub, 0o700); err != nil {
				return err
			}
		}
		if info, err := root.Lstat(rel); err == nil && !info.Mode().IsRegular() {
			return fmt.Errorf("GitOps artifact path %q is not a regular file", name)
		}
		f, err := root.OpenFile(rel, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		if _, err := f.Write(content); err != nil {
			_ = f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
	}
	return nil
}

// sanitizeFilePart normalizes a policy kind, namespace or name into a safe lowercase filename segment.
func sanitizeFilePart(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "item"
	}
	return b.String()
}
