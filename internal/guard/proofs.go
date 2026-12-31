package guard

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
)

// What an image must prove, besides who signed it.
const (
	ProofBuild    = "Build"    // how it was built, in the SLSA format
	ProofContents = "Contents" // a list of what's inside, called an SBOM
)

// onlyTags is the answer that images may only come from version tags. Any other answer is one branch,
// written as Git does: refs/heads/main.
const (
	onlyTags  = "refs/tags/"
	oneBranch = "refs/heads/"
)

// statement is a kind of signed statement about an image. Its type says exactly which one.
type statement struct{ name, proof, kind string }

// statements are the kinds that count as a proof. A signature alone says nothing about these: with the newer
// format, Kyverno accepts any signed statement as a signature, so each proof is asked for by its type.
var statements = []statement{
	{"slsa-1", ProofBuild, "https://slsa.dev/provenance/v1"},
	{"slsa-0-2", ProofBuild, "https://slsa.dev/provenance/v0.2"},
	{"spdx-2-3", ProofContents, "https://spdx.dev/Document/v2.3"},
	{"spdx", ProofContents, "https://spdx.dev/Document"},
	{"cyclonedx", ProofContents, "https://cyclonedx.org/bom"},
}

// proofWords say what each proof is, after "The image must ".
var proofWords = map[string]string{ProofBuild: "prove how it was built", ProofContents: "list what's inside"}

// ImageProof is what an image that must be signed says about itself, as far as the right signer signed it.
type ImageProof struct {
	Image   string `json:"image"`
	Problem string `json:"problem,omitempty"` // why Kyverno would refuse it
	// Repository, Commit, Ref and Workflow say where it was built, from its proof of build.
	Repository string `json:"repository,omitempty"`
	Commit     string `json:"commit,omitempty"`
	Ref        string `json:"ref,omitempty"`
	Workflow   string `json:"workflow,omitempty"`
	// Contents names the format of its list of contents, and Parts counts them.
	Contents string `json:"contents,omitempty"`
	Parts    int    `json:"parts,omitempty"`
	// Ends is the day when the signer's Notary certificate ends. From then on, the image can't start any more.
	Ends string `json:"ends,omitempty"`
}

// branchForm is a branch as Git allows it, without the characters that would need care elsewhere.
var branchForm = regexp.MustCompile(`^refs/heads/[A-Za-z0-9][A-Za-z0-9._/+-]*$`)

// validateSigner checks who signs, and what the images must prove. It tidies the answers.
func (c *Choices) validateSigner() error {
	c.SignKey, c.SignCert = strings.TrimSpace(c.SignKey), strings.TrimSpace(c.SignCert)
	c.SignGitHub = strings.TrimPrefix(strings.Trim(strings.TrimSpace(c.SignGitHub), "/"), "https://github.com/")
	c.SignFrom = strings.TrimSpace(c.SignFrom)
	signers := 0
	for _, s := range []string{c.SignKey, c.SignGitHub, c.SignCert} {
		if s != "" {
			signers++
		}
	}
	switch {
	case signers == 0:
		return errors.New("say who signs your images: paste your public key or your certificate, or name your GitHub account")
	case signers > 1:
		return errors.New("choose one signer: a key, GitHub or a certificate, not both")
	case strings.Contains(c.SignKey+c.SignCert, "PRIVATE KEY"):
		return errors.New("that's a private key. Keep it secret. Paste the public one, usually cosign.pub, or the certificate")
	case c.SignKey != "":
		if _, err := publicKey(c.SignKey); err != nil {
			return errors.New("that isn't a public key. It should start with -----BEGIN PUBLIC KEY-----")
		}
		c.SignKey += "\n"
	case c.SignCert != "":
		if _, err := certificates(c.SignCert); err != nil {
			return err
		}
		c.SignCert += "\n"
	case !githubForm.MatchString(c.SignGitHub):
		return errors.New("write the GitHub account as acme, or one repository as acme/shop")
	}
	if c.SignFrom != "" {
		if c.SignGitHub == "" {
			return errors.New("only GitHub says which branch an image was built from. Choose GitHub as the signer, or any branch")
		}
		if !strings.HasPrefix(c.SignFrom, "refs/") {
			c.SignFrom = oneBranch + c.SignFrom
		}
		if c.SignFrom != onlyTags && (!branchForm.MatchString(c.SignFrom) || strings.Contains(c.SignFrom, "..")) {
			return fmt.Errorf("%q can't be the name of a branch", strings.TrimPrefix(c.SignFrom, oneBranch))
		}
	}
	c.Proofs = slices.Compact(slices.Sorted(slices.Values(c.Proofs)))
	for _, p := range c.Proofs {
		if proofWords[p] == "" {
			return fmt.Errorf("unknown proof %q", p)
		}
	}
	if len(c.Proofs) == 0 {
		c.Proofs = nil
	} else if c.SignCert != "" {
		return errors.New("a Notary certificate only covers signatures here. For proof of how an image was built, or of what's inside, sign with a cosign key or GitHub")
	}
	return nil
}

// forgetSigner drops the answers about signatures, when nothing has to be signed.
func (c *Choices) forgetSigner() {
	c.SignedPlaces, c.SignKey, c.SignGitHub, c.SignCert, c.SignFrom, c.Proofs = []string{}, "", "", "", "", nil
}

// certificates reads the certificates that a Notary signature has to lead back to.
func certificates(text string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for rest := []byte(text); ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			if len(out) == 0 || strings.TrimSpace(string(rest)) != "" {
				return nil, errors.New("that isn't a certificate. It should start with -----BEGIN CERTIFICATE-----")
			}
			return out, nil
		}
		x, err := x509.ParseCertificate(b.Bytes)
		if err != nil || b.Type != "CERTIFICATE" {
			return nil, errors.New("that isn't a certificate. It should start with -----BEGIN CERTIFICATE-----")
		}
		if time.Now().After(x.NotAfter) {
			return nil, fmt.Errorf("this certificate ended on %s, so nothing it signed could start", x.NotAfter.UTC().Format(dateOnly))
		}
		out = append(out, x)
	}
}

// hashes lists how a signature by this key may be made. The clouds use the hash that belongs to the size of a
// key, while Vault and cosign itself use SHA-256 unless they're told otherwise. The names are Kyverno's.
func hashes(key crypto.PublicKey) map[string]crypto.Hash {
	out := map[string]crypto.Hash{"sha256": crypto.SHA256}
	if k, ok := key.(*ecdsa.PublicKey); ok {
		switch k.Curve.Params().BitSize {
		case 384:
			out["sha384"] = crypto.SHA384
		case 521:
			out["sha512"] = crypto.SHA512
		}
	}
	return out
}

// githubSubject matches any workflow of an account, or of one repository, from the chosen branch or tags. Names
// on GitHub ignore case, but those of branches don't. A branch may itself be called x@refs/heads/main, so the
// first @ has to be the one that counts.
func githubSubject(who, from string) string {
	re := `(?i)^https://github\.com/` + regexp.QuoteMeta(who) + `/`
	switch from {
	case "":
		return re
	case onlyTags:
		return re + `[^@]+@(?-i:refs/tags/).+$`
	}
	return re + `[^@]+@(?-i:` + regexp.QuoteMeta(from) + `)$`
}

// fromWords says where an image must come from, or nothing.
func fromWords(from string) string {
	switch from {
	case "":
		return ""
	case onlyTags:
		return "a version tag"
	}
	return "the branch " + strings.TrimPrefix(from, oneBranch)
}

// attestors returns the signer as Kyverno wants it. A key can need more than one, for each way to hash.
// requireLog asks for an entry in the public log for signatures by your own key too.
func (c Choices) attestors(requireLog bool) []any {
	switch {
	case c.SignCert != "":
		return []any{map[string]any{"name": "you", "notary": map[string]any{"certs": map[string]any{"value": c.SignCert}}}}
	case c.SignGitHub != "":
		who := map[string]any{"identities": []any{map[string]any{"issuer": githubIssuer, "subjectRegExp": githubSubject(c.SignGitHub, c.SignFrom)}}}
		if strings.HasPrefix(c.SignFrom, oneBranch) {
			// The subject names the branch of the workflow. When a workflow is shared between repositories, that
			// isn't the one of the app, so GitHub's own word for that has to match too.
			who["additionalExtensions"] = map[string]any{"githubWorkflowRef": c.SignFrom}
		}
		return []any{map[string]any{"name": "you", "cosign": map[string]any{"keyless": who}}}
	}
	key, err := publicKey(c.SignKey)
	if err != nil {
		return nil // checked before
	}
	var out []any
	for _, h := range slices.Sorted(maps.Keys(hashes(key))) {
		k := map[string]any{"data": c.SignKey}
		name := "you"
		if h != "sha256" {
			k["hashAlgorithm"], name = h, "you-"+h
		}
		who := map[string]any{"key": k}
		if !requireLog {
			who["ctlog"] = map[string]any{"insecureIgnoreTlog": true, "insecureIgnoreSCT": true}
		}
		out = append(out, map[string]any{"name": name, "cosign": who})
	}
	return out
}

// proofRules returns the statements that Kyverno has to know, and one check for each proof.
func (c Choices) proofRules(images, signers string) (types, checks []any) {
	for _, p := range c.Proofs {
		var kinds []string
		for _, s := range statements {
			if s.proof == p {
				types = append(types, map[string]any{"name": s.name, "intoto": map[string]any{"type": s.kind}})
				kinds = append(kinds, fmt.Sprintf("verifyAttestationSignatures(i, attestations[%q], %s) > 0", s.name, signers))
			}
		}
		checks = append(checks, map[string]any{
			"expression": images + ".all(i, " + strings.Join(kinds, " || ") + ")",
			"message":    "Your images must " + strings.Replace(proofWords[p], "it was", "they were", 1) + ". " + proofFix(c, p),
		})
	}
	return types, checks
}

// proofFix says how to add a proof to an image.
func proofFix(c Choices, proof string) string {
	switch {
	case c.SignGitHub != "" && proof == ProofBuild:
		return "Add a step with actions/attest to the workflow that builds it, with push-to-registry: true."
	case c.SignGitHub != "":
		return "Add a second step with actions/attest to the workflow that builds it, with sbom-path and push-to-registry: true."
	case proof == ProofBuild:
		return "Add it with your key: cosign attest --key cosign.key --type slsaprovenance1 --predicate provenance.json IMAGE@DIGEST"
	}
	return "Add it with your key: cosign attest --key cosign.key --type cyclonedx --predicate sbom.json IMAGE@DIGEST"
}

// readStatement returns the type of a signed statement, and what it says. envelope is the signed text around it.
func readStatement(envelope []byte) (string, json.RawMessage, error) {
	var e struct {
		Payload string `json:"payload"`
	}
	var s struct {
		PredicateType string          `json:"predicateType"`
		Predicate     json.RawMessage `json:"predicate"`
	}
	if err := json.Unmarshal(envelope, &e); err != nil {
		return "", nil, err
	}
	b, err := base64.StdEncoding.DecodeString(e.Payload)
	if err != nil {
		return "", nil, err
	}
	err = json.Unmarshal(b, &s)
	return s.PredicateType, s.Predicate, err
}

// learn notes what a signed statement says, and which proof it is. An unknown kind is none.
func (p *ImageProof) learn(kind string, says json.RawMessage) string {
	at := slices.IndexFunc(statements, func(s statement) bool { return s.kind == kind })
	if at < 0 {
		return ""
	}
	s := statements[at]
	// What it says is only shown, so a part that we can't read is left out.
	var b struct {
		BuildDefinition struct {
			ExternalParameters struct {
				Workflow struct{ Repository, Ref, Path string }
			}
			ResolvedDependencies []struct{ Digest map[string]string }
		}
		Invocation struct {
			ConfigSource struct {
				URI, EntryPoint string
				Digest          map[string]string
			}
		}
		Packages, Components []json.RawMessage
	}
	_ = json.Unmarshal(says, &b)
	if s.proof == ProofContents {
		p.Contents, p.Parts = "SPDX", len(b.Packages)
		if s.name == "cyclonedx" {
			p.Contents, p.Parts = "CycloneDX", len(b.Components)
		}
		return s.proof
	}
	w, old := b.BuildDefinition.ExternalParameters.Workflow, b.Invocation.ConfigSource
	p.Repository, p.Ref, p.Workflow = w.Repository, w.Ref, w.Path
	if len(b.BuildDefinition.ResolvedDependencies) > 0 {
		p.Commit = b.BuildDefinition.ResolvedDependencies[0].Digest["gitCommit"]
	}
	if p.Repository == "" && old.URI != "" {
		p.Repository, p.Ref, _ = strings.Cut(strings.TrimPrefix(old.URI, "git+"), "@")
		p.Workflow, p.Commit = old.EntryPoint, old.Digest["sha1"]
	}
	p.Repository = strings.TrimPrefix(p.Repository, "https://github.com/")
	return s.proof
}

// signer says in words who has to sign.
func (c Choices) signer() string {
	switch {
	case c.SignCert != "":
		return "your certificate"
	case c.SignGitHub == "":
		return "your key"
	case c.SignFrom != "":
		return "GitHub, " + c.SignGitHub + ", from " + fromWords(c.SignFrom)
	}
	return "GitHub, " + c.SignGitHub
}
