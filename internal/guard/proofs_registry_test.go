//go:build !js

package guard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Needs a registry filled by demo/sign.sh, and the folder with its keys, but no cluster. Real tools signed these
// images: cosign, Vault and Notary's own.
func TestSignersAndProofs(t *testing.T) {
	t.Parallel()
	registry, keys := os.Getenv("DIAMONDKUBE_TEST_REGISTRY"), os.Getenv("DIAMONDKUBE_TEST_KEYS")
	if registry == "" {
		t.Skip("DIAMONDKUBE_TEST_REGISTRY is not set")
	}
	for _, x := range signerCases(t, keys) {
		v, err := newVerifier(x.choices(registry), nil)
		if err != nil {
			t.Fatal(err)
		}
		for image, want := range x.images {
			p := v.check(t.Context(), registry+"/shop/"+image+":1.0")
			if (p.Problem == "") != (want == "") || !strings.Contains(p.Problem, want) {
				t.Errorf("%s, %s: %q, want %q", x.name, image, p.Problem, want)
			}
			if image == "built" && len(x.c.Proofs) > 0 && (p.Repository != "acme/shop" || p.Ref != "refs/heads/main" || p.Workflow != ".github/workflows/release.yml" ||
				!strings.HasPrefix(p.Commit, "0123456") || p.Contents != "CycloneDX" || p.Parts != 2) {
				t.Errorf("%s says %+v", image, p)
			}
			if image == "notary" && want == "" && p.Ends == "" {
				t.Error("nobody would know when the certificate ends")
			}
		}
	}
}

// CI publishes our own image with everything that we ask of others, and then checks it with this.
func TestOurOwnImage(t *testing.T) {
	t.Parallel()
	image := os.Getenv("DIAMONDKUBE_TEST_OWN")
	if image == "" {
		t.Skip("DIAMONDKUBE_TEST_OWN is not set")
	}
	c := Choices{Images: ImagesSigned, SignedPlaces: []string{"ghcr.io/cyberpunk042/"}, SignGitHub: "cyberpunk042/diamondkube", SignFrom: "main", Proofs: []string{ProofBuild, ProofContents}}
	if err := c.validateImages(); err != nil {
		t.Fatal(err)
	}
	v, err := newVerifier(c, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := v.check(t.Context(), image)
	t.Logf("%+v", p)
	if p.Problem != "" || p.Repository != "cyberpunk042/diamondkube" || p.Ref != "refs/heads/main" || p.Parts == 0 {
		t.Error("our own image doesn't prove what we ask of others")
	}
}

// signerCase is one way to answer who signs, with what must come of it for each image.
type signerCase struct {
	name   string
	c      Choices
	images map[string]string // part of the problem, or empty when the image may start
}

// choices returns the answers of the case, as they are after tidying.
func (x signerCase) choices(registry string) Choices {
	c := x.c
	c.Profile, c.Strictness, c.Images, c.SignedPlaces = Production, Enforce, ImagesSigned, []string{registry + "/shop/"}
	if err := c.validateImages(); err != nil {
		panic(err)
	}
	return c
}

// signerCases lists the signers of demo/sign.sh.
func signerCases(t *testing.T, keys string) []signerCase {
	t.Helper()
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(keys, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	const none, other = "has no signature", "not by the signer you chose"
	out := []signerCase{
		{"a key", Choices{SignKey: read("you.pub")}, map[string]string{"signed": "", "built": "", "half": "", "large": other, "notary": none, "unsigned": none, "stranger": other}},
		{"proof of build", Choices{SignKey: read("you.pub"), Proofs: []string{ProofBuild}}, map[string]string{"signed": "doesn't prove how it was built", "built": "", "half": "", "unsigned": none}},
		{"both proofs", Choices{SignKey: read("you.pub"), Proofs: []string{ProofBuild, ProofContents}},
			map[string]string{"signed": "doesn't prove how it was built, and doesn't list what's inside", "built": "", "half": "doesn't list what's inside", "stranger": other}},
		{"a longer key", Choices{SignKey: read("large.pub")}, map[string]string{"large": "", "signed": other, "unsigned": none}},
		{"Notary", Choices{SignCert: read("you.crt")}, map[string]string{"notary": "", "notary-stranger": other, "signed": none, "unsigned": none}},
	}
	if _, err := os.Stat(filepath.Join(keys, "vault.pub")); err == nil {
		out = append(out, signerCase{"a key in Vault", Choices{SignKey: read("vault.pub")}, map[string]string{"vault": "", "signed": other, "unsigned": none}})
	}
	return out
}
