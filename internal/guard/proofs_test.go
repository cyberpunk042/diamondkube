package guard

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"
)

// testCert returns a certificate that ends then.
func testCert(t *testing.T, ends time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "you"}, NotBefore: ends.AddDate(-1, 0, 0), NotAfter: ends}
	b, err := x509.CreateCertificate(rand.Reader, x, x, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}))
}

// testLargeKey returns a public key that needs another way to hash.
func testLargeKey(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: b}))
}

func TestSignerAnswers(t *testing.T) {
	t.Parallel()
	good, old := testCert(t, time.Now().AddDate(0, 6, 0)), testCert(t, time.Now().AddDate(0, 0, -2))
	for name, tt := range map[string]struct {
		c    Choices
		want string // part of the error, or empty
	}{
		"certificate":        {Choices{SignCert: good}, ""},
		"two certificates":   {Choices{SignCert: good + good}, ""},
		"ended":              {Choices{SignCert: old}, "ended on"},
		"not a certificate":  {Choices{SignCert: testKey}, "isn't a certificate"},
		"something after it": {Choices{SignCert: good + "x"}, "isn't a certificate"},
		"private key":        {Choices{SignCert: good + "-----BEGIN PRIVATE KEY-----"}, "private key"},
		"cert and key":       {Choices{SignCert: good, SignKey: testKey}, "not both"},
		"cert and proof":     {Choices{SignCert: good, Proofs: []string{ProofBuild}}, "only covers signatures"},
		"proofs":             {Choices{SignKey: testKey, Proofs: []string{ProofContents, ProofBuild, ProofBuild}}, ""},
		"unknown proof":      {Choices{SignKey: testKey, Proofs: []string{"Magic"}}, "unknown proof"},
		"branch":             {Choices{SignGitHub: "acme", SignFrom: "main"}, ""},
		"long branch":        {Choices{SignGitHub: "acme", SignFrom: "refs/heads/release/1.x"}, ""},
		"tags":               {Choices{SignGitHub: "acme", SignFrom: onlyTags}, ""},
		"one tag":            {Choices{SignGitHub: "acme", SignFrom: "refs/tags/v1"}, "name of a branch"},
		"strange branch":     {Choices{SignGitHub: "acme", SignFrom: "main$|.*"}, "name of a branch"},
		"branch of a key":    {Choices{SignKey: testKey, SignFrom: "main"}, "only GitHub says"},
	} {
		tt.c.Images, tt.c.SignedPlaces = ImagesSigned, []string{"ghcr.io/acme/"}
		err := tt.c.validateImages()
		if (err == nil) != (tt.want == "") || (err != nil && !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
		if name == "proofs" && len(tt.c.Proofs) != 2 || name == "branch" && tt.c.SignFrom != "refs/heads/main" {
			t.Errorf("%s isn't tidy: %+v", name, tt.c)
		}
	}
	c := Choices{Images: ImagesKnown, SignCert: good, SignFrom: "main", Proofs: []string{ProofBuild}}
	if err := c.validateImages(); err != nil || c.SignCert+c.SignFrom != "" || c.Proofs != nil {
		t.Errorf("nothing has to be signed, but this stayed: %+v, %v", c, err)
	}
}

func TestOnlyFromThere(t *testing.T) {
	t.Parallel()
	const flow = "https://github.com/acme/shop/.github/workflows/release.yml@"
	for from, tt := range map[string]struct{ yes, no []string }{
		"":                {[]string{"refs/heads/x", "refs/tags/v1", "refs/pull/7/merge"}, nil},
		"refs/heads/main": {[]string{"refs/heads/main"}, []string{"refs/heads/Main", "refs/heads/main2", "refs/heads/x/main", "refs/pull/7/merge", "refs/tags/main", "refs/heads/x@refs/heads/main"}},
		onlyTags:          {[]string{"refs/tags/v1", "refs/tags/shop/v1"}, []string{"refs/heads/main", "refs/heads/x@refs/tags/v1", "refs/tags/"}},
	} {
		re := regexp.MustCompile(githubSubject("acme/shop", from))
		for _, s := range tt.yes {
			if !re.MatchString(flow + s) {
				t.Errorf("from %q: %s should match", from, s)
			}
		}
		for _, s := range tt.no {
			if re.MatchString(flow + s) {
				t.Errorf("from %q: %s must not match", from, s)
			}
		}
	}
}

func TestSignerRules(t *testing.T) {
	t.Parallel()
	yaml := func(c Choices) string {
		c.Profile, c.Strictness, c.Images, c.SignedPlaces = Production, Enforce, ImagesSigned, []string{"ghcr.io/acme/"}
		p, err := BuildPlan(nil, c, Facts{})
		if err != nil {
			t.Fatal(err)
		}
		return p.YAML
	}
	for name, tt := range map[string]struct {
		c        Choices
		has, not []string
	}{
		"branch":      {Choices{SignGitHub: "acme", SignFrom: "main"}, []string{"githubWorkflowRef: refs/heads/main", `(?-i:refs/heads/main)$`}, []string{"attestations:"}},
		"tags":        {Choices{SignGitHub: "acme", SignFrom: onlyTags}, []string{`(?-i:refs/tags/)`}, []string{"githubWorkflowRef"}},
		"certificate": {Choices{SignCert: testCert(t, time.Now().AddDate(0, 6, 0))}, []string{"notary:", "BEGIN CERTIFICATE", "notation sign"}, []string{"cosign:"}},
		"large key":   {Choices{SignKey: testLargeKey(t)}, []string{"hashAlgorithm: sha384", `attestors["you-sha384"]`, `attestors["you"]`}, nil},
		"build":       {Choices{SignKey: testKey, Proofs: []string{ProofBuild}}, []string{"https://slsa.dev/provenance/v1", "how they were built"}, []string{"cyclonedx.org", "hashAlgorithm"}},
		"contents":    {Choices{SignGitHub: "acme", Proofs: []string{ProofContents}}, []string{"https://cyclonedx.org/bom", "https://spdx.dev/Document/v2.3", "actions/attest"}, []string{"slsa.dev"}},
	} {
		got := yaml(tt.c)
		for _, s := range tt.has {
			if !strings.Contains(got, s) {
				t.Errorf("%s: the rule has no %s", name, s)
			}
		}
		for _, s := range tt.not {
			if strings.Contains(got, s) {
				t.Errorf("%s: the rule must not have %s", name, s)
			}
		}
	}
}

func TestStatements(t *testing.T) {
	t.Parallel()
	read := func(statement string) (ImageProof, string) {
		var p ImageProof
		kind, says, err := readStatement([]byte(`{"payloadType": "application/vnd.in-toto+json", "payload": "` + base64.StdEncoding.EncodeToString([]byte(statement)) + `"}`))
		if err != nil {
			t.Fatal(err)
		}
		is := p.learn(kind, says)
		return p, is
	}
	for name, tt := range map[string]struct {
		statement, is string
		want          ImageProof
	}{
		"GitHub": {`{"predicateType": "https://slsa.dev/provenance/v1", "predicate": {"buildDefinition": {"externalParameters": {"workflow": {"ref": "refs/heads/main", "repository": "https://github.com/acme/shop", "path": ".github/workflows/release.yml"}},
			"resolvedDependencies": [{"digest": {"gitCommit": "abc"}}]}}}`, ProofBuild, ImageProof{Repository: "acme/shop", Commit: "abc", Ref: "refs/heads/main", Workflow: ".github/workflows/release.yml"}},
		"older": {`{"predicateType": "https://slsa.dev/provenance/v0.2", "predicate": {"invocation": {"configSource": {"uri": "git+https://github.com/acme/shop@refs/tags/v1", "digest": {"sha1": "abc"}, "entryPoint": "release.yml"}}}}`, ProofBuild,
			ImageProof{Repository: "acme/shop", Commit: "abc", Ref: "refs/tags/v1", Workflow: "release.yml"}},
		"SPDX":        {`{"predicateType": "https://spdx.dev/Document/v2.3", "predicate": {"packages": [{}, {}, {}]}}`, ProofContents, ImageProof{Contents: "SPDX", Parts: 3}},
		"CycloneDX":   {`{"predicateType": "https://cyclonedx.org/bom", "predicate": {"components": [{}]}}`, ProofContents, ImageProof{Contents: "CycloneDX", Parts: 1}},
		"as text":     {`{"predicateType": "https://spdx.dev/Document", "predicate": "SPDXVersion: SPDX-2.2"}`, ProofContents, ImageProof{Contents: "SPDX"}},
		"a signature": {`{"predicateType": "https://sigstore.dev/cosign/sign/v1", "predicate": {}}`, "", ImageProof{}},
	} {
		if got, is := read(tt.statement); is != tt.is || got != tt.want && is != "" {
			t.Errorf("%s: %q %+v, want %q %+v", name, is, got, tt.is, tt.want)
		}
	}
	if _, _, err := readStatement([]byte(`{"payload": "%"}`)); err == nil {
		t.Error("nonsense must not count")
	}
}
