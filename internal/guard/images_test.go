package guard

import (
	"regexp"
	"strings"
	"testing"
)

const testKey = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEOyzv9KOklw1RN4XBKQ3T6ImklxiI
j+NxVpsBdLaw6et8Xi+QaH2NNv4OWeQsjus/XJ/0kFmQgKyE9T9Xtj6BWg==
-----END PUBLIC KEY-----`

func TestPlaces(t *testing.T) {
	t.Parallel()
	const digest = "@sha256:850f8d5ddea5167d5818f023fbbf809d9dcffc9d3c844e597e26b27b401ab7d5"
	for _, tt := range []struct {
		place  string
		inside []string
	}{
		{"docker.io/library/", []string{"busybox", "busybox:1", "library/busybox:1", "docker.io/busybox", "docker.io/library/busybox:1", "index.docker.io/library/busybox" + digest}},
		{"docker.io/acme/", []string{"acme/app", "acme/app:1", "docker.io/acme/app:1", "index.docker.io/acme/app:1" + digest}},
		{"ghcr.io/acme/", []string{"ghcr.io/acme/app:1", "ghcr.io/acme/team/app" + digest}},
		{"localhost:5000/shop/", []string{"localhost:5000/shop/app:1"}},
		{"registry.k8s.io/pause", []string{"registry.k8s.io/pause", "registry.k8s.io/pause:3.10", "registry.k8s.io/pause" + digest}},
	} {
		re := regexp.MustCompile(placesPattern([]string{tt.place}))
		for _, i := range tt.inside {
			if got, err := place(i); err != nil || got != tt.place {
				t.Errorf("place(%s) = %s, %v. Want %s", i, got, err, tt.place)
			}
			if !re.MatchString(i) {
				t.Errorf("%s should match %s", tt.place, i)
			}
		}
		// Look-alikes must not match.
		for _, i := range []string{
			"evil.com/busybox", "evil.com/library/busybox", "evil.com/acme/app", "acme.evil.com/app", "ghcr.io/acme-evil/app", "ghcr.io/acmeevil", "ghcrxio/acme/app",
			"evil.com/ghcr.io/acme/app", "evil.com/docker.io/acme/app", "registry.k8s.io/pause-evil", "registry.k8s.io/pause/evil", "localhost:5000/shopevil/app",
			"docker.io/library/busybox/evil", "evil/busybox",
		} {
			if re.MatchString(i) {
				t.Errorf("%s must not match %s", tt.place, i)
			}
		}
	}
}

func TestImageAnswers(t *testing.T) {
	t.Parallel()
	signed := []string{"ghcr.io/acme/"}
	for name, tt := range map[string]struct {
		c    Choices
		want string // part of the error, or empty
	}{
		"off":            {Choices{Images: ImagesOff, SignKey: "ignored"}, ""},
		"known only":     {Choices{Images: ImagesKnown}, ""},
		"key":            {Choices{Images: ImagesSigned, SignedPlaces: signed, SignKey: "\n" + testKey + "\n\n"}, ""},
		"account":        {Choices{Images: ImagesSigned, SignedPlaces: signed, SignGitHub: "acme"}, ""},
		"link":           {Choices{Images: ImagesKnown, SignedPlaces: signed, SignGitHub: "https://github.com/acme/shop/"}, ""},
		"no place":       {Choices{Images: ImagesSigned, SignKey: testKey}, "at least one place"},
		"no signer":      {Choices{Images: ImagesSigned, SignedPlaces: signed}, "who signs"},
		"two signers":    {Choices{Images: ImagesSigned, SignedPlaces: signed, SignKey: testKey, SignGitHub: "acme"}, "not both"},
		"private key":    {Choices{Images: ImagesSigned, SignedPlaces: signed, SignKey: "-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----"}, "private key"},
		"not a key":      {Choices{Images: ImagesSigned, SignedPlaces: signed, SignKey: "hello"}, "isn't a public key"},
		"bad place":      {Choices{Images: ImagesSigned, SignedPlaces: []string{`x") || true`}, SignKey: testKey}, "isn't a place"},
		"bad account":    {Choices{Images: ImagesSigned, SignedPlaces: signed, SignGitHub: "acme/.*/x"}, "GitHub account"},
		"unknown answer": {Choices{Images: "Maybe"}, "unknown image protection"},
	} {
		err := tt.c.validateImages()
		if (err == nil) != (tt.want == "") || (err != nil && !strings.Contains(err.Error(), tt.want)) {
			t.Errorf("%s: %v, want %q", name, err, tt.want)
		}
		if err != nil && strings.Contains(err.Error(), "SIGSTORE") {
			t.Errorf("%s: the error repeats the key", name)
		}
	}
	c := Choices{Images: ImagesSigned, SignedPlaces: signed, SignGitHub: "acme/shop"}
	if err := c.validateImages(); err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(githubSubject(c.SignGitHub, ""))
	if !re.MatchString("https://github.com/Acme/shop/.github/workflows/release.yml@refs/tags/v1") {
		t.Error("the repository's own workflow doesn't match")
	}
	for _, s := range []string{"https://github.com/acme/shop-evil/.github/workflows/x.yml", "https://github.com/evil/acme/shop/", "https://github.com.evil/acme/shop/", "https://githubxcom/acme/shop/"} {
		if re.MatchString(s) {
			t.Errorf("%s must not match", s)
		}
	}
}

func TestImagePlan(t *testing.T) {
	t.Parallel()
	app := func(ns, image string) Workload {
		p := pod(nil)
		p["spec"].(map[string]any)["containers"].([]any)[0].(map[string]any)["image"] = image
		return Workload{Namespace: ns, Kind: "Deployment", Name: "app", Pod: p}
	}
	ws := []Workload{app("good", "ghcr.io/acme/a:1"), app("bad", "ghcr.io/acme/b:1"), app("other", "docker.io/library/busybox:1.38.0")}
	c := Choices{Profile: Production, Strictness: Enforce, Images: ImagesKnown, SignedPlaces: []string{"ghcr.io/acme/"}, SignKey: testKey}
	f := Facts{Images: ImageFacts{Places: []string{"docker.io/library/", "ghcr.io/acme/"}, Problems: map[string]string{"ghcr.io/acme/a:1": "", "ghcr.io/acme/b:1": "has no signature."}, Secrets: []string{"pull"}}}
	p, err := BuildPlan(ws, c, f)
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []int{0, 1, 0} {
		if got := len(p.Results[i].Findings); got != want {
			t.Errorf("%s: %d findings, want %d: %+v", ws[i].Namespace, got, want, p.Results[i].Findings)
		}
	}
	if got := p.Results[1].Findings[0]; got.Rule != signedRule || !got.Blocked || !strings.Contains(got.Detail, "ghcr.io/acme/b:1 has no signature") {
		t.Errorf("%+v", got)
	}
	for _, want := range []string{"kind: ImageValidatingPolicy", "name: diamondkube-known-images", "mutateDigest: true", "BEGIN PUBLIC KEY", "- pull", "pods/ephemeralcontainers"} {
		if !strings.Contains(p.YAML, want) {
			t.Errorf("the YAML has no %q", want)
		}
	}
	// The wording of a problem may change between preview and apply. The effect may not.
	f.Images.Problems["ghcr.io/acme/b:1"] = "can't be read."
	if again, _ := BuildPlan(ws, c, f); again.Digest != p.Digest {
		t.Error("a new reason changed the plan")
	}
	f.Images.Problems["ghcr.io/acme/b:1"] = ""
	if again, _ := BuildPlan(ws, c, f); again.Digest == p.Digest {
		t.Error("a new signature didn't change the plan")
	}
	c.Strictness = Progressive
	f.Images.Problems["ghcr.io/acme/b:1"] = "has no signature."
	if p, _ = BuildPlan(ws, c, f); p.Blocked != 0 || p.Denies(signedRule, "bad") || !p.Denies(signedRule, "good") {
		t.Error("step by step should only report where an image isn't signed")
	}
}

// Key-signed images skip the public log unless DIAMONDKUBE_REQUIRE_TLOG=1, and
// the policy must say the same as the preview in verify.go.
func TestSignedImagesTlogOptIn(t *testing.T) {
	// No t.Parallel: t.Setenv below mutates the process environment.
	c := Choices{Profile: Production, Strictness: Enforce, Images: ImagesSigned, SignedPlaces: []string{"ghcr.io/acme/"}, SignKey: testKey}
	// Exercise the policy through BuildPlan and look at the rendered YAML.
	plan := func() string {
		ws := []Workload{{Namespace: "shop", Kind: "Deployment", Name: "app",
			Pod: pod(nil)}}
		p, err := BuildPlan(ws, c, Facts{Images: ImageFacts{Places: []string{"ghcr.io/acme/"}}})
		if err != nil {
			t.Fatal(err)
		}
		return p.YAML
	}
	t.Setenv("DIAMONDKUBE_REQUIRE_TLOG", "")
	if !strings.Contains(plan(), "insecureIgnoreTlog") {
		t.Error("default: the policy should ignore the log for a key-signed image")
	}
	t.Setenv("DIAMONDKUBE_REQUIRE_TLOG", "1")
	if strings.Contains(plan(), "insecureIgnoreTlog") {
		t.Error("with DIAMONDKUBE_REQUIRE_TLOG=1 the policy should require a log entry")
	}
}
