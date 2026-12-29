package guard

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/go-containerregistry/pkg/authn"
	kauth "github.com/google/go-containerregistry/pkg/authn/kubernetes"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

// Which images may run.
const (
	ImagesOff    = "Off"
	ImagesSigned = "Signed" // images from chosen places must be signed
	ImagesKnown  = "Known"  // also refuse places no app uses today
)

const (
	signedRule   = "signed-images"
	knownRule    = "known-images"
	placesNote   = "diamondkube/signed-places"
	githubIssuer = "https://token.actions.githubusercontent.com"
	pauseRepo    = "registry.k8s.io/pause"
)

var imagePolicyGVR = schema.GroupVersionResource{Group: "policies.kyverno.io", Version: "v1", Resource: "imagevalidatingpolicies"}

// place says who publishes an image, such as ghcr.io/acme/ or docker.io/library/. Anyone can
// publish on a public registry, so the registry alone says nothing. An image with no folder,
// such as registry.k8s.io/pause, is a place of its own.
func place(image string) (string, error) {
	ref, err := name.ParseReference(image, name.WeakValidation)
	if err != nil {
		return "", err
	}
	host, repo := ref.Context().RegistryStr(), ref.Context().RepositoryStr()
	if host == name.DefaultRegistry {
		host = "docker.io"
	}
	if folder, _, ok := strings.Cut(repo, "/"); ok {
		return host + "/" + folder + "/", nil
	}
	return host + "/" + repo, nil
}

// placePattern matches every way to write an image from a place. Docker Hub has several.
func placePattern(p string) string {
	const hub = `((index\.)?docker\.io/)?`
	switch folder, isHub := strings.CutPrefix(p, "docker.io/"); {
	case p == "docker.io/library/":
		return hub + `(library/)?[^/]+`
	case isHub:
		return hub + regexp.QuoteMeta(folder) + `.+`
	case strings.HasSuffix(p, "/"):
		return regexp.QuoteMeta(p) + `.+`
	}
	return regexp.QuoteMeta(p) + `([:@].*)?`
}

// placesPattern matches an image from any of these places, and nothing around it.
func placesPattern(places []string) string {
	out := make([]string, len(places))
	for i, p := range places {
		out[i] = placePattern(p)
	}
	return "^(" + strings.Join(out, "|") + ")$"
}

// podImages lists every image in a pod spec once.
func podImages(pod map[string]any) []string {
	var out []string
	spec, _ := pod["spec"].(map[string]any)
	for _, k := range []string{"initContainers", "containers"} {
		cs, _ := spec[k].([]any)
		for _, c := range cs {
			if m, ok := c.(map[string]any); ok {
				if i, _ := m["image"].(string); i != "" && !slices.Contains(out, i) {
					out = append(out, i)
				}
			}
		}
	}
	return out
}

// Place is somewhere images come from, and how many apps use it.
type Place struct {
	Name string `json:"name"`
	Apps int    `json:"apps"`
}

// placesOf counts how many apps use images from each place.
func placesOf(ws []Workload) []Place {
	n := map[string]int{}
	for _, w := range ws {
		mine := map[string]bool{}
		for _, i := range podImages(w.Full()) {
			if p, err := place(i); err == nil {
				mine[p] = true
			}
		}
		for p := range mine {
			n[p]++
		}
	}
	out := []Place{}
	for _, p := range slices.Sorted(maps.Keys(n)) {
		out = append(out, Place{p, n[p]})
	}
	return out
}

var (
	placeForm  = regexp.MustCompile(`^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._-]+/?$`)
	githubForm = regexp.MustCompile(`^[A-Za-z0-9-]+(/[A-Za-z0-9._-]+)?$`)
)

// validateImages checks the image answers and tidies them.
func (c *Choices) validateImages() error {
	switch c.Images {
	case "", ImagesOff:
		c.Images, c.SignedPlaces, c.SignKey, c.SignGitHub = ImagesOff, []string{}, "", ""
		return nil
	case ImagesSigned, ImagesKnown:
	default:
		return fmt.Errorf("unknown image protection %q", c.Images)
	}
	c.SignedPlaces = slices.Compact(slices.Sorted(slices.Values(c.SignedPlaces)))
	c.SignKey, c.SignGitHub = strings.TrimSpace(c.SignKey), strings.Trim(strings.TrimSpace(c.SignGitHub), "/")
	if len(c.SignedPlaces) == 0 {
		if c.Images == ImagesSigned {
			return errors.New("pick at least one place whose images must be signed")
		}
		c.SignedPlaces, c.SignKey, c.SignGitHub = []string{}, "", ""
		return nil
	}
	for _, p := range c.SignedPlaces {
		if !placeForm.MatchString(p) {
			return fmt.Errorf("%q isn't a place images come from", p)
		}
	}
	switch {
	case c.SignKey == "" && c.SignGitHub == "":
		return errors.New("say who signs your images: paste your public key, or name your GitHub account")
	case c.SignKey != "" && c.SignGitHub != "":
		return errors.New("choose either a key or GitHub, not both")
	case strings.Contains(c.SignKey, "PRIVATE KEY"):
		return errors.New("that's a private key. Keep it secret. Paste the public one, usually cosign.pub")
	case c.SignKey != "":
		if _, err := publicKey(c.SignKey); err != nil {
			return errors.New("that isn't a public key. It should start with -----BEGIN PUBLIC KEY-----")
		}
		c.SignKey += "\n"
	case !githubForm.MatchString(strings.TrimPrefix(c.SignGitHub, "https://github.com/")):
		return errors.New("write the GitHub account as acme, or one repository as acme/shop")
	default:
		c.SignGitHub = strings.TrimPrefix(c.SignGitHub, "https://github.com/")
	}
	return nil
}

func publicKey(pem string) (crypto.PublicKey, error) {
	return cryptoutils.UnmarshalPEMToPublicKey([]byte(pem))
}

// githubSubject matches any workflow of an account, or of one repository. Names on GitHub
// ignore case.
func githubSubject(who string) string {
	return `(?i)^https://github\.com/` + regexp.QuoteMeta(who) + `/`
}

// ImageFacts is what the cluster and the registries say about the images in use.
type ImageFacts struct {
	Places []string // where images in use come from
	// Problems holds, for each image that must be signed, why Kyverno would refuse it.
	Problems map[string]string
	Secrets  []string // registry passwords in Kyverno's namespace
}

// imageRules returns the rules for the image answers.
func imageRules(c Choices, f ImageFacts) []Rule {
	var out []Rule
	if len(c.SignedPlaces) > 0 {
		out = append(out, signedImages(c, f))
	}
	if c.Images == ImagesKnown {
		out = append(out, knownImages(c, f))
	}
	return out
}

// forDebug returns a second policy for containers added to a running pod, as kubectl debug does.
// It is separate because Kyverno has no permission to report on them, only to refuse them.
func forDebug(o *unstructured.Unstructured) *unstructured.Unstructured {
	o = o.DeepCopy()
	o.SetName(o.GetName() + "-debug")
	spec := o.Object["spec"].(map[string]any)
	spec["evaluation"].(map[string]any)["background"] = map[string]any{"enabled": false}
	rules := spec["matchConstraints"].(map[string]any)["resourceRules"].([]any)
	rules[0].(map[string]any)["resources"] = []any{"pods/ephemeralcontainers"}
	return o
}

// knownImages is the rule that only images from known places may start.
func knownImages(c Choices, f ImageFacts) Rule {
	places := slices.Concat(f.Places, c.SignedPlaces, []string{pauseRepo})
	slices.Sort(places)
	places = slices.Compact(places)
	// The network test in step 6 uses one exact image, which can't change.
	// The watcher only counts when it's tied to exact content.
	pattern := strings.TrimSuffix(placesPattern(places), ")$") + "|" + regexp.QuoteMeta(proberImage) + "|" + regexp.QuoteMeta(watcherImage) + ":[0-9a-f]{12}@sha256:[0-9a-f]{64})$"
	re := regexp.MustCompile(pattern)
	return Rule{
		ID: knownRule, Title: "Images come from places you know",
		Why:    "An attacker can't bring in an image of their own.",
		Fix:    "Use an image from a place your apps already use, or run this wizard again after you add a new one.",
		Attack: "Run an image from an unknown place",
		CEL: `(object.spec.containers + object.spec.?initContainers.orValue([]) + object.spec.?ephemeralContainers.orValue([]))` +
			`.all(c, c.image.matches(` + strconv.Quote(pattern) + `))`,
		violate: func(_, c map[string]any) { c["image"] = "diamondkube-test.invalid/stranger/app:1.0" },
		debug:   true,
		check: func(pod map[string]any) string {
			for _, i := range podImages(pod) {
				if !re.MatchString(i) {
					return i + " isn't from a known place."
				}
			}
			return ""
		},
	}
}

// signedImages is the rule that images from some places need your signature.
func signedImages(c Choices, f ImageFacts) Rule {
	pattern := placesPattern(c.SignedPlaces)
	re := regexp.MustCompile(pattern)
	fix := "Sign it with your key: cosign sign --key cosign.key IMAGE@DIGEST"
	who := map[string]any{
		"key": map[string]any{"data": c.SignKey},
		// A public log entry is optional for a signature made with your own key.
		"ctlog": map[string]any{"insecureIgnoreTlog": true, "insecureIgnoreSCT": true},
	}
	if c.SignGitHub != "" {
		fix = "Build it with GitHub Actions in " + c.SignGitHub + ", and add a step that runs cosign sign."
		who = map[string]any{"keyless": map[string]any{"identities": []any{map[string]any{
			"issuer": githubIssuer, "subjectRegExp": githubSubject(c.SignGitHub)}}}}
	}
	return Rule{
		ID: signedRule, Title: "Your images are signed",
		Why:    "A signature proves that you built the image, and that nobody has changed it since.",
		Fix:    fix,
		Attack: "Run an image you didn't sign",
		check: func(pod map[string]any) string {
			var out []string
			for _, i := range podImages(pod) {
				if why := f.Problems[i]; why != "" && mustBeSigned(re, i) {
					out = append(out, i+" "+why)
				}
			}
			return strings.Join(out, " ")
		},
		debug: true,
		adjust: func(o *unstructured.Unstructured, action string) {
			o.SetKind("ImageValidatingPolicy")
			a := o.GetAnnotations()
			a[placesNote] = strings.Join(c.SignedPlaces, ",")
			o.SetAnnotations(a)
			spec := o.Object["spec"].(map[string]any)
			// Also keeps Kyverno from asking the registry again for an update that changes nothing.
			spec["matchConditions"] = []any{map[string]any{"name": "new-or-changed", "expression": "!" + unchanged}}
			spec["webhookConfiguration"] = map[string]any{"timeoutSeconds": int64(20)}
			spec["matchImageReferences"] = []any{map[string]any{"expression": fmt.Sprintf("ref.matches(%s) && !ref.matches(%s)", strconv.Quote(pattern), strconv.Quote(testImages))}}
			// A version tag can be moved to another image. This makes the cluster run exactly
			// the image that was checked.
			spec["validationConfigurations"] = map[string]any{"mutateDigest": action == "Deny", "verifyDigest": false, "required": false}
			spec["attestors"] = []any{map[string]any{"name": "you", "cosign": who}}
			spec["validations"] = []any{map[string]any{
				"expression": "(images.containers + images.initContainers + images.ephemeralContainers).all(i, verifyImageSignatures(i, [attestors.you]) > 0)",
				"message":    "Your images are signed. " + fix,
			}}
			if len(f.Secrets) > 0 {
				names := make([]any, len(f.Secrets))
				for i, s := range f.Secrets {
					names[i] = s
				}
				spec["credentials"] = map[string]any{"secrets": names}
			}
		},
	}
}

// testImages are the two images the wizard's own tests use.
var (
	testImages   = "^(" + placePattern(pauseRepo) + "|" + regexp.QuoteMeta(proberImage) + ")$"
	testImagesRE = regexp.MustCompile(testImages)
)

// mustBeSigned tells whether an image needs a signature. Our own test pods don't.
func mustBeSigned(places *regexp.Regexp, image string) bool {
	return places.MatchString(image) && !testImagesRE.MatchString(image)
}

// registry returns how Kyverno reads registries: only with the passwords in its own namespace.
// Your own docker login isn't used, because Kyverno doesn't have it.
func (c *Cluster) registry(ctx context.Context) ([]remote.Option, []string, error) {
	keys, names := authn.Keychain(authn.NewMultiKeychain()), []string{}
	ns, err := c.kyvernoNamespace(ctx)
	if err != nil {
		return nil, nil, err
	}
	if ns != "" {
		l, err := c.kube.CoreV1().Secrets(ns).List(ctx, metav1.ListOptions{FieldSelector: "type=" + string(corev1.SecretTypeDockerConfigJson)})
		if err == nil && len(l.Items) > 0 { // without permission, we carry on without passwords
			for _, s := range l.Items {
				names = append(names, s.Name)
			}
			slices.Sort(names)
			if keys, err = kauth.NewFromPullSecrets(ctx, l.Items); err != nil {
				return nil, nil, fmt.Errorf("read the registry passwords in %s: %w", ns, err)
			}
		}
	}
	return []remote.Option{remote.WithAuthFromKeychain(keys), remote.WithUserAgent(managedBy)}, names, nil
}

// kyvernoNamespace finds where Kyverno runs. It's empty if it doesn't.
func (c *Cluster) kyvernoNamespace(ctx context.Context) (string, error) {
	l, err := c.kube.AppsV1().Deployments("").List(ctx, metav1.ListOptions{LabelSelector: kyvernoLabels})
	if err != nil || len(l.Items) == 0 {
		return "", err
	}
	return l.Items[0].Namespace, nil
}

// imageFacts finds where today's images come from and, if you ask for signatures, which ones have one.
func (c *Cluster) imageFacts(ctx context.Context, ws []Workload, ch Choices) (ImageFacts, error) {
	f := ImageFacts{Problems: map[string]string{}}
	if err := ch.validateImages(); err != nil || ch.Images == ImagesOff {
		return f, err
	}
	if ch.Images == ImagesKnown {
		seen := map[string]bool{}
		for _, p := range placesOf(ws) {
			seen[p.Name] = true
		}
		// Other tools may add containers as pods start. Those only show in the pods.
		pods, err := c.kube.CoreV1().Pods("").List(ctx, metav1.ListOptions{})
		if err != nil {
			return f, fmt.Errorf("list pods: %w", err)
		}
		for _, p := range pods.Items {
			// Pods that are going away, and the wizard's own test pods, don't make a place known.
			if slices.Contains(systemNamespaces, p.Namespace) || strings.HasPrefix(p.Namespace, testPrefix) ||
				strings.HasPrefix(p.Name, testPrefix) || p.DeletionTimestamp != nil {
				continue
			}
			for _, x := range slices.Concat(p.Spec.InitContainers, p.Spec.Containers) {
				if at, err := place(x.Image); err == nil {
					seen[at] = true
				}
			}
		}
		f.Places = slices.Sorted(maps.Keys(seen))
	}
	if len(ch.SignedPlaces) == 0 {
		return f, nil
	}
	opts, secrets, err := c.registry(ctx)
	if err != nil {
		return f, err
	}
	f.Secrets = secrets
	v, err := newVerifier(ch, opts)
	if err != nil {
		return f, err
	}
	re := regexp.MustCompile(placesPattern(ch.SignedPlaces))
	todo := map[string]bool{}
	for _, w := range ws {
		for _, i := range podImages(w.Full()) {
			if mustBeSigned(re, i) {
				todo[i] = true
			}
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	slots := make(chan struct{}, 8)
	for i := range todo {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			one, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			why := problem(v.verify(one, i))
			mu.Lock()
			f.Problems[i] = why
			mu.Unlock()
		})
	}
	wg.Wait()
	return f, ctx.Err()
}

// verifier checks signatures with the same library and settings as Kyverno's policy.
type verifier struct {
	opts   cosign.CheckOpts
	remote []remote.Option
}

// newVerifier prepares the check of signatures. With your own key, no public log is asked. For GitHub, the
// signature must come from a workflow of the account that you named.
func newVerifier(c Choices, opts []remote.Option) (*verifier, error) {
	v := &verifier{remote: opts}
	if c.SignKey != "" {
		pub, err := publicKey(c.SignKey)
		if err != nil {
			return nil, err
		}
		if v.opts.SigVerifier, err = signature.LoadVerifier(pub, crypto.SHA256); err != nil {
			return nil, err
		}
		v.opts.IgnoreTlog, v.opts.IgnoreSCT = true, true
		return v, nil
	}
	root, err := cosign.TrustedRoot()
	if err != nil {
		return nil, fmt.Errorf("get the public keys of Sigstore, which GitHub signatures rely on: %w", err)
	}
	v.opts.TrustedMaterial, v.opts.Offline = root, true
	v.opts.Identities = []cosign.Identity{{Issuer: githubIssuer, SubjectRegExp: githubSubject(c.SignGitHub)}}
	return v, nil
}

// verify returns nil when the image has a valid signature from the right signer.
func (v *verifier) verify(ctx context.Context, image string) error {
	ref, err := name.ParseReference(image)
	if err != nil {
		return err
	}
	ro := append(slices.Clone(v.remote), remote.WithContext(ctx))
	// Reading the image first tells "can't read it" apart from "not signed".
	d, err := remote.Head(ref, ro...)
	if err != nil {
		return err
	}
	exact := ref.Context().Digest(d.Digest.String())
	o := v.opts
	o.RegistryClientOpts = []ociremote.Option{ociremote.WithRemoteOptions(ro...)}
	// Kyverno prefers the newer signature format when an image has both.
	if found, _, err := cosign.GetBundles(ctx, exact, o.RegistryClientOpts); err == nil && len(found) > 0 {
		o.NewBundleFormat, o.ClaimVerifier = true, cosign.IntotoSubjectClaimVerifier
		_, _, err = cosign.VerifyImageAttestations(ctx, exact, &o)
		return err
	}
	o.ClaimVerifier = cosign.SimpleClaimVerifier
	_, _, err = cosign.VerifyImageSignatures(ctx, exact, &o)
	return err
}

// problem explains a verification error in plain words. It returns "" for nil.
func problem(err error) string {
	var none *cosign.ErrNoSignaturesFound
	var reg *transport.Error
	var tag *cosign.ErrImageTagNotFound
	switch {
	case err == nil:
		return ""
	case errors.As(err, &none), errors.As(err, &tag):
		return "has no signature."
	case errors.As(err, &reg) && (reg.StatusCode == http.StatusUnauthorized || reg.StatusCode == http.StatusForbidden):
		return "can't be read. It doesn't exist, or its registry needs a password that Kyverno doesn't have."
	case errors.As(err, &reg) && reg.StatusCode == http.StatusNotFound:
		return "doesn't exist in its registry."
	case errors.As(err, &reg), errors.Is(err, context.DeadlineExceeded):
		return "couldn't be checked, because its registry didn't answer properly."
	}
	var net interface{ Timeout() bool }
	if errors.As(err, &net) {
		return "couldn't be checked, because this computer can't reach its registry."
	}
	return "is signed, but not by the signer you chose."
}
