//go:build !js

package guard

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/remote/transport"
	"github.com/notaryproject/notation-go"
	"github.com/notaryproject/notation-go/registry"
	"github.com/sigstore/cosign/v3/pkg/cosign"
	"github.com/sigstore/cosign/v3/pkg/oci"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/sigstore/pkg/signature"
)

// verifier checks signatures with the same library and settings as Kyverno's policy.
type verifier struct {
	opts   []cosign.CheckOpts // one of them has to fit, for a key that can be used in more than one way
	notary notation.Verifier  // instead of opts, for a Notary certificate
	proofs []string           // what else the signer has to state
	from   string             // where the image must have been built, in words
	remote []remote.Option
}

// newVerifier prepares the check of signatures. With your own key, no public log is asked. For GitHub, the
// signature must come from a workflow of the account that you named, and from the branch.
func newVerifier(c Choices, opts []remote.Option) (_ *verifier, err error) {
	v := &verifier{remote: opts, proofs: c.Proofs, from: fromWords(c.SignFrom)}
	if c.SignCert != "" {
		v.notary, err = newNotary(c.SignCert)
		return v, err
	}
	if c.SignKey != "" {
		pub, err := publicKey(c.SignKey)
		if err != nil {
			return nil, err
		}
		for _, h := range hashes(pub) {
			var o cosign.CheckOpts
			if o.SigVerifier, err = signature.LoadVerifier(pub, h); err != nil {
				return nil, err
			}
			// A key-signed image needs no public log entry: the signature is checked
			// against the key you pasted. DIAMONDKUBE_REQUIRE_TLOG=1 opts back into
			// requiring one, for anyone who wants the extra freshness guarantee.
			if os.Getenv("DIAMONDKUBE_REQUIRE_TLOG") != "1" {
				o.IgnoreTlog, o.IgnoreSCT = true, true
			}
			v.opts = append(v.opts, o)
		}
		return v, nil
	}
	root, err := cosign.TrustedRoot()
	if err != nil {
		return nil, fmt.Errorf("get the public keys of Sigstore, which GitHub signatures rely on: %w", err)
	}
	o := cosign.CheckOpts{TrustedMaterial: root, Offline: true,
		Identities: []cosign.Identity{{Issuer: githubIssuer, SubjectRegExp: githubSubject(c.SignGitHub, c.SignFrom)}}}
	if strings.HasPrefix(c.SignFrom, oneBranch) {
		o.CertGithubWorkflowRef = c.SignFrom
	}
	v.opts = append(v.opts, o)
	return v, nil
}

// check says whether the right signer signed an image and stated all that it must prove, and what that was.
func (v *verifier) check(ctx context.Context, image string) ImageProof {
	p := ImageProof{Image: image}
	stated, err := v.verify(ctx, image, &p)
	if p.Problem = problem(err); err != nil {
		if v.from != "" && p.Problem == otherSigner {
			p.Problem = "is signed, but not by the signer you chose, or not from " + v.from + "."
		}
		return p
	}
	var not []string
	for _, x := range v.proofs {
		if !slices.Contains(stated, x) {
			not = append(not, "doesn't "+proofWords[x])
		}
	}
	if len(not) > 0 {
		p.Problem = "is signed, but " + strings.Join(not, ", and ") + "."
	}
	return p
}

// verify returns no error when the image has a valid signature from the right signer. It returns the proofs that
// the same signer stated, and notes in p what they say.
func (v *verifier) verify(ctx context.Context, image string, p *ImageProof) ([]string, error) {
	ref, err := name.ParseReference(image)
	if err != nil {
		return nil, err
	}
	ro := append(slices.Clone(v.remote), remote.WithContext(ctx))
	// Reading the image first tells "can't read it" apart from "not signed".
	d, err := remote.Head(ref, ro...)
	if err != nil {
		return nil, err
	}
	exact := ref.Context().Digest(d.Digest.String())
	if v.notary != nil {
		return nil, notarized(ctx, v.notary, exact, p, ro)
	}
	ociOpts := []ociremote.Option{ociremote.WithRemoteOptions(ro...)}
	found, _, err := cosign.GetBundles(ctx, exact, ociOpts)
	bundles := err == nil && len(found) > 0
	// Each proof on its own, as in the policy: one way to use the key may have signed the image, and another one a proof.
	signed, stated := false, []string{}
	for _, o := range v.opts {
		o.RegistryClientOpts = ociOpts
		var said []oci.Signature
		// Kyverno prefers the newer signature format when an image has both.
		if o.NewBundleFormat = bundles; bundles {
			o.ClaimVerifier = cosign.IntotoSubjectClaimVerifier
			said, _, err = cosign.VerifyImageAttestations(ctx, exact, &o)
		} else {
			plain := o
			plain.ClaimVerifier = cosign.SimpleClaimVerifier
			if _, _, err = cosign.VerifyImageSignatures(ctx, exact, &plain); len(v.proofs) > 0 {
				o.ClaimVerifier = cosign.IntotoSubjectClaimVerifier
				said, _, _ = cosign.VerifyImageAttestations(ctx, exact, &o)
			}
		}
		signed = signed || err == nil
		for _, s := range said {
			b, err := s.Payload()
			if err != nil {
				continue
			}
			if kind, says, err := readStatement(b); err == nil {
				if x := p.learn(kind, says); x != "" {
					stated = append(stated, x)
				}
			}
		}
	}
	if signed {
		err = nil
	}
	return stated, err
}

// otherSigner is what we say about a signature that isn't yours.
const otherSigner = "is signed, but not by the signer you chose."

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
	if s := notaryProblem(err); s != "" {
		return s
	}
	var net interface{ Timeout() bool }
	if errors.As(err, &net) {
		return "couldn't be checked, because this computer can't reach its registry."
	}
	return otherSigner
}

// signatureOf returns an image's exact address, and that of the signature stored next to it.
func signatureOf(ctx context.Context, image string, opts []remote.Option) (string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ref, err := name.ParseReference(image)
	if err != nil {
		return "", "", err
	}
	opts = append(slices.Clone(opts), remote.WithContext(ctx))
	d, err := remote.Head(ref, opts...)
	if err != nil {
		return "", "", err
	}
	exact := ref.Context().Digest(d.Digest.String())
	if l, err := ociremote.Referrers(exact, "", ociremote.WithRemoteOptions(opts...)); err == nil {
		for _, m := range l.Manifests {
			if strings.HasPrefix(m.ArtifactType, "application/vnd.dev.sigstore.bundle") || m.ArtifactType == registry.ArtifactTypeNotation {
				return exact.String(), ref.Context().Digest(m.Digest.String()).String(), nil
			}
		}
	}
	tag, err := ociremote.SignatureTag(exact, ociremote.WithRemoteOptions(opts...))
	if err != nil {
		return "", "", err
	}
	if d, err = remote.Head(tag, opts...); err != nil {
		return "", "", fmt.Errorf("%s has no signature", image)
	}
	return exact.String(), tag.Context().Digest(d.Digest.String()).String(), nil
}
