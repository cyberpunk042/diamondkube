//go:build !js

package guard

import (
	"context"
	"crypto"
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
	"github.com/sigstore/cosign/v3/pkg/cosign"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"github.com/sigstore/sigstore/pkg/signature"
)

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
		// A key-signed image needs no public log entry: the signature is checked
		// against the key you pasted. DIAMONDKUBE_REQUIRE_TLOG=1 opts back into
		// requiring one, for anyone who wants the extra freshness guarantee.
		if os.Getenv("DIAMONDKUBE_REQUIRE_TLOG") != "1" {
			v.opts.IgnoreTlog, v.opts.IgnoreSCT = true, true
		}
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
			if strings.HasPrefix(m.ArtifactType, "application/vnd.dev.sigstore.bundle") {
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
