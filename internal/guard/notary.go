//go:build !js

package guard

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/notaryproject/notation-go"
	"github.com/notaryproject/notation-go/registry"
	notaryverifier "github.com/notaryproject/notation-go/verifier"
	"github.com/notaryproject/notation-go/verifier/trustpolicy"
	"github.com/notaryproject/notation-go/verifier/truststore"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
)

// trusted holds the certificates that a Notary signature has to lead back to.
type trusted []*x509.Certificate

// GetCertificates returns them. There are none for time stamps: Kyverno's policy gets none either.
func (t trusted) GetCertificates(_ context.Context, kind truststore.Type, _ string) ([]*x509.Certificate, error) {
	if kind != truststore.TypeCA {
		return nil, errors.New("there are only certificates of signers")
	}
	return t, nil
}

// newNotary prepares the check of Notary signatures, with the same strictness as Kyverno.
func newNotary(cert string) (notation.Verifier, error) {
	certs, err := certificates(cert)
	if err != nil {
		return nil, err
	}
	const store = "you"
	return notaryverifier.New(&trustpolicy.Document{Version: "1.0", TrustPolicies: []trustpolicy.TrustPolicy{{
		Name: store, RegistryScopes: []string{"*"}, TrustedIdentities: []string{"*"}, TrustStores: []string{"ca:" + store},
		SignatureVerification: trustpolicy.SignatureVerification{VerificationLevel: trustpolicy.LevelStrict.Name},
	}}}, trusted(certs), nil)
}

// errUnsigned says that an image has no Notary signature at all.
var errUnsigned = errors.New("no Notary signature")

// notarized checks the Notary signature of an exact image, and notes when its certificate ends.
func notarized(ctx context.Context, v notation.Verifier, exact name.Digest, p *ImageProof, opts []remote.Option) error {
	r := &shelf{image: exact, opts: opts}
	_, seen, err := notation.Verify(ctx, v, r, notation.VerifyOptions{ArtifactReference: exact.String(), MaxSignatureAttempts: 10})
	if r.failed != nil {
		return r.failed
	}
	if r.found == 0 {
		return errUnsigned
	}
	if err != nil {
		return err
	}
	for _, o := range seen {
		if o.Error != nil {
			return o.Error
		}
		if o.EnvelopeContent != nil {
			for _, c := range o.EnvelopeContent.SignerInfo.CertificateChain {
				if day := c.NotAfter.UTC().Format(dateOnly); p.Ends == "" || day < p.Ends {
					p.Ends = day
				}
			}
		}
	}
	return nil
}

// shelf is an image in a registry, with the signatures next to it, as Notary's library wants it.
type shelf struct {
	image  name.Digest
	opts   []remote.Option
	found  int   // how many signatures there are
	failed error // why the registry couldn't be read
}

// described turns one library's description of a file into the other's.
func described(d v1.Descriptor) ocispec.Descriptor {
	return ocispec.Descriptor{MediaType: string(d.MediaType), Digest: digest.Digest(d.Digest.String()), Size: d.Size, ArtifactType: d.ArtifactType}
}

// Resolve describes the image itself.
func (s *shelf) Resolve(context.Context, string) (ocispec.Descriptor, error) {
	d, err := remote.Head(s.image, s.opts...)
	if err != nil {
		s.failed = err
		return ocispec.Descriptor{}, err
	}
	return described(*d), nil
}

// ListSignatures finds the Notary signatures next to the image.
func (s *shelf) ListSignatures(_ context.Context, _ ocispec.Descriptor, use func([]ocispec.Descriptor) error) error {
	l, err := remote.Referrers(s.image, s.opts...)
	if err != nil {
		s.failed = err
		return err
	}
	m, err := l.IndexManifest()
	if err != nil {
		return err
	}
	var out []ocispec.Descriptor
	for _, d := range m.Manifests {
		if d.ArtifactType == registry.ArtifactTypeNotation {
			out = append(out, described(d))
		}
	}
	if s.found = len(out); s.found == 0 {
		return nil
	}
	return use(out)
}

// maxSignature is the most that a signature may weigh. Real ones have a few thousand bytes.
const maxSignature = 4 << 20

// FetchSignatureBlob reads one signature.
func (s *shelf) FetchSignatureBlob(_ context.Context, d ocispec.Descriptor) ([]byte, ocispec.Descriptor, error) {
	i, err := remote.Image(s.image.Digest(d.Digest.String()), s.opts...)
	if err != nil {
		return nil, ocispec.Descriptor{}, err
	}
	m, err := i.Manifest()
	if err != nil {
		return nil, ocispec.Descriptor{}, err
	}
	if len(m.Layers) != 1 || m.Layers[0].Size > maxSignature {
		return nil, ocispec.Descriptor{}, errors.New("this isn't a signature")
	}
	l, err := i.LayerByDigest(m.Layers[0].Digest)
	if err != nil {
		return nil, ocispec.Descriptor{}, err
	}
	b, err := l.Compressed()
	if err != nil {
		return nil, ocispec.Descriptor{}, err
	}
	defer func() { _ = b.Close() }()
	text, err := io.ReadAll(io.LimitReader(b, maxSignature))
	return text, described(m.Layers[0]), err
}

// PushSignature isn't needed: we never sign anything.
func (*shelf) PushSignature(context.Context, string, []byte, ocispec.Descriptor, map[string]string) (blob, manifest ocispec.Descriptor, err error) {
	return blob, manifest, errors.New("this only reads")
}

// notaryProblem explains why a Notary signature doesn't count, or returns nothing if it's a common reason.
func notaryProblem(err error) string {
	switch s := err.Error(); {
	case errors.Is(err, errUnsigned):
		return "has no signature."
	case strings.Contains(s, "expired"):
		return "is signed, but the signature or its certificate has ended. Sign it again with a new one."
	case strings.Contains(s, "revo"):
		return fmt.Sprintf("is signed, but we couldn't make sure that its certificate wasn't withdrawn: %s.", strings.TrimSuffix(s, "."))
	}
	return ""
}
