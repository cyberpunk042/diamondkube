package guard

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	ociremote "github.com/sigstore/cosign/v3/pkg/oci/remote"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// proveSigned asks the cluster to run something unsigned from your own registry. A signature is
// stored next to its image, as an image that nobody signed. So it makes a real test, and nothing
// has to be uploaded. As with every test, no pod is created.
func (c *Cluster) proveSigned(ctx context.Context, ps Snapshot, namespaces []string) ([]Proof, error) {
	at := slices.IndexFunc(ps, func(o *unstructured.Unstructured) bool { return o.GetName() == policyPrefix+signedRule })
	if at < 0 {
		return nil, nil
	}
	pr := Proof{Rule: signedRule, Name: "Run an image you didn't sign"}
	done := func(outcome, detail string) ([]Proof, error) {
		pr.Outcome, pr.Detail = outcome, detail
		return []Proof{pr}, nil
	}
	if a, _, _ := unstructured.NestedStringSlice(ps[at].Object, "spec", "validationActions"); !slices.Contains(a, "Deny") {
		return done("reported", "This rule only reports, so nothing would block this.")
	}
	skip := excluded(ps[at])
	free := slices.IndexFunc(namespaces, func(n string) bool { return !slices.Contains(skip, n) })
	if free < 0 {
		return done("reported", "Every namespace is set to report only, so nothing would block this.")
	}
	pr.Namespace = namespaces[free]

	ws, err := c.Workloads(ctx)
	if err != nil {
		return nil, err
	}
	opts, _, err := c.registry(ctx)
	if err != nil {
		return nil, err
	}
	places := regexp.MustCompile(placesPattern(strings.Split(ps[at].GetAnnotations()[placesNote], ",")))
	try := func(image string) error {
		spec := compliantPod()
		spec["containers"].([]any)[0].(map[string]any)["image"] = image
		return c.tryPod(ctx, pr.Namespace, spec)
	}
	refused := func(err error) bool {
		// "Policy x error" means Kyverno couldn't check, which isn't the same.
		return err != nil && strings.Contains(err.Error(), "Policy "+policyPrefix+signedRule+" failed")
	}
	var seen []string
	last := ""
	for _, w := range ws {
		for _, image := range podImages(w.Pod) {
			if !mustBeSigned(places, image) || slices.Contains(seen, image) || len(seen) == 10 {
				continue
			}
			seen = append(seen, image)
			exact, unsigned, err := signatureOf(ctx, image, opts)
			if err != nil {
				last = err.Error()
				continue
			}
			if err := try(exact); err != nil { // the control
				last = err.Error()
				continue
			}
			switch err := try(unsigned); {
			case err == nil:
				return done("allowed", "The cluster accepted it. This rule isn't working.")
			case refused(err):
				return done("blocked", fmt.Sprintf("Kyverno accepted %s, which is signed, and refused another image from the same place, which isn't.", image))
			default:
				return done("invalid", "The test couldn't finish: "+err.Error())
			}
		}
	}
	if len(seen) == 0 {
		return done("not-tested", "No app uses an image that must be signed.")
	}
	return done("invalid", "None of your own images was accepted, so a refusal would prove nothing. "+last)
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
