package guard

import (
	"context"
	"errors"

	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// A web page can't read other people's registries, so the demo can't check signatures. It says so for every image.
var errInBrowser = errors.New("couldn't be checked, because this demo runs in your browser and can't read registries.")

// verifier stands in for the one in verify.go, which reads signatures from registries.
type verifier struct{}

func newVerifier(Choices, []remote.Option) (*verifier, error) { return &verifier{}, nil }
func (*verifier) verify(context.Context, string) error        { return errInBrowser }
func problem(err error) string                                { return err.Error() }
func signatureOf(context.Context, string, []remote.Option) (string, string, error) {
	return "", "", errInBrowser
}
