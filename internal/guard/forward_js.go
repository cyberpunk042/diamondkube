package guard

import (
	"context"
	"errors"

	corev1 "k8s.io/api/core/v1"
)

// forward isn't possible from a web page.
func (*Cluster) forward(context.Context, *corev1.Service) (string, func(), error) {
	return "", nil, errors.New("a web page can't listen to a cluster's network")
}
