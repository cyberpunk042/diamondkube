//go:build !js

package guard

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"
)

// forward opens a port on this computer that leads to a pod of a service.
func (c *Cluster) forward(ctx context.Context, s *corev1.Service) (address string, end func(), err error) {
	pods, err := c.kube.CoreV1().Pods(s.Namespace).List(ctx, metav1.ListOptions{LabelSelector: labels.SelectorFromSet(s.Spec.Selector).String()})
	if err != nil {
		return "", nil, fmt.Errorf("list pods: %w", err)
	}
	i := slices.IndexFunc(pods.Items, func(p corev1.Pod) bool { return ready(&p) })
	if i < 0 {
		return "", nil, fmt.Errorf("no pod of %s in %s is ready", s.Name, s.Namespace)
	}
	p := pods.Items[i]
	u := c.kube.CoreV1().RESTClient().Post().Resource("pods").Namespace(p.Namespace).Name(p.Name).SubResource("portforward").URL()
	rt, up, err := spdy.RoundTripperFor(c.cfg)
	if err != nil {
		return "", nil, err
	}
	ws, err := portforward.NewSPDYOverWebsocketDialer(u, c.cfg)
	if err != nil {
		return "", nil, err
	}
	// Newer clusters take WebSocket, and older ones only SPDY
	d := portforward.NewFallbackDialer(ws, spdy.NewDialer(up, &http.Client{Transport: rt}, http.MethodPost, u), func(error) bool { return true })
	stop, open, failed := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	f, err := portforward.NewOnAddresses(d, []string{"127.0.0.1"}, []string{fmt.Sprintf("0:%d", targetPort(s.Spec.Ports[0], p))}, stop, open, io.Discard, io.Discard)
	if err != nil {
		return "", nil, err
	}
	go func() { failed <- f.ForwardPorts() }()
	select {
	case <-ctx.Done():
		close(stop)
		return "", nil, ctx.Err()
	case err := <-failed:
		return "", nil, fmt.Errorf("reach %s in %s: %w", p.Name, p.Namespace, err)
	case <-open:
	}
	ports, err := f.GetPorts()
	if err != nil {
		close(stop)
		return "", nil, err
	}
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(int(ports[0].Local))), func() { close(stop) }, nil
}
