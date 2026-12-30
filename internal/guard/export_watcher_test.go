package guard

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// A watcher Deployment with no container (edited by hand) must be reported,
// not panic exportWatcher on Containers[0].
func TestExportWatcherNoContainer(t *testing.T) {
	t.Parallel()
	c := &Cluster{kube: kubefake.NewSimpleClientset(&appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Name: WatcherNotes, Namespace: WatcherSpace},
		Spec: appsv1.DeploymentSpec{Template: corev1.PodTemplateSpec{
			Spec: corev1.PodSpec{}, // no containers
		}},
	})}
	if _, err := c.exportWatcher(context.Background()); err == nil {
		t.Fatal("exportWatcher should error on a container-less deployment, got nil")
	}
}
