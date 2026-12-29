package guard

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

// An app in a namespace that someone is deleting goes away by itself, so our rules didn't break it.
func TestDeletedAppsArentBroken(t *testing.T) {
	now := metav1.Now()
	app := func(ns, name string, ready int32) *appsv1.Deployment {
		return &appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Status: appsv1.DeploymentStatus{Replicas: 1, ReadyReplicas: ready}}
	}
	c := &Cluster{kube: kubefake.NewClientset(
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "shop"}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "old", DeletionTimestamp: &now, Finalizers: []string{"kubernetes"}}},
		app("shop", "web", 1), app("shop", "broken", 0), app("old", "web", 0))}
	apps, _, err := c.running(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, there := apps["old/web"]; there || !apps["shop/web"] || len(apps) != 2 {
		t.Error(apps)
	}
}
