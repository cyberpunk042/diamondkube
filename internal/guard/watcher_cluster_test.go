//go:build cluster

package guard

import (
	"maps"
	"slices"
	"testing"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Every part of the watcher has to be accepted by a real API server, also the second time, with other settings. Its
// program doesn't run here: the image doesn't exist.
func TestWatcherIsAccepted(t *testing.T) {
	c, ctx := testCluster(t)
	t.Setenv("DIAMONDKUBE_IMAGE", "example.org/watcher@sha256:0000000000000000000000000000000000000000000000000000000000000000")
	if _, err := c.kube.CoreV1().Namespaces().Get(ctx, WatcherSpace, metav1.GetOptions{}); err == nil {
		t.Skip("someone's watcher is there already")
	}
	system, err := c.kube.CoreV1().Namespaces().Get(ctx, metav1.NamespaceSystem, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	r := &Record{Version: recordVersion, Cluster: string(system.UID), Answers: Choices{Profile: Production, Strictness: Enforce}, Places: []string{}}
	t.Cleanup(func() {
		if err := c.RemoveWatcher(ctx); err != nil {
			t.Error(err)
		}
	})
	for _, x := range []struct {
		wish WatcherWish
		told []string
		want []string
	}{
		{WatcherWish{Slack: "https://hooks.example.org/1", Key: "k", From: "a@example.org", To: "b@example.org", Daily: "08:00", Zone: "UTC"}, []string{"slack", "email"}, []string{"email-from", "email-to", "resend-key", "slack-webhook"}},
		{WatcherWish{Slack: "https://hooks.example.org/2", Daily: "09:00", Zone: "UTC"}, []string{"slack"}, []string{"slack-webhook"}},
	} {
		if err := c.InstallWatcher(ctx, r, x.wish, x.told); err != nil {
			t.Fatal(err)
		}
		s, err := c.kube.CoreV1().Secrets(WatcherSpace).Get(ctx, WatcherSecret, metav1.GetOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if got := slices.Sorted(maps.Keys(s.Data)); !slices.Equal(got, x.want) || string(s.Data["slack-webhook"]) != x.wish.Slack {
			t.Errorf("the secret has %v, want %v", got, x.want)
		}
		if d, err := c.kube.AppsV1().Deployments(WatcherSpace).List(ctx, metav1.ListOptions{}); err != nil || len(d.Items) != 1 {
			t.Error("the watcher isn't there:", err)
		}
	}
}
