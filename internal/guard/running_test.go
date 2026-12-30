package guard

import (
	"encoding/json"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kubefake "k8s.io/client-go/kubernetes/fake"

	mail "github.com/cyberpunk042/diamondkube/internal/alert"
)

// An app in a namespace that someone is deleting goes away by itself, so our rules didn't break it.
func TestDeletedAppsArentBroken(t *testing.T) {
	t.Parallel()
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
	if _, there := apps["old/web"]; there || !apps["shop/web"].work() || apps["shop/broken"].work() || len(apps) != 2 {
		t.Error(apps)
	}
}

// Someone just clicked "Start the watcher". Its first check takes a moment, and its first message is noted
// before it's sent. Neither is a problem yet.
func TestWatcherJustStarted(t *testing.T) {
	t.Parallel()
	now := time.Now()
	state := func(started, checked, message time.Time) *WatcherState {
		n := Notes{Checked: checked}
		if !message.IsZero() {
			n.Waiting = []mail.Message{{At: message}}
		}
		b, err := json.Marshal(n)
		if err != nil {
			t.Fatal(err)
		}
		c := &Cluster{kube: kubefake.NewClientset(
			&appsv1.Deployment{ObjectMeta: metav1.ObjectMeta{Name: WatcherNotes, Namespace: WatcherSpace}, Status: appsv1.DeploymentStatus{ReadyReplicas: 1,
				Conditions: []appsv1.DeploymentCondition{{Type: appsv1.DeploymentProgressing, LastUpdateTime: metav1.NewTime(started)}}}},
			&corev1.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: WatcherNotes, Namespace: WatcherSpace}, Data: map[string]string{notesKey: string(b)}},
		)}
		s, err := c.WatcherState(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	old, just := now.Add(-time.Hour), now.Add(-2*time.Second)
	if s := state(just, time.Time{}, time.Time{}); !s.Starting || s.Problem != "" || s.Running {
		t.Errorf("just started: %+v", s)
	}
	if s := state(old, time.Time{}, time.Time{}); s.Starting || s.Problem == "" {
		t.Errorf("it never checked anything in an hour: %+v", s)
	}
	if s := state(just, just, just); !s.Running || s.Starting || s.Waiting != 0 || s.Told {
		t.Errorf("its first message is on its way: %+v", s)
	}
	if s := state(old, just, old); s.Waiting != 1 {
		t.Errorf("a message can't be sent for an hour: %+v", s)
	}
}

// An app that someone updates or makes bigger while we watch isn't broken. One that loses a copy is.
func TestUpdatesArentBroken(t *testing.T) {
	t.Parallel()
	for _, x := range []struct {
		name             string
		before, now      copies
		broken, starting bool
	}{
		{"nothing happens", copies{2, 2, false}, copies{2, 2, false}, false, false},
		{"an update adds a copy first", copies{1, 1, false}, copies{1, 2, false}, false, true},
		{"an update takes one away first", copies{4, 4, false}, copies{3, 5, true}, false, true},
		{"an update of the only copy", copies{1, 1, false}, copies{0, 1, true}, false, true},
		{"it gets bigger", copies{2, 2, false}, copies{2, 5, false}, false, true},
		{"it gets smaller", copies{3, 3, false}, copies{1, 1, false}, false, false},
		{"it loses a copy", copies{2, 2, false}, copies{1, 2, false}, true, false},
		{"it loses the last one", copies{1, 1, false}, copies{0, 1, false}, true, false},
		{"it didn't work before", copies{0, 1, false}, copies{0, 1, false}, false, false},
		{"it was turned off", copies{1, 1, false}, copies{0, 0, false}, true, false},
	} {
		broken, starting := compare(map[string]copies{"a/b": x.before}, map[string]copies{"a/b": x.now})
		if (broken != "") != x.broken || (starting != "") != x.starting {
			t.Errorf("%s: broken %q, starting %q", x.name, broken, starting)
		}
	}
	if b, s := compare(map[string]copies{"a/b": {1, 1, false}}, nil); b+s != "" {
		t.Error("a deleted app isn't broken:", b, s)
	}
}
