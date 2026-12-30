package guard

import (
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestLooksAddUp(t *testing.T) {
	t.Parallel()
	first := looked{ok: true, user: 5, ran: 1, folders: []string{"/b"}, stuck: []string{"/etc/x"}, lowPort: true}
	got := first.with(looked{ok: true, user: 5, ran: 9, folders: []string{"/a", "/b"}})
	if !slices.Equal(got.folders, []string{"/a", "/b"}) || !slices.Equal(got.stuck, []string{"/etc/x"}) || !got.lowPort || got.ran != 9 {
		t.Errorf("what it wrote earlier still needs a place: %+v", got)
	}
}

func TestRunsBelongToOneVersion(t *testing.T) {
	t.Parallel()
	w := Workload{Namespace: "a", Kind: "CronJob", Name: "b", Pod: map[string]any{"spec": map[string]any{"x": "1"}}}
	r := &Runs{apps: map[string]*jobSeen{w.id(): {spec: versionOf(w), containers: map[string]looked{"c": {ok: true}}}}}
	if len(r.of(w)) != 1 {
		t.Error("it's the same job")
	}
	w.Pod = map[string]any{"spec": map[string]any{"x": "2"}}
	if len(r.of(w)) != 0 || len((*Runs)(nil).of(w)) != 0 {
		t.Error("a changed job may write other files")
	}
}

func TestOwnerOf(t *testing.T) {
	t.Parallel()
	l := []metav1.OwnerReference{{APIVersion: "example.com/v1", Kind: "Job", Name: "other"}, {APIVersion: "batch/v1", Kind: "Job", Name: "mine"}}
	if o := ownerOf(l, "Job"); o == nil || o.Name != "mine" {
		t.Error(o)
	}
	if ownerOf(l, "CronJob") != nil {
		t.Error("there is none")
	}
}

func TestRunsNow(t *testing.T) {
	t.Parallel()
	p := &corev1.Pod{Status: corev1.PodStatus{InitContainerStatuses: []corev1.ContainerStatus{{Name: "first", State: corev1.ContainerState{Terminated: &corev1.ContainerStateTerminated{}}}},
		ContainerStatuses: []corev1.ContainerStatus{{Name: "main", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}}}}}
	if runs(p, "first") || !runs(p, "main") || runs(p, "none") {
		t.Error("only main runs")
	}
}

func TestLasted(t *testing.T) {
	t.Parallel()
	for d, want := range map[time.Duration]string{0: "1 second", 16 * time.Second: "16 seconds", 3 * time.Minute: "3 minutes", 30 * time.Hour: "30 hours"} {
		if got := lasted(d); got != want {
			t.Errorf("%s: %s", d, got)
		}
	}
}
