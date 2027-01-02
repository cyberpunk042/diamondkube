package guard

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
	dynfake "k8s.io/client-go/dynamic/fake"
	ktesting "k8s.io/client-go/testing"
)

func TestWatchForTriggersCoalesceSkipAndReconnect(t *testing.T) {
	t.Parallel()

	dyn := dynfake.NewSimpleDynamicClient(runtime.NewScheme())
	var (
		mu       sync.Mutex
		netCount int
		skipped  []schema.GroupVersionResource
		netWatch = watch.NewFake()
		netTwo   = watch.NewFake()
	)
	dyn.PrependWatchReactor("networkpolicies", func(ktesting.Action) (bool, watch.Interface, error) {
		mu.Lock()
		defer mu.Unlock()
		netCount++
		if netCount == 1 {
			return true, netWatch, nil
		}
		return true, netTwo, nil
	})
	dyn.PrependWatchReactor("validatingpolicies", func(ktesting.Action) (bool, watch.Interface, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Group: "policies.kyverno.io", Resource: "validatingpolicies"}, "", errors.New("denied"))
	})

	c := &Cluster{dyn: dyn}
	var triggers atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- c.WatchForTriggers(ctx, ControllerWatchConfig{
			Targets:           []WatchTarget{{GVR: networkGVR}, {GVR: policyGVR}},
			Debounce:          30 * time.Millisecond,
			ReconnectDelay:    20 * time.Millisecond,
			MaxReconnectDelay: 50 * time.Millisecond,
			OnSkip: func(gvr schema.GroupVersionResource, _ error) {
				mu.Lock()
				skipped = append(skipped, gvr)
				mu.Unlock()
			},
		}, func() { triggers.Add(1) })
	}()

	waitFor := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", desc)
	}

	waitFor("forbidden target skip and initial watch", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(skipped) == 1 && skipped[0] == policyGVR && netCount == 1
	})

	obj := &unstructured.Unstructured{Object: map[string]any{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": map[string]any{"name": "np1", "namespace": "shop"}}}
	// Bookmark must not trigger.
	netWatch.Action(watch.Bookmark, obj)
	time.Sleep(60 * time.Millisecond)
	if got := triggers.Load(); got != 0 {
		t.Fatalf("bookmark should not trigger, got %d", got)
	}

	// Burst of events must coalesce into a single trigger.
	netWatch.Add(obj)
	netWatch.Modify(obj)
	netWatch.Delete(obj)
	waitFor("coalesced trigger", func() bool { return triggers.Load() == 1 })

	// Closing stream triggers reconnect and resumes firing events.
	netWatch.Stop()
	waitFor("reconnect", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return netCount >= 2
	})
	netTwo.Add(obj)
	waitFor("post-reconnect trigger", func() bool { return triggers.Load() == 2 })

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestWatchForTriggersValidation(t *testing.T) {
	t.Parallel()
	var nilCluster *Cluster
	if err := nilCluster.WatchForTriggers(context.Background(), ControllerWatchConfig{}, func() {}); err == nil {
		t.Fatal("expected nil cluster error")
	}
	c := &Cluster{dyn: dynfake.NewSimpleDynamicClient(runtime.NewScheme())}
	if err := c.WatchForTriggers(context.Background(), ControllerWatchConfig{}, nil); err == nil {
		t.Fatal("expected nil trigger error")
	}
	if len(DefaultWatchTargets()) == 0 {
		t.Fatal("expected non-empty default watch targets")
	}
}
