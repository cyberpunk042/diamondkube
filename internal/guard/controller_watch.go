package guard

import (
	"context"
	"errors"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/watch"
)

const (
	defaultWatchDebounce       = 2 * time.Second
	defaultWatchReconnectDelay = 2 * time.Second
	defaultWatchMaxReconnect   = 60 * time.Second
)

// WatchTarget identifies one Kubernetes policy resource stream to watch for trigger events.
// An empty Namespace watches all namespaces (or the resource cluster-wide).
type WatchTarget struct {
	GVR       schema.GroupVersionResource
	Namespace string
}

// ControllerWatchConfig tunes event-driven watch triggers for Controller.Trigger().
type ControllerWatchConfig struct {
	Targets           []WatchTarget
	Debounce          time.Duration
	ReconnectDelay    time.Duration
	MaxReconnectDelay time.Duration
	OnSkip            func(schema.GroupVersionResource, error)
}

// DefaultWatchTargets returns the read-only policy resource streams monitored by default
// for event-driven reconciliation triggers.
func DefaultWatchTargets() []WatchTarget {
	return []WatchTarget{
		{GVR: networkGVR},
		{GVR: lockGVR},
		{GVR: lockBindGVR},
		{GVR: policyGVR},
		{GVR: imagePolicyGVR},
		{GVR: generatingGVR},
		{GVR: ciliumGVR},
		{GVR: ciliumWideGVR},
		{GVR: calicoGVR},
		{GVR: accessGVR},
		{GVR: encryptGVR},
		{GVR: serverGVR},
		{GVR: identityGVR},
		{GVR: guardGVR},
		{GVR: tracingGVR},
	}
}

// debouncer coalesces bursts of watch events into one trigger call after delay.
type debouncer struct {
	delay   time.Duration
	trigger func()

	mu      sync.Mutex
	timer   *time.Timer
	stopped bool
}

func newDebouncer(delay time.Duration, trigger func()) *debouncer {
	return &debouncer{delay: delay, trigger: trigger}
}

// fire schedules trigger after the debounce delay unless a pending timer is already armed.
func (d *debouncer) fire() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}
	if d.timer == nil {
		d.timer = time.AfterFunc(d.delay, func() {
			d.mu.Lock()
			if d.stopped {
				d.mu.Unlock()
				return
			}
			d.timer = nil
			d.mu.Unlock()
			d.trigger()
		})
	}
}

// stop cancels any pending timer and prevents subsequent trigger invocations.
func (d *debouncer) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopped = true
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
}

// WatchForTriggers watches configured Kubernetes policy resources and calls trigger whenever
// objects are added, modified or deleted (coalesced by Debounce). Missing CRDs (404/NoMatch)
// and denied optional resources (403) are skipped gracefully via OnSkip. It blocks until ctx ends.
func (c *Cluster) WatchForTriggers(ctx context.Context, cfg ControllerWatchConfig, trigger func()) error {
	if c == nil || c.dyn == nil {
		return errors.New("watch triggers require a connected dynamic client")
	}
	if trigger == nil {
		return errors.New("watch triggers require a trigger callback")
	}
	if len(cfg.Targets) == 0 {
		cfg.Targets = DefaultWatchTargets()
	}
	if cfg.Debounce <= 0 {
		cfg.Debounce = defaultWatchDebounce
	}
	if cfg.ReconnectDelay <= 0 {
		cfg.ReconnectDelay = defaultWatchReconnectDelay
	}
	if cfg.MaxReconnectDelay <= 0 {
		cfg.MaxReconnectDelay = defaultWatchMaxReconnect
	}
	if cfg.MaxReconnectDelay < cfg.ReconnectDelay {
		cfg.MaxReconnectDelay = cfg.ReconnectDelay
	}

	deb := newDebouncer(cfg.Debounce, trigger)
	defer deb.stop()

	var wg sync.WaitGroup
	for _, target := range cfg.Targets {
		wg.Go(func() {
			c.watchTarget(ctx, target, cfg, deb.fire)
		})
	}
	wg.Wait()
	return ctx.Err()
}

// watchTarget maintains one resilient watch stream for target until ctx ends or it is skipped.
func (c *Cluster) watchTarget(ctx context.Context, target WatchTarget, cfg ControllerWatchConfig, onEvent func()) {
	backoff := cfg.ReconnectDelay
	for {
		if ctx.Err() != nil {
			return
		}
		res := c.dyn.Resource(target.GVR)
		var (
			w   watch.Interface
			err error
		)
		opts := metav1.ListOptions{AllowWatchBookmarks: true}
		if target.Namespace != "" {
			w, err = res.Namespace(target.Namespace).Watch(ctx, opts)
		} else {
			w, err = res.Watch(ctx, opts)
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if apierrors.IsNotFound(err) || apierrors.IsForbidden(err) || meta.IsNoMatchError(err) {
				if cfg.OnSkip != nil {
					cfg.OnSkip(target.GVR, err)
				}
				return
			}
			if !waitWatchBackoff(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, cfg.MaxReconnectDelay)
			continue
		}

		backoff = cfg.ReconnectDelay
		sawError := false
		for running := true; running; {
			select {
			case <-ctx.Done():
				w.Stop()
				return
			case ev, ok := <-w.ResultChan():
				if !ok {
					running = false
					break
				}
				switch ev.Type {
				case watch.Added, watch.Modified, watch.Deleted:
					onEvent()
				case watch.Bookmark:
				case watch.Error:
					sawError = true
					running = false
				}
			}
		}
		w.Stop()
		if sawError {
			if !waitWatchBackoff(ctx, backoff) {
				return
			}
			backoff = min(backoff*2, cfg.MaxReconnectDelay)
		} else if !waitWatchBackoff(ctx, cfg.ReconnectDelay) {
			return
		}
	}
}

// waitWatchBackoff sleeps for d or returns false early when ctx is cancelled.
func waitWatchBackoff(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
