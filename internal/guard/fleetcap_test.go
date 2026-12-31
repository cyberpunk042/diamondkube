package guard

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// A kubeconfig full of dead contexts must not leak a goroutine per cluster, per run:
// never more than maxOrphans sign-in helpers may be stuck at the same moment. When the
// slots are all held, a cluster is skipped with a word instead of adding another orphan.
func TestFleetCapsStuckHelpers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		names := make([]string, 3*maxOrphans)
		for i := range names {
			names[i] = strings.Repeat("x", i+1) // distinct, so none are deduped
		}
		var live, peak, spawned atomic.Int32
		l := fleet(t.Context(), names, func(ctx context.Context, name string) (*Standing, error) {
			if n := live.Add(1); n > peak.Load() {
				peak.Store(n)
			}
			spawned.Add(1)
			time.Sleep(2 * patience) // a sign-in helper that ignores us
			live.Add(-1)
			return nil, ctx.Err()
		})
		if got := peak.Load(); got > maxOrphans {
			t.Errorf("%d helpers stuck at once, want at most %d", got, maxOrphans)
		}
		if int(spawned.Load()) > len(names) {
			t.Errorf("%d helpers for %d clusters", spawned.Load(), len(names))
		}
		var words int
		for _, s := range l {
			if strings.Contains(s.Problem, "skipped") || strings.Contains(s.Problem, "didn't answer") {
				words++
			}
		}
		if words != len(names) {
			t.Errorf("%d of %d clusters got a word about their cluster", words, len(names))
		}
		time.Sleep(3 * patience) // the stuck ones end, and the slots drain
		if n := len(orphans); n != 0 {
			t.Errorf("%d slots still held after every helper ended", n)
		}
	})
}
