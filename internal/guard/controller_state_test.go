package guard

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestControllerStatePersistenceAndResume(t *testing.T) {
	t.Parallel()
	now := time.Date(2027, 1, 2, 1, 0, 0, 0, time.UTC)
	path := filepath.Join(t.TempDir(), "controller-state.json")
	if got, err := LoadControllerState(path); err != nil || got != nil {
		t.Fatalf("absent state: got (%v, %v), want (nil, nil)", got, err)
	}

	makeCtrl := func(cluster string) *Controller {
		ctrl, err := NewController(ControllerConfig{Cluster: cluster}, ControllerHooks{
			Observe: func(context.Context) (*Plan, *Record, map[string]ObservedPolicy, error) {
				return &Plan{}, nil, nil, nil
			},
			Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		return ctrl
	}

	c1 := makeCtrl("prod")
	c1.RunOnce(t.Context())
	c1.RunOnce(t.Context())
	snap, err := c1.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snap.Cycles != 2 || len(snap.History) != 2 {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if err := SaveControllerState(path, snap); err != nil {
		t.Fatal(err)
	}

	loaded, err := LoadControllerState(path)
	if err != nil {
		t.Fatal(err)
	}
	c2 := makeCtrl("prod")
	if err := c2.RestoreState(loaded); err != nil {
		t.Fatal(err)
	}
	if !c2.Healthy() {
		t.Fatal("restored healthy controller should report Healthy=true")
	}
	s3 := c2.RunOnce(t.Context())
	if s3.Cycle != 3 {
		t.Fatalf("resumed cycle = %d, want 3", s3.Cycle)
	}

	// A hard link keeps the first file reachable across replacement, including on
	// Windows where os.Stat's file identity can be determined lazily by path.
	previousPath := filepath.Join(filepath.Dir(path), "previous-state.json")
	if err := os.Link(path, previousPath); err != nil {
		t.Fatal(err)
	}
	next, err := c2.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveControllerState(path, next); err != nil {
		t.Fatal(err)
	}
	previous, err := LoadControllerState(previousPath)
	if err != nil || previous == nil || previous.Digest != snap.Digest || previous.Cycles != 2 {
		t.Fatalf("previous state changed during replacement: %v, %v", previous, err)
	}
	if latest, err := LoadControllerState(path); err != nil || latest.Cycles != 3 {
		t.Fatalf("replacement state: %v, %v", latest, err)
	}

	// Cross-cluster restore and tampered files fail closed.
	wrong := makeCtrl("staging")
	if err := wrong.RestoreState(loaded); err == nil || !strings.Contains(err.Error(), "another cluster") {
		t.Fatalf("expected cross-cluster rejection, got %v", err)
	}
	if err := os.WriteFile(path, []byte(`{"version":1,"extra":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadControllerState(path); err == nil {
		t.Fatal("expected strict decode rejection")
	}
}
