package traffic

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"time"
)

// Keeper is where the notes go.
type Keeper interface {
	Load(ctx context.Context) ([]byte, error)
	Save(ctx context.Context, b []byte) error
}

// Learner listens to a network for as long as it runs, and keeps the notes.
type Learner struct {
	Source Source
	Keep   Keeper
	Every  time.Duration // between two saves
	Log    func(string)
	Retry  time.Duration
}

// Run ends with ctx. If the network can't be reached, it tries again and again.
// Zero Every and Retry get the usual minute and 15 seconds: a zero Retry would
// spin the retry loop, and a zero Every would panic NewTicker.
func (l *Learner) Run(ctx context.Context) error {
	if l.Log == nil {
		l.Log = func(string) {} // a caller that forgot one still gets retries, not a panic
	}
	l.Every = cmp.Or(l.Every, time.Minute)
	l.Retry = cmp.Or(l.Retry, 15*time.Second)
	notes, err := l.Keep.Load(ctx)
	if err != nil {
		return fmt.Errorf("read the notes: %w", err)
	}
	r, err := NewRecorder(l.Source.Name(), notes)
	if err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for ctx.Err() == nil {
			since := r.Last()
			if since.IsZero() {
				since = time.Now().Add(-time.Hour) // what it still remembers
			}
			r.Again()
			err := l.Source.Listen(ctx, since, r.Tell)
			if ctx.Err() != nil {
				return
			}
			l.Log(fmt.Sprintf("Can't listen now: %v. Trying again in %s", err, l.Retry))
			select {
			case <-ctx.Done():
			case <-time.After(l.Retry):
			}
		}
	}()
	save := func(ctx context.Context) error {
		b, err := r.Bytes()
		if err != nil {
			return err
		}
		return l.Keep.Save(ctx, b)
	}
	t := time.NewTicker(l.Every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			<-done
			last, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
			defer cancel()
			if err := save(last); err != nil {
				return fmt.Errorf("save the notes: %w", err)
			}
			return nil
		case <-t.C:
			if err := save(ctx); err != nil && !errors.Is(err, context.Canceled) {
				l.Log(fmt.Sprintf("Can't save the notes: %v", err))
			}
		}
	}
}
