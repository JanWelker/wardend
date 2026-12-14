package db

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWriterGateWaitsAndGivesUp(t *testing.T) {
	g := newWriterGate(50 * time.Millisecond)
	release, err := g.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// Taken: a second writer times out after lock_timeout ...
	start := time.Now()
	if _, err := g.Acquire(context.Background()); !errors.Is(err, ErrWriterBusy) {
		t.Fatalf("second Acquire: %v, want ErrWriterBusy", err)
	}
	if time.Since(start) < 40*time.Millisecond {
		t.Fatal("gave up before the wait")
	}
	// ... or when its context ends first.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := g.Acquire(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled Acquire: %v", err)
	}
	// Released: the next writer gets it, and a waiter is let in by release.
	release()
	r2, err := g.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() {
		r3, err := (&WriterGate{slot: g.slot}).Acquire(context.Background()) // no timeout
		if err == nil {
			r3()
		}
		got <- err
	}()
	time.Sleep(10 * time.Millisecond)
	r2()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("waiter not let in after release")
	}
}

func TestPgDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"10s": 10 * time.Second, "500ms": 500 * time.Millisecond, "1500": 1500 * time.Millisecond,
		"2min": 2 * time.Minute, "1h": time.Hour, "3 s": 3 * time.Second, "0": 0, "250us": 250 * time.Microsecond,
	} {
		if got, ok := pgDuration(in); !ok || got != want {
			t.Errorf("pgDuration(%q) = %v, %v; want %v", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "s", "10 seconds", "1.5s", "-1s", "99999999999"} {
		if _, ok := pgDuration(in); ok {
			t.Errorf("pgDuration(%q) accepted", in)
		}
	}
}
