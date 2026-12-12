package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/store"
)

func beginLogin(t *testing.T, s *store.Store, key string, at time.Time, maxEntries int) store.LoginAttempt {
	t.Helper()
	res, err := s.BeginLoginAttempt(context.Background(), key, at, 3, maxEntries)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// Over the bound a new address replaces the least recently used one that
// never reached a window; addresses with a window history are kept, and
// when only those are left new addresses go untracked.
func TestLoginThrottleBound(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	const maxEntries = 3
	for i := range maxEntries {
		if r := beginLogin(t, s, fmt.Sprint("k", i), now.Add(time.Duration(i)*time.Second), maxEntries); r != store.LoginAttemptAllowed {
			t.Fatalf("k%d: %v", i, r)
		}
	}
	// k1 and k2 reach a window.
	for _, k := range []string{"k1", "k2"} {
		for range 2 {
			beginLogin(t, s, k, now.Add(time.Minute), maxEntries)
		}
		if until, _, err := s.LockLoginIfExhausted(ctx, k, now.Add(time.Minute), 3, time.Hour, time.Hour); err != nil || until == nil {
			t.Fatalf("lock %s: %v %v", k, until, err)
		}
	}
	// k0 is evicted for new.
	if r := beginLogin(t, s, "new", now.Add(2*time.Minute), maxEntries); r != store.LoginAttemptAllowed {
		t.Fatalf("new: %v", r)
	}
	if r := beginLogin(t, s, "k1", now.Add(2*time.Minute), maxEntries); r != store.LoginAttemptRefused {
		t.Fatalf("k1 lost its window: %v", r)
	}
	// "new" still has no window, so it gives way next.
	if r := beginLogin(t, s, "newer", now.Add(3*time.Minute), maxEntries); r != store.LoginAttemptAllowed {
		t.Fatalf("newer: %v", r)
	}
	for _, k := range []string{"newer"} {
		for range 2 {
			beginLogin(t, s, k, now.Add(3*time.Minute), maxEntries)
		}
		if _, _, err := s.LockLoginIfExhausted(ctx, k, now.Add(3*time.Minute), 3, time.Minute, time.Hour); err != nil {
			t.Fatal(err)
		}
	}
	if r := beginLogin(t, s, "overflow", now.Add(4*time.Minute), maxEntries); r != store.LoginAttemptUntracked {
		t.Fatalf("overflow: %v", r)
	}
}

// Idle addresses are forgotten, those in or near a window are not.
func TestDeleteIdleLoginThrottles(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	beginLogin(t, s, "old", now, 100)
	for range 3 {
		beginLogin(t, s, "locked", now, 100)
	}
	if _, _, err := s.LockLoginIfExhausted(ctx, "locked", now, 3, 48*time.Hour, 48*time.Hour); err != nil {
		t.Fatal(err)
	}
	beginLogin(t, s, "recent", now.Add(23*time.Hour), 100)
	n, err := s.DeleteIdleLoginThrottles(ctx, now.Add(time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("deleted %d, %v; want only the idle address", n, err)
	}
	if until, err := s.LoginLockedUntil(ctx, "locked", now.Add(time.Hour)); err != nil || until == nil {
		t.Fatalf("running window forgotten: %v %v", until, err)
	}
	if r := beginLogin(t, s, "recent", now.Add(23*time.Hour), 100); r != store.LoginAttemptAllowed {
		t.Fatalf("recent: %v", r)
	}
}
