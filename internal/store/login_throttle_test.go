package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

func beginLogin(t *testing.T, s *store.Store, key string, at time.Time, maxEntries int) store.LoginAttempt {
	t.Helper()
	res, err := s.BeginLoginAttempt(context.Background(), key, nil, at, 3, maxEntries)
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

// Device rows do not count against the address bound, are never evicted for
// a new address, and go with their device.
func TestLoginThrottleDeviceRows(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := newUser("dev@example.com")
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	d := &model.Device{ID: "dev1", UserID: u.ID, CreatedAt: now, UpdatedAt: now, Name: "n", Type: 9}
	if err := s.CreateDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	dev := &store.LoginDevice{DeviceID: d.ID, UserID: u.ID}
	res, err := s.BeginLoginAttempt(ctx, "devrow", dev, now, 3, 1)
	if err != nil || res != store.LoginAttemptAllowed {
		t.Fatalf("device row: %v %v", res, err)
	}
	// The one address slot is still free, and taking it does not evict the device row.
	if r := beginLogin(t, s, "addr", now, 1); r != store.LoginAttemptAllowed {
		t.Fatalf("addr: %v", r)
	}
	if r := beginLogin(t, s, "addr2", now.Add(time.Second), 1); r != store.LoginAttemptAllowed {
		t.Fatalf("addr2: %v", r)
	}
	for range 2 {
		if res, err := s.BeginLoginAttempt(ctx, "devrow", dev, now, 3, 1); err != nil || res != store.LoginAttemptAllowed {
			t.Fatalf("device row evicted or refused early: %v %v", res, err)
		}
	}
	if res, _ := s.BeginLoginAttempt(ctx, "devrow", dev, now, 3, 1); res != store.LoginAttemptRefused {
		t.Fatalf("device row over threshold: %v", res)
	}
	if err := s.DeleteDevice(ctx, d.ID, u.ID); err != nil {
		t.Fatal(err)
	}
	n, err := s.DeleteIdleLoginThrottles(ctx, now.Add(time.Hour))
	if err != nil || n != 1 { // only addr2 is left to forget
		t.Fatalf("rows left after the device was removed: %d %v", n, err)
	}
}
