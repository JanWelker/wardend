package store_test

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// BeginTwoFactorAttempt counts a guess and refuses it in one statement, so
// parallel callers get exactly threshold guesses between them.
func TestBeginTwoFactorAttemptIsAtomic(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := newUser("alice@example.com")
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	const threshold, n = 5, 50
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := s.BeginTwoFactorAttempt(ctx, u.ID, now, threshold)
			if err != nil {
				t.Error(err)
			}
			if ok {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := allowed.Load(); got != threshold {
		t.Fatalf("%d guesses allowed, want %d", got, threshold)
	}

	// Only the first caller starts the lockout.
	var locks atomic.Int64
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			until, err := s.LockTwoFactorIfExhausted(ctx, u.ID, now, threshold, time.Minute, time.Hour)
			if err != nil {
				t.Error(err)
			}
			if until != nil {
				locks.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := locks.Load(); got != 1 {
		t.Fatalf("%d lockouts started, want 1", got)
	}
	if ok, _ := s.BeginTwoFactorAttempt(ctx, u.ID, now.Add(30*time.Second), threshold); ok {
		t.Fatal("guess allowed during the lockout")
	}
	if ok, _ := s.BeginTwoFactorAttempt(ctx, u.ID, now.Add(61*time.Second), threshold); !ok {
		t.Fatal("guess refused after the lockout ended")
	}

	// A refunded guess (provider outage) is not held against the user.
	if err := s.RefundTwoFactorAttempt(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetTwoFactorFailures(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.BeginTwoFactorAttempt(ctx, u.ID, now, threshold); !ok {
		t.Fatal("guess refused after a success reset")
	}
}
