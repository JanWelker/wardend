package store_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

func TestRegisterSendAccess(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	u := newUser("u@example.com")
	u.ID = "u1"
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	maxAccess := 3
	exp := now.Add(time.Hour)
	mk := func(id string, mod func(*model.Send)) {
		sd := &model.Send{ID: id, UserID: "u1", Name: "n", Data: "{}", AKey: "k", AuthType: 2, CreationDate: now,
			RevisionDate: now, DeletionDate: now.Add(24 * time.Hour)}
		mod(sd)
		if err := s.CreateSend(ctx, sd); err != nil {
			t.Fatal(err)
		}
	}
	mk("limited", func(sd *model.Send) { sd.MaxAccessCount = &maxAccess })
	mk("disabled", func(sd *model.Send) { sd.Disabled = true })
	mk("expiring", func(sd *model.Send) { sd.ExpirationDate = &exp })

	var wg sync.WaitGroup
	var mu sync.Mutex
	okCount := 0
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := s.RegisterSendAccess(ctx, "limited", now)
			if err != nil {
				t.Error(err)
			}
			if ok {
				mu.Lock()
				okCount++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if okCount != maxAccess {
		t.Fatalf("%d accesses, want %d", okCount, maxAccess)
	}
	if ok, _ := s.RegisterSendAccess(ctx, "disabled", now); ok {
		t.Fatal("disabled send counted")
	}
	if ok, _ := s.RegisterSendAccess(ctx, "expiring", now.Add(time.Minute)); !ok {
		t.Fatal("valid send refused")
	}
	// Counting an access is not an edit: the revision date stays.
	got, err := s.GetSend(ctx, "expiring")
	if err != nil {
		t.Fatal(err)
	}
	if !got.RevisionDate.Equal(now) || got.AccessCount != 1 {
		t.Fatalf("after access: rev=%v count=%v", got.RevisionDate, got.AccessCount)
	}
	if ok, _ := s.RegisterSendAccess(ctx, "expiring", exp); ok {
		t.Fatal("expired send counted")
	}
	if ok, _ := s.RegisterSendAccess(ctx, "expiring", now.Add(48*time.Hour)); ok {
		t.Fatal("send past deletion date counted")
	}
	if _, err := s.GetSendForUser(ctx, "limited", "someone-else"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("other user: %v", err)
	}
}

func TestChargeSendOTPAttemptParallel(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	u := newUser("u@example.com")
	u.ID = "u1"
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSend(ctx, &model.Send{ID: "s1", UserID: "u1", Name: "n", Data: "{}", AKey: "k", AuthType: 0,
		CreationDate: now, RevisionDate: now, DeletionDate: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	otp := &model.SendOTP{SendID: "s1", Email: "b@example.com", CodeHash: "h", CreationDate: now, RevisionDate: now, ExpirationDate: now.Add(time.Hour)}
	if err := s.UpsertSendOTP(ctx, otp); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var granted atomic.Int32
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := s.ChargeSendOTPAttempt(ctx, "s1", "b@example.com", 3)
			if err != nil {
				t.Error(err)
			}
			if ok {
				granted.Add(1)
			}
		}()
	}
	wg.Wait()
	if granted.Load() != 3 {
		t.Fatalf("%d attempts granted, want 3", granted.Load())
	}
	if err := s.VoidSendOTPIfSpent(ctx, "s1", "b@example.com", 3); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSendOTP(ctx, "s1", "b@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("spent code still stored: %v", err)
	}
	// A new code starts with a fresh budget.
	if err := s.UpsertSendOTP(ctx, otp); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.ChargeSendOTPAttempt(ctx, "s1", "b@example.com", 3); !ok {
		t.Fatal("new code has no attempts")
	}
}

// An upload completes a file send once: the update is guarded by
// file_pending, so a second completion (parallel requests, a second
// instance) changes nothing and reports ErrConflict.
func TestCompleteSendFileOnce(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	u := newUser("u@example.com")
	u.ID = "u1"
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateSend(ctx, &model.Send{ID: "f1", UserID: "u1", Type: 1, Name: "n", Data: `{"id":"a","size":10}`, AKey: "k",
		FileSize: 10, FilePending: true, CreationDate: now, RevisionDate: now, DeletionDate: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteSendFile(ctx, "f1", "someone-else", `{}`, 99, now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("other user: %v", err)
	}
	if err := s.CompleteSendFile(ctx, "f1", "u1", `{"id":"a","size":8}`, 8, now); err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteSendFile(ctx, "f1", "u1", `{"id":"a","size":9}`, 9, now); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second completion: %v", err)
	}
	got, err := s.GetSend(ctx, "f1")
	if err != nil {
		t.Fatal(err)
	}
	if got.FileSize != 8 || got.FilePending || got.Data != `{"id":"a","size":8}` {
		t.Fatalf("after completions: size=%d pending=%v data=%s", got.FileSize, got.FilePending, got.Data)
	}
}
