package store_test

import (
	"context"
	"errors"
	"sync"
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
