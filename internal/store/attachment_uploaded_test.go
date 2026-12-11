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

// Of many concurrent claims on one pending attachment exactly one wins, and
// the winner's size is the one kept.
func TestMarkAttachmentUploadedRace(t *testing.T) {
	s, a, b := vaultFixture(t)
	ctx := context.Background()
	ca, cb := personalCipher(t, s, a), personalCipher(t, s, b)
	created := now
	if err := s.CreateAttachment(ctx, &model.Attachment{ID: "att", CipherID: ca.ID, FileName: "2.f", FileSize: 10, CreatedAt: &created}); err != nil {
		t.Fatal(err)
	}
	// Through another user's cipher the attachment does not exist.
	if _, err := s.MarkAttachmentUploaded(ctx, "att", cb.ID, 1, now); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("claim through another cipher: %v", err)
	}
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			ok, err := s.MarkAttachmentUploaded(ctx, "att", ca.ID, int64(100+i), now)
			if err != nil {
				t.Error(err)
			}
			if ok {
				wins.Add(1)
			}
		})
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d claims won, want 1", wins.Load())
	}
	got, err := s.GetAttachment(ctx, "att", ca.ID)
	if err != nil || got.UploadedAt == nil || got.FileSize < 100 || got.CreatedAt == nil {
		t.Fatalf("attachment after claims: %+v %v", got, err)
	}
	if ok, err := s.MarkAttachmentUploaded(ctx, "att", ca.ID, 5, now); ok || err != nil {
		t.Fatalf("claim after the upload: %v %v", ok, err)
	}
	if again, _ := s.GetAttachment(ctx, "att", ca.ID); again.FileSize != got.FileSize {
		t.Fatal("a refused claim changed the size")
	}
	if ok, err := s.DeletePendingAttachment(ctx, "att", ca.ID); ok || err != nil {
		t.Fatalf("pending delete of an uploaded attachment: %v %v", ok, err)
	}
}

func TestStalePendingAttachments(t *testing.T) {
	s, a, _ := vaultFixture(t)
	ctx := context.Background()
	ca := personalCipher(t, s, a)
	old, fresh := now.Add(-48*time.Hour), now.Add(-time.Hour)
	for _, at := range []*model.Attachment{
		{ID: "old", CipherID: ca.ID, FileName: "f", CreatedAt: &old},
		{ID: "fresh", CipherID: ca.ID, FileName: "f", CreatedAt: &fresh},
		{ID: "done", CipherID: ca.ID, FileName: "f", CreatedAt: &old, UploadedAt: &old},
		{ID: "unknown", CipherID: ca.ID, FileName: "f"}, // no creation time: never purged
	} {
		if err := s.CreateAttachment(ctx, at); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.ListStalePendingAttachments(ctx, now.Add(-24*time.Hour))
	if err != nil || len(list) != 1 || list[0].ID != "old" || list[0].CipherID != ca.ID {
		t.Fatalf("stale: %v %v", list, err)
	}
	if ok, err := s.DeletePendingAttachment(ctx, "old", ca.ID); !ok || err != nil {
		t.Fatalf("delete pending: %v %v", ok, err)
	}
	if _, err := s.GetAttachment(ctx, "old", ca.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}
