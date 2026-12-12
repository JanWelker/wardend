package sends_test

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/JanWelker/wardend/internal/api/sends"
	"github.com/JanWelker/wardend/internal/store"
	"github.com/JanWelker/wardend/internal/testutil"
)

// remove-password writes only the password columns: an edit that lands
// between its read and its write (the hook runs in the write transaction)
// is not undone, whether the call then succeeds or answers 409.
func TestRemovePasswordKeepsConcurrentEdit(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "secret", map[string]any{"authType": 1, "password": "hash"})
	id := s["id"].(string)

	var fired atomic.Bool
	sends.SetBeforeStampCheck(func(tx *store.Store, userID string) {
		if userID != alice.UserID || !fired.CompareAndSwap(false, true) {
			return
		}
		ctx := context.Background()
		cur, err := tx.GetSendForUser(ctx, id, userID)
		if err == nil {
			cur.Disabled = true
			err = tx.UpdateSend(ctx, cur) // keeps the revision date: the guard must not be the only protection
		}
		if err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(func() { sends.SetBeforeStampCheck(nil) })

	resp := alice.Do("PUT", "/api/sends/"+id+"/remove-password", nil)
	resp.Body.Close()
	if !fired.Load() {
		t.Fatal("the write did not run in a transaction")
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusConflict {
		t.Fatalf("remove-password: %d", resp.StatusCode)
	}
	sends.SetBeforeStampCheck(nil)
	var got map[string]any
	alice.MustGetJSON("/api/sends/"+id, &got)
	if got["disabled"] != true {
		t.Fatalf("the concurrent edit was overwritten: %v", got["disabled"])
	}
}

// A write from before a key rotation is refused like the other Send writes.
func TestRemovePasswordRefusesChangedSecurityStamp(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	id := f.createText(alice, k, "secret", map[string]any{"authType": 1, "password": "hash"})["id"].(string)
	sends.SetBeforeStampCheck(func(tx *store.Store, userID string) {
		u, err := tx.GetUser(context.Background(), userID)
		if err == nil {
			u.SecurityStamp += "x"
			err = tx.UpdateUser(context.Background(), u)
		}
		if err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(func() { sends.SetBeforeStampCheck(nil) })
	resp := alice.Do("PUT", "/api/sends/"+id+"/remove-password", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("remove-password with a changed stamp: %d, want 401", resp.StatusCode)
	}
}
