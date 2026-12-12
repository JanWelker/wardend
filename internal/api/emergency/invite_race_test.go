package emergency_test

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
	"github.com/JanWelker/wardend/internal/testutil"
)

// Parallel invites of one contact create one grant. Another transaction
// holding the SQLite write lock (an import, a key rotation) makes every
// invite pass its first existence check before any insert runs, which used to
// leave one grant per request.
func TestParallelInvitesCreateOneGrant(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	srv.NewUser("bob@example.com")

	locked, release, txDone := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		txDone <- srv.Deps.Store.Tx(context.Background(), func(tx *store.Store) error {
			if err := tx.TouchUser(context.Background(), alice.UserID, srv.Clock.Now()); err != nil {
				return err
			}
			close(locked)
			<-release
			return nil
		})
	}()
	<-locked

	const n = 5
	var wg sync.WaitGroup
	start := make(chan struct{})
	codes := make([]int, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			codes[i] = alice.PostJSON("/api/emergency-access/invite",
				map[string]any{"email": "bob@example.com", "type": 1, "waitTimeDays": 1}, nil)
		}(i)
	}
	close(start)
	// Every invite must be parked at its transaction start (BEGIN waits for
	// the write lock while holding a pooled connection) before the lock is
	// released: the lock holder plus n waiters. Only then have all of them
	// passed the handler's early existence check.
	db := srv.Deps.Store.DB()
	testutil.Eventually(t, 10*time.Second, "all invites waiting for the write lock", func() bool {
		return db.Stats().InUse >= n+1
	})
	close(release)
	wg.Wait()
	if err := <-txDone; err != nil {
		t.Fatal(err)
	}
	ok := 0
	for _, c := range codes {
		if c == http.StatusOK || c == http.StatusNoContent {
			ok++
		} else if c != http.StatusBadRequest {
			t.Errorf("losing invite answered %d, want 400 (codes %v)", c, codes)
		}
	}
	if ok != 1 {
		t.Fatalf("%d invites succeeded, want 1 (codes %v)", ok, codes)
	}
	var list struct{ Data []struct{ ID, Email string } }
	alice.MustGetJSON("/api/emergency-access/trusted", &list)
	if len(list.Data) != 1 {
		t.Fatalf("%d grants for one grantor and grantee, want 1", len(list.Data))
	}
}

// The unique indexes hold even for a writer that skips the handler's check.
func TestStoreRejectsSecondInviteForPair(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	ctx := context.Background()
	email := "bob@example.com"
	mk := func() *model.EmergencyAccess {
		now := srv.Clock.Now()
		return &model.EmergencyAccess{ID: crypto.NewUUID(), GrantorID: alice.UserID, Email: &email, Status: 0,
			WaitTimeDays: 1, UpdatedAt: now, CreatedAt: now}
	}
	if err := srv.Deps.Store.CreateEmergencyAccess(ctx, mk()); err != nil {
		t.Fatal(err)
	}
	if err := srv.Deps.Store.CreateEmergencyAccess(ctx, mk()); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("second invite for the same e-mail: %v, want ErrConflict", err)
	}
}
