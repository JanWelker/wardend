package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

func strp(s string) *string { return &s }

// The retention job deletes events strictly older than the cut-off and
// nothing else: newer events and those of other organizations survive.
func TestDeleteEventsBeforeKeepsNewerEvents(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	orgA := &model.Organization{ID: crypto.NewUUID(), Name: "A", BillingEmail: "a@example.com"}
	orgB := &model.Organization{ID: crypto.NewUUID(), Name: "B", BillingEmail: "b@example.com"}
	for _, o := range []*model.Organization{orgA, orgB} {
		if err := s.CreateOrganization(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	cut := now
	mk := func(org string, at time.Time) string {
		e := &model.Event{ID: crypto.NewUUID(), Type: 1000, OrgID: strp(org), Date: at}
		if err := s.CreateEvent(ctx, e); err != nil {
			t.Fatal(err)
		}
		return e.ID
	}
	oldA := mk(orgA.ID, cut.Add(-time.Second))
	oldB := mk(orgB.ID, cut.Add(-48*time.Hour))
	atCut := mk(orgA.ID, cut)
	newer := mk(orgA.ID, cut.Add(time.Hour))

	n, err := s.DeleteEventsBefore(ctx, cut)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("deleted %d events, want 2", n)
	}
	left := map[string]bool{}
	for _, org := range []string{orgA.ID, orgB.ID} {
		evs, err := s.ListEvents(ctx, store.EventQuery{OrgID: org, Start: cut.Add(-100 * time.Hour), End: cut.Add(100 * time.Hour), Limit: 50})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range evs {
			left[e.ID] = true
		}
	}
	if left[oldA] || left[oldB] || !left[atCut] || !left[newer] || len(left) != 2 {
		t.Fatalf("surviving events %v", left)
	}
}

// Expired pending Duo logins are purged, live ones are kept and can still
// be taken exactly once.
func TestPurgeDuoContexts(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for _, c := range []*model.TwoFactorDuoContext{
		{State: "expired", UserEmail: "a@example.com", Nonce: "n1", Exp: 99},
		{State: "boundary", UserEmail: "a@example.com", Nonce: "n2", Exp: 100},
		{State: "live", UserEmail: "a@example.com", Nonce: "n3", Exp: 101},
	} {
		if err := s.SaveDuoContext(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PurgeDuoContexts(ctx, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TakeDuoContext(ctx, "expired"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired context survived the purge: %v", err)
	}
	for _, st := range []string{"boundary", "live"} {
		if _, err := s.TakeDuoContext(ctx, st); err != nil {
			t.Fatalf("context %s purged too early: %v", st, err)
		}
		if _, err := s.TakeDuoContext(ctx, st); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("context %s usable twice: %v", st, err)
		}
	}
}

// The login-time upgrade of the stored hash only lands when the account was
// not changed meanwhile: a concurrent password change must win.
func TestUpdatePasswordIterationsLosesToConcurrentChange(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := newUser("iter@example.com")
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	stale, err := s.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := s.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.UpdatePasswordIterations(ctx, fresh, []byte{9, 9}, 700000); err != nil {
		t.Fatal(err)
	}
	if fresh.PasswordIterations != 700000 || string(fresh.PasswordHash) != "\x09\x09" || fresh.RowVersion != stale.RowVersion+1 {
		t.Fatalf("struct not updated in place: %+v", fresh)
	}
	if err := s.UpdatePasswordIterations(ctx, stale, []byte{1, 1}, 800000); !errors.Is(err, store.ErrStale) {
		t.Fatalf("upgrade from a stale row: %v", err)
	}
	if stale.PasswordIterations == 800000 {
		t.Fatal("stale struct was modified although the write was refused")
	}
	got, err := s.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.PasswordIterations != 700000 || string(got.PasswordHash) != "\x09\x09" {
		t.Fatalf("the refused upgrade changed the stored hash: %+v", got)
	}
}

// Unlinking a cipher from its shared collections leaves the owner's My
// Items link alone, and unlinking from one collection leaves the others.
func TestRemoveCipherFromCollections(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	org := &model.Organization{ID: crypto.NewUUID(), Name: "O", BillingEmail: "o@example.com"}
	if err := s.CreateOrganization(ctx, org); err != nil {
		t.Fatal(err)
	}
	u := newUser("own@example.com")
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	mkCol := func(name string, def *string) string {
		c := &model.Collection{ID: crypto.NewUUID(), OrgID: org.ID, Name: name, DefaultUserID: def}
		if err := s.CreateCollection(ctx, c); err != nil {
			t.Fatal(err)
		}
		return c.ID
	}
	shared1, shared2 := mkCol("s1", nil), mkCol("s2", nil)
	myItems := mkCol("mine", &u.ID)
	c := &model.Cipher{ID: crypto.NewUUID(), CreatedAt: now, UpdatedAt: now, OrgID: &org.ID, Type: 1, Name: "2.n", Data: "{}"}
	if err := s.CreateCipher(ctx, c); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{shared1, shared2, myItems} {
		if err := s.AddCipherToCollection(ctx, c.ID, id); err != nil {
			t.Fatal(err)
		}
	}
	linked := func() map[string]bool {
		t.Helper()
		links, err := s.CollectionsOfCipher(ctx, c.ID)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, l := range links {
			m[l.CollectionID] = true
		}
		return m
	}
	if err := s.RemoveCipherFromCollection(ctx, c.ID, shared1); err != nil {
		t.Fatal(err)
	}
	if got := linked(); got[shared1] || !got[shared2] || !got[myItems] {
		t.Fatalf("after removing one link: %v", got)
	}
	if err := s.RemoveCipherFromSharedCollections(ctx, c.ID); err != nil {
		t.Fatal(err)
	}
	if got := linked(); got[shared2] || !got[myItems] || len(got) != 1 {
		t.Fatalf("after removing the shared links: %v", got)
	}
}
