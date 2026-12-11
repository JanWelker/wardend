package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/db"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

func newStore(t *testing.T) *store.Store {
	t.Helper()
	d, err := db.Open(context.Background(), filepath.Join(t.TempDir(), "s.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return store.New(d)
}

var now = time.Date(2026, 3, 4, 5, 6, 7, 891011000, time.UTC)

func newUser(email string) *model.User {
	return &model.User{ID: crypto.NewUUID(), Enabled: true, CreatedAt: now, UpdatedAt: now, Email: email, Name: email,
		PasswordHash: []byte{1}, Salt: []byte{2}, PasswordIterations: 1000, SecurityStamp: "s", ClientKDFIter: 600000}
}

func TestUserCRUD(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := newUser(" Alice@Example.COM ")
	hint := "h"
	u.PasswordHint = &hint
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetUserByEmail(ctx, "ALICE@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if got.Email != "alice@example.com" || *got.PasswordHint != "h" || !got.CreatedAt.Equal(now.Truncate(time.Microsecond)) ||
		got.VerifiedAt != nil || got.EquivalentDomains != "[]" {
		t.Fatalf("got %+v", got)
	}
	if err := s.CreateUser(ctx, newUser("alice@example.com")); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("duplicate email: %v", err)
	}
	v := now.Add(time.Hour)
	got.VerifiedAt = &v
	got.PasswordHint = nil
	if err := s.UpdateUser(ctx, got); err != nil {
		t.Fatal(err)
	}
	got2, _ := s.GetUser(ctx, u.ID)
	if got2.VerifiedAt == nil || !got2.VerifiedAt.Equal(v) || got2.PasswordHint != nil {
		t.Fatalf("update lost: %+v", got2)
	}
	if _, err := s.GetUser(ctx, "missing"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, u.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("double delete: %v", err)
	}
}

func TestDeviceRefreshGenerations(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := newUser("bob@example.com")
	s.CreateUser(ctx, u)
	d := &model.Device{ID: "dev1", UserID: u.ID, CreatedAt: now, UpdatedAt: now, Name: "n", Type: 9}
	if err := s.CreateDevice(ctx, d); err != nil {
		t.Fatal(err)
	}
	exp := now.Add(time.Hour)
	s.SetRefreshToken(ctx, d.ID, u.ID, "h1", "password", u.SecurityStamp, exp, now)
	ok, _ := s.RotateRefreshToken(ctx, d.ID, u.ID, "h1", "h2", exp, now)
	if !ok {
		t.Fatal("rotate current failed")
	}
	// h1 is now the previous generation: found (the caller applies the
	// grace window), but the chain never rotates from it.
	if dv, err := s.GetDeviceByRefreshHash(ctx, "h1"); err != nil || dv.ID != d.ID || dv.RefreshRotatedAt == nil {
		t.Fatalf("prev lookup: %v", err)
	}
	if ok, _ := s.RotateRefreshToken(ctx, d.ID, u.ID, "h1", "hx", exp, now); ok {
		t.Fatal("rotated from the previous generation")
	}
	ok, _ = s.RotateRefreshToken(ctx, d.ID, u.ID, "h2", "h3", exp, now)
	if !ok {
		t.Fatal("rotate current failed")
	}
	// Now current=h3, prev=h2; h1 is retired and recognisable.
	if _, err := s.GetDeviceByRefreshHash(ctx, "h1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("two generations back still valid")
	}
	if dev, uid, err := s.RetiredRefreshOwner(ctx, "h1"); err != nil || dev != d.ID || uid != u.ID {
		t.Fatalf("retired h1 not recognised: %v", err)
	}
	if ok, _ := s.RotateRefreshToken(ctx, d.ID, u.ID, "h1", "h4", exp, now); ok {
		t.Fatal("rotated with dead token")
	}
	// A new login forgets the retired generations.
	s.SetRefreshToken(ctx, d.ID, u.ID, "h9", "password", u.SecurityStamp, exp, now)
	if _, _, err := s.RetiredRefreshOwner(ctx, "h1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("retired generations kept across logins")
	}
	s.RotateRefreshToken(ctx, d.ID, u.ID, "h9", "h2", exp, now)
	s.RotateRefreshToken(ctx, d.ID, u.ID, "h2", "h3", exp, now)
	if _, err := s.GetDeviceByRefreshHash(ctx, ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("empty hash matched")
	}
	s.RevokeRefreshTokens(ctx, u.ID)
	for _, h := range []string{"h2", "h3"} {
		if _, err := s.GetDeviceByRefreshHash(ctx, h); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s valid after revoke", h)
		}
	}
	// Devices are scoped per user.
	other := newUser("eve@example.com")
	s.CreateUser(ctx, other)
	if _, err := s.GetDevice(ctx, d.ID, other.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("device visible to another user")
	}
}

func TestCascadeOnUserDelete(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := newUser("carol@example.com")
	s.CreateUser(ctx, u)
	s.CreateDevice(ctx, &model.Device{ID: "d", UserID: u.ID, CreatedAt: now, UpdatedAt: now, Name: "n"})
	if _, err := s.DB().Exec(`INSERT INTO folders (uuid, created_at, updated_at, user_uuid, name) VALUES ('f', 't', 't', ?, 'n')`, u.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	s.DB().QueryRow(`SELECT (SELECT COUNT(*) FROM devices) + (SELECT COUNT(*) FROM folders)`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d orphans left", n)
	}
}

func TestTxRollback(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	boom := errors.New("boom")
	err := s.Tx(ctx, func(tx *store.Store) error {
		if err := tx.CreateUser(ctx, newUser("dave@example.com")); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, err := s.GetUserByEmail(ctx, "dave@example.com"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("rolled back insert visible")
	}
}

func TestInvitations(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	s.AddInvitation(ctx, "X@Example.com")
	s.AddInvitation(ctx, "x@example.com")
	if ok, _ := s.HasInvitation(ctx, "x@EXAMPLE.com"); !ok {
		t.Fatal("invitation missing")
	}
	if ok, _ := s.TakeInvitation(ctx, "x@example.com"); !ok {
		t.Fatal("take failed")
	}
	if ok, _ := s.TakeInvitation(ctx, "x@example.com"); ok {
		t.Fatal("taken twice")
	}
}

// An emergency-access invitation counts for registration but not as an
// admin or organization invitation; an admin invitation of the same address
// upgrades the row, and an emergency one never downgrades it.
func TestInvitationOrigin(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if err := s.AddEmergencyInvitation(ctx, "E@example.com"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.HasInvitation(ctx, "e@example.com"); !ok {
		t.Fatal("emergency invitation missing")
	}
	if ok, _ := s.HasAdminOrOrgInvitation(ctx, "e@example.com"); ok {
		t.Fatal("emergency invitation counted as an admin or organization one")
	}
	if err := s.AddInvitation(ctx, "e@example.com"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.HasAdminOrOrgInvitation(ctx, "e@example.com"); !ok {
		t.Fatal("admin invitation not recorded over the emergency one")
	}
	if err := s.AddEmergencyInvitation(ctx, "e@example.com"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.HasAdminOrOrgInvitation(ctx, "e@example.com"); !ok {
		t.Fatal("an emergency invitation downgraded the admin one")
	}
}
