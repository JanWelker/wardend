package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/db/dbtest"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

func newStore(t *testing.T) *store.Store {
	t.Helper()
	return store.New(dbtest.Open(t))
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

// A row of origin 'emergency' (older versions wrote one for an emergency
// access invitation without mail) is not an admin or organization
// invitation; an admin invitation of the same address upgrades it.
func TestInvitationOrigin(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if _, err := s.DB().ExecContext(ctx, `INSERT INTO invitations (email, origin) VALUES ('e@example.com', 'emergency')`); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.HasInvitation(ctx, "e@example.com"); !ok {
		t.Fatal("row missing")
	}
	if ok, _ := s.HasAdminOrOrgInvitation(ctx, "E@example.com"); ok {
		t.Fatal("emergency row counted as an admin or organization invitation")
	}
	if err := s.AddInvitation(ctx, "e@example.com"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.HasAdminOrOrgInvitation(ctx, "e@example.com"); !ok {
		t.Fatal("admin invitation not recorded over the emergency row")
	}
}

// Signing every user out rotates every stamp, and a pending e-mail change
// ends with the stamp it was requested under.
func TestRevokeAllSessionsClearsPendingEmailChange(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := newUser("kim@example.com")
	next, code, exp := "kim2@example.com", "hashed-code", time.Now().UTC().Add(time.Hour)
	u.EmailNew, u.EmailNewToken, u.EmailNewTokenExpiresAt = &next, &code, &exp
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RevokeAllSessions(ctx, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetUser(ctx, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.SecurityStamp == u.SecurityStamp || got.EmailNew != nil || got.EmailNewToken != nil || got.EmailNewTokenExpiresAt != nil {
		t.Fatalf("stamp rotated %v, pending change %v %v %v", got.SecurityStamp != u.SecurityStamp,
			got.EmailNew, got.EmailNewToken, got.EmailNewTokenExpiresAt)
	}
}
