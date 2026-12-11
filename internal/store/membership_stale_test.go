package store_test

import (
	"context"
	"testing"

	"github.com/JanWelker/wardend/internal/db"
	"github.com/JanWelker/wardend/internal/db/dbtest"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// staleGrantFixture: user a is a member (m1) of o1 with a direct manage grant
// on collection "secret"; b is the owner (m0) with a group membership.
func staleGrantFixture(t *testing.T) (s *store.Store, a, b *model.User) {
	t.Helper()
	s, a, b = vaultFixture(t)
	sqlDB := s.DB()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations (uuid, name, billing_email) VALUES ('o1','o','x')`, nil},
		{`INSERT INTO users_organizations (uuid, user_uuid, org_uuid, status, atype) VALUES ('m1', ?, 'o1', 2, 2)`, []any{a.ID}},
		{`INSERT INTO users_organizations (uuid, user_uuid, org_uuid, status, atype) VALUES ('m0', ?, 'o1', 2, 0)`, []any{b.ID}},
		{`INSERT INTO collections (uuid, org_uuid, name) VALUES ('secret','o1','c')`, nil},
		{`INSERT INTO users_collections (user_uuid, collection_uuid, read_only, hide_passwords, manage) VALUES (?, 'secret', 0, 0, 1)`, []any{a.ID}},
		{`INSERT INTO users_collections (user_uuid, collection_uuid, read_only, hide_passwords, manage) VALUES (?, 'secret', 0, 0, 1)`, []any{b.ID}},
		{`INSERT INTO groups (uuid, organizations_uuid, name, access_all, creation_date, revision_date) VALUES ('g1','o1','g',0,'2026-01-01T00:00:00.000000Z','2026-01-01T00:00:00.000000Z')`, nil},
		{`INSERT INTO groups_users (groups_uuid, users_organizations_uuid) VALUES ('g1','m1')`, nil},
	} {
		if _, err := sqlDB.Exec(q.sql, q.args...); err != nil {
			t.Fatal(q.sql, err)
		}
	}
	return s, a, b
}

func count(t *testing.T, s *store.Store, q string, args ...any) int {
	t.Helper()
	var n int
	if err := s.DB().QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The emergency takeover cleanup removes non-owner memberships together with
// their collection and group assignments, and leaves owner memberships alone.
func TestDeleteNonOwnerMembershipsRemovesAssignments(t *testing.T) {
	s, a, b := staleGrantFixture(t)
	if err := s.DeleteNonOwnerMemberships(context.Background(), a.ID); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM users_collections WHERE user_uuid=?`, a.ID); n != 0 {
		t.Errorf("users_collections rows left: %d", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM groups_users WHERE users_organizations_uuid='m1'`); n != 0 {
		t.Errorf("groups_users rows left: %d", n)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM users_organizations WHERE user_uuid=?`, a.ID); n != 0 {
		t.Errorf("memberships left: %d", n)
	}
	// An owner keeps the membership and the grants.
	if err := s.DeleteNonOwnerMemberships(context.Background(), b.ID); err != nil {
		t.Fatal(err)
	}
	if n := count(t, s, `SELECT COUNT(*) FROM users_collections WHERE user_uuid=?`, b.ID); n != 1 {
		t.Errorf("owner grants = %d, want 1", n)
	}
}

// A new membership (e.g. from a directory import) never inherits direct grants
// left behind by an earlier membership of the same user in the same org.
func TestCreateMembershipDropsStaleGrants(t *testing.T) {
	s, a, b := staleGrantFixture(t)
	ctx := context.Background()
	// Leftovers as an older cleanup path would have left them.
	if _, err := s.DB().Exec(`DELETE FROM users_organizations WHERE uuid='m1'`); err != nil {
		t.Fatal(err)
	}
	m := &model.Membership{ID: "m2", UserID: a.ID, OrgID: "o1", Status: model.MembershipConfirmed, Type: model.MembershipUser}
	if err := s.CreateMembership(ctx, m); err != nil {
		t.Fatal(err)
	}
	ma, err := s.LoadMemberAccess(ctx, m)
	if err != nil {
		t.Fatal(err)
	}
	if f, ok := ma.Direct["secret"]; ok {
		t.Errorf("stale grant revived: %+v", f)
	}
	// A failing duplicate insert inside a transaction must not drop the
	// grants of the existing member. SQLite carries on after the failed
	// statement and commits; PostgreSQL aborts the transaction, so the
	// commit fails and nothing is written.
	err = s.Tx(ctx, func(tx *store.Store) error {
		_ = tx.CreateMembership(ctx, &model.Membership{ID: "dup", UserID: b.ID, OrgID: "o1", Status: model.MembershipConfirmed, Type: model.MembershipUser})
		return nil
	})
	if (err != nil) != (dbtest.Dialect() == db.Postgres) {
		t.Fatalf("commit after a failed insert: err = %v on %s", err, dbtest.Dialect())
	}
	if n := count(t, s, `SELECT COUNT(*) FROM users_collections WHERE user_uuid=?`, b.ID); n != 1 {
		t.Errorf("existing member's grants = %d, want 1", n)
	}
}

// Every membership state change is guarded by the status and role the caller
// decided on: against a row that changed meanwhile it reports false and
// writes nothing.
func TestMembershipTransitionsAreGuarded(t *testing.T) {
	s, _, _ := staleGrantFixture(t)
	ctx := context.Background()
	row := func() (status, atype int) {
		t.Helper()
		if err := s.DB().QueryRow(`SELECT status, atype FROM users_organizations WHERE uuid='m1'`).Scan(&status, &atype); err != nil {
			t.Fatal(err)
		}
		return
	}
	must := func(want bool) func(bool, error) {
		return func(ok bool, err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
			if ok != want {
				t.Fatalf("applied = %v, want %v", ok, want)
			}
		}
	}
	// m1 is a confirmed User (status 2, type 2).
	key := "4.k"
	must(false)(s.SetMembershipResetKey(ctx, "m1", "o1", model.MembershipAccepted, &key))
	must(false)(s.AcceptMembership(ctx, "m1", "o1", model.MembershipUser, nil, nil))
	must(false)(s.ConfirmMembership(ctx, "m1", "o1", model.MembershipUser, "k"))
	must(false)(s.SetMembershipRole(ctx, &model.Membership{ID: "m1", OrgID: "o1", Type: model.MembershipAdmin},
		model.MembershipConfirmed, model.MembershipManager))
	must(false)(s.RestoreMembership(ctx, "m1", "o1", model.MembershipUser, model.MembershipConfirmed))
	if st, typ := row(); st != model.MembershipConfirmed || typ != model.MembershipUser {
		t.Fatalf("row changed by a failed guard: status %d type %d", st, typ)
	}

	// Revoke and remove are guarded by the status and role they decided on.
	must(false)(s.RevokeMembership(ctx, "m1", "o1", model.MembershipConfirmed, model.MembershipOwner))
	must(false)(s.RevokeMembership(ctx, "m1", "o1", model.MembershipAccepted, model.MembershipUser))
	must(false)(s.DeleteMembershipFrom(ctx, "m1", "o1", model.MembershipConfirmed, model.MembershipOwner))
	must(false)(s.DeleteMembershipFrom(ctx, "m1", "other", model.MembershipConfirmed, model.MembershipUser))
	if st, typ := row(); st != model.MembershipConfirmed || typ != model.MembershipUser {
		t.Fatalf("row changed by a failed guard: status %d type %d", st, typ)
	}
	if ok, err := s.RevokeMembership(ctx, "m1", "o1", model.MembershipConfirmed, model.MembershipUser); err != nil || !ok {
		t.Fatal(ok, err)
	}
	// A restore for the wrong target status or the wrong role does nothing.
	must(false)(s.RestoreMembership(ctx, "m1", "o1", model.MembershipUser, model.MembershipAccepted))
	must(false)(s.RestoreMembership(ctx, "m1", "o1", model.MembershipAdmin, model.MembershipConfirmed))
	must(true)(s.RestoreMembership(ctx, "m1", "o1", model.MembershipUser, model.MembershipConfirmed))
	must(true)(s.SetMembershipResetKey(ctx, "m1", "o1", model.MembershipConfirmed, &key))
	must(true)(s.SetMembershipRole(ctx, &model.Membership{ID: "m1", OrgID: "o1", Type: model.MembershipManager},
		model.MembershipConfirmed, model.MembershipUser))
	if st, typ := row(); st != model.MembershipConfirmed || typ != model.MembershipManager {
		t.Fatalf("status %d type %d, want confirmed Manager", st, typ)
	}
	// The organization is part of every guard.
	must(false)(s.SetMembershipResetKey(ctx, "m1", "other", model.MembershipConfirmed, nil))
}
