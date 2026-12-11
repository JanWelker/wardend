package store_test

import (
	"context"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// The shared collection access rules (store.MemberAccess) that both the
// vault and the orgs modules use.
func TestMemberAccessRules(t *testing.T) {
	s, a, b := vaultFixture(t)
	ctx := context.Background()
	db := s.DB()
	mustExec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	const now = "2026-01-01T00:00:00.000000Z"
	mustExec(`INSERT INTO organizations (uuid, name, billing_email) VALUES ('o1','o','x'), ('o2','o','x')`)
	// a: confirmed User of o1; b: revoked (was confirmed) Manager of o1.
	mustExec(`INSERT INTO users_organizations (uuid, user_uuid, org_uuid, status, atype) VALUES ('m1', ?, 'o1', 2, 2)`, a.ID)
	mustExec(`INSERT INTO users_organizations (uuid, user_uuid, org_uuid, status, atype, status_before_revoke) VALUES ('m2', ?, 'o1', -1, 3, 2)`, b.ID)
	mustExec(`INSERT INTO collections (uuid, org_uuid, name) VALUES ('ro','o1','c'), ('rw','o1','c'), ('gm','o1','c'), ('dm','o1','c'), ('x2','o2','c')`)
	mustExec(`INSERT INTO collections (uuid, org_uuid, name, default_user_uuid) VALUES ('bmine','o1','c', ?)`, b.ID)
	mustExec(`INSERT INTO users_collections (user_uuid, collection_uuid, read_only, hide_passwords, manage) VALUES
		(?, 'ro', 1, 0, 0), (?, 'rw', 0, 1, 0), (?, 'dm', 0, 0, 0), (?, 'x2', 0, 0, 1), (?, 'bmine', 0, 0, 1),
		(?, 'rw', 0, 0, 1)`, a.ID, a.ID, a.ID, a.ID, a.ID, b.ID)
	// Group of o1 with a and b: manage on gm and dm, and a crafted assignment
	// to o2's collection.
	mustExec(`INSERT INTO groups (uuid, organizations_uuid, name, access_all, creation_date, revision_date) VALUES ('g1','o1','g',0,?,?)`, now, now)
	mustExec(`INSERT INTO groups_users (groups_uuid, users_organizations_uuid) VALUES ('g1','m1'), ('g1','m2')`)
	mustExec(`INSERT INTO collections_groups (collections_uuid, groups_uuid, read_only, hide_passwords, manage) VALUES
		('gm','g1',0,0,1), ('dm','g1',0,0,1), ('x2','g1',0,0,1)`)

	ua, err := s.LoadUserAccess(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	m := ua.Members["o1"]
	if m == nil || len(ua.Members) != 1 {
		t.Fatalf("memberships: %+v", ua.Members)
	}
	// Another organization's collection never counts, directly or by group;
	// nor does another member's My Items collection.
	for _, id := range []string{"x2", "bmine"} {
		if _, ok := m.Assigned(id); ok {
			t.Errorf("assignment to %s counted", id)
		}
	}
	col := func(id, org string) *model.Collection { return &model.Collection{ID: id, OrgID: org} }
	if m.Writable(col("ro", "o1")) || !m.Writable(col("rw", "o1")) || m.Writable(col("x2", "o2")) {
		t.Error("writable")
	}
	if f, _ := m.Details(col("rw", "o1")); !f.HidePasswords || f.ReadOnly || f.Manage {
		t.Errorf("hide passwords details: %+v", f)
	}
	if f, ok := m.Details(col("ro", "o1")); !ok || !f.ReadOnly {
		t.Errorf("read-only details: %+v %v", f, ok)
	}
	if _, ok := m.Details(col("x2", "o2")); ok {
		t.Error("other organization's collection in the vault")
	}
	// Manage: through the group on gm; on dm the own assignment without
	// manage wins, for a Manager too (bitwarden/server).
	if !m.ExplicitManage("gm") || m.ExplicitManage("dm") || m.ExplicitManage("ro") {
		t.Errorf("explicit manage gm %v dm %v ro %v", m.ExplicitManage("gm"), m.ExplicitManage("dm"), m.ExplicitManage("ro"))
	}
	m.Member.Type = model.MembershipManager
	if m.ExplicitManage("dm") {
		t.Error("a Manager's own assignment without manage is overridden by a group")
	}
	m.Member.Type = model.MembershipUser

	// Revoked members get nothing, also through LoadMemberAccess and the
	// organization-wide loader.
	ub, _ := s.LoadUserAccess(ctx, b.ID)
	if len(ub.Members) != 0 {
		t.Fatalf("revoked membership loaded: %+v", ub.Members)
	}
	mb, _ := s.GetMembership(ctx, "m2", "o1")
	ma, err := s.LoadMemberAccess(ctx, mb)
	if err != nil || ma.FullAccess() || ma.Writable(col("rw", "o1")) || ma.AnyExplicitManage() {
		t.Fatalf("revoked member access: %+v %v", ma, err)
	}
	all, _ := s.LoadOrgAccess(ctx, "o1")
	if len(all) != 1 || all[a.ID] == nil {
		t.Fatalf("org access: %+v", all)
	}
	// A stale membership value that claims to be confirmed is checked
	// against the database.
	mb.Status = model.MembershipConfirmed
	if ma, _ := s.LoadMemberAccess(ctx, mb); ma.Writable(col("rw", "o1")) {
		t.Fatal("stale confirmed status trusted")
	}

	// With groups disabled, group assignments are ignored.
	s.SetAccessOptions(store.AccessOptions{Groups: false})
	ua, _ = s.LoadUserAccess(ctx, a.ID)
	if ua.Members["o1"].ExplicitManage("gm") {
		t.Error("group assignment with groups disabled")
	}
	// Custom permissions only with custom roles.
	mustExec(`UPDATE users_organizations SET atype=4, edit_any_collection=1 WHERE uuid='m1'`)
	ua, _ = s.LoadUserAccess(ctx, a.ID)
	if ua.Members["o1"].CanEditAny() {
		t.Error("custom permission without custom roles")
	}
	s.SetAccessOptions(store.AccessOptions{Groups: true, CustomRoles: true})
	ua, _ = s.LoadUserAccess(ctx, a.ID)
	if !ua.Members["o1"].CanEditAny() || ua.Members["o1"].FullAccess() {
		t.Error("custom edit any collection")
	}
}
