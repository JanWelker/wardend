package orgs_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/testutil"
)

// Tests of the seams between the orgs and vault modules: both decide
// collection/cipher access through store.MemberAccess, so a member's own
// vault (vault: ciphers, collectionIds; orgs: collections of /api/sync) and
// the item routes must agree.

func groupsOff(c *config.Config) {
	c.Lookup = config.MapLookup(map[string]string{"WARDEND_ORG_GROUPS_ENABLED": "false"})
}

// orgItem creates an organization cipher in the collections as c.
func (e *env) orgItem(c *testutil.Client, o *org, cols ...string) string {
	e.t.Helper()
	body := map[string]any{"type": 1, "name": o.Key.EncryptString("item"), "organizationId": o.ID,
		"login": map[string]any{"username": o.Key.EncryptString("u"), "password": o.Key.EncryptString("p")}}
	var out map[string]any
	if st := c.PostJSON("/api/ciphers/create", map[string]any{"cipher": body, "collectionIds": cols}, &out); st != http.StatusOK {
		e.t.Fatalf("create org cipher: %d %v", st, out)
	}
	return out["id"].(string)
}

func (e *env) exec(q string, args ...any) {
	e.t.Helper()
	if _, err := e.Deps.Store.DB().Exec(q, args...); err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
}

// vaultView is what a user's own vault holds: the ciphers and collections
// of /api/sync.
type vaultView struct {
	ciphers     map[string]map[string]any
	collections map[string]map[string]any
}

func view(t *testing.T, c *testutil.Client) vaultView {
	t.Helper()
	var out struct {
		Ciphers     []map[string]any `json:"ciphers"`
		Collections []map[string]any `json:"collections"`
	}
	c.MustGetJSON("/api/sync?excludeDomains=true", &out)
	v := vaultView{map[string]map[string]any{}, map[string]map[string]any{}}
	for _, x := range out.Ciphers {
		v.ciphers[x["id"].(string)] = x
	}
	for _, x := range out.Collections {
		v.collections[x["id"].(string)] = x
	}
	// GET /api/collections is the same list.
	var mine map[string]any
	c.MustGetJSON("/api/collections", &mine)
	if n := len(mine["data"].([]any)); n != len(v.collections) {
		t.Errorf("GET /api/collections has %d collections, sync %d", n, len(v.collections))
	}
	return v
}

// sees reports whether c reaches the cipher and the collection, failing
// when the vault and orgs answers disagree.
func sees(t *testing.T, c *testutil.Client, cipherID, colID string) bool {
	t.Helper()
	v := view(t, c)
	_, inSync := v.ciphers[cipherID]
	_, colInSync := v.collections[colID]
	get := status(c, "GET", "/api/ciphers/"+cipherID, nil) == http.StatusOK
	if inSync != get || inSync != colInSync {
		t.Fatalf("%s: cipher in sync %v, GET cipher %v, collection in sync %v disagree", c.Email, inSync, get, colInSync)
	}
	if inSync {
		ids, _ := v.ciphers[cipherID]["collectionIds"].([]any)
		if len(ids) != 1 || ids[0] != colID {
			t.Fatalf("%s: collectionIds %v, want [%s]", c.Email, ids, colID)
		}
	}
	return inSync
}

// Invited, accepted and revoked members reach nothing; confirming and
// restoring (to the status before the revocation) give the access back.
func TestMemberStatusGrantsNothingUntilConfirmed(t *testing.T) {
	e := newEnv(t, withMail)
	owner := e.NewUser("owner@example.com")
	bob := e.NewUser("bob@example.com")
	o := e.newOrg(owner)
	col := e.newCollection(owner, o, nil)
	// The owner assigns themself, so the owner's own vault shows the item.
	e.exec(`INSERT INTO users_collections (user_uuid, collection_uuid, manage) VALUES (?, ?, 1)`, owner.UserID, col)
	item := e.orgItem(owner, o, col)
	if !sees(t, owner, item, col) {
		t.Fatal("owner does not see the assigned item")
	}

	if st, msg := owner.ErrorMessage("POST", o.path("/users/invite"), map[string]any{"emails": []string{bob.Email}, "type": model.MembershipUser,
		"collections": []any{map[string]any{"id": col}}, "groups": []any{}}); st != http.StatusOK {
		t.Fatalf("invite: %d %s", st, msg)
	}
	id := e.memberID(o, bob.Email)
	if sees(t, bob, item, col) {
		t.Fatal("invited member reaches the item")
	}
	mail, ok := e.Mailer.Last("OrgInvite", bob.Email)
	if !ok {
		t.Fatal("no invite mail")
	}
	if st, msg := bob.ErrorMessage("POST", o.path("/users/"+id+"/accept"), map[string]any{"token": mail.Args["token"]}); st != http.StatusOK {
		t.Fatalf("accept: %d %s", st, msg)
	}
	if sees(t, bob, item, col) {
		t.Fatal("accepted member reaches the item")
	}
	// The admin console is closed to an accepted member too.
	if st := status(bob, "GET", o.path("/collections/"+col+"/details"), nil); st == http.StatusOK {
		t.Fatal("accepted member reads collection details")
	}
	e.confirm(owner, o, bob, id)
	if !sees(t, bob, item, col) {
		t.Fatal("confirmed member does not reach the item")
	}

	if st := status(owner, "PUT", o.path("/users/"+id+"/revoke"), nil); st != http.StatusOK {
		t.Fatalf("revoke: %d", st)
	}
	if m := e.membership(o, bob.Email); m.Status != model.MembershipRevoked {
		t.Fatalf("status after revoke: %d", m.Status)
	}
	if sees(t, bob, item, col) {
		t.Fatal("revoked member reaches the item")
	}
	if st := status(bob, "PUT", "/api/ciphers/"+item, map[string]any{"type": 1, "name": o.Key.EncryptString("x"),
		"organizationId": o.ID, "login": map[string]any{}}); st/100 == 2 {
		t.Fatal("revoked member edits the item")
	}
	if st := status(owner, "PUT", o.path("/users/"+id+"/restore"), nil); st != http.StatusOK {
		t.Fatalf("restore: %d", st)
	}
	if m := e.membership(o, bob.Email); m.Status != model.MembershipConfirmed {
		t.Fatalf("status after restore: %d", m.Status)
	}
	if !sees(t, bob, item, col) {
		t.Fatal("restored member does not reach the item")
	}

	// Revoked while only accepted: restoring returns to accepted, which
	// still grants nothing.
	carol := e.NewUser("carol@example.com")
	if st, msg := owner.ErrorMessage("POST", o.path("/users/invite"), map[string]any{"emails": []string{carol.Email}, "type": model.MembershipUser,
		"collections": []any{map[string]any{"id": col}}, "groups": []any{}}); st != http.StatusOK {
		t.Fatalf("invite carol: %d %s", st, msg)
	}
	cid := e.memberID(o, carol.Email)
	mail, _ = e.Mailer.Last("OrgInvite", carol.Email)
	carol.MustPostJSON(o.path("/users/"+cid+"/accept"), map[string]any{"token": mail.Args["token"]}, nil)
	status(owner, "PUT", o.path("/users/"+cid+"/revoke"), nil)
	status(owner, "PUT", o.path("/users/"+cid+"/restore"), nil)
	if m := e.membership(o, carol.Email); m.Status != model.MembershipAccepted {
		t.Fatalf("restored to %d, want accepted", m.Status)
	}
	if sees(t, carol, item, col) {
		t.Fatal("restored-to-accepted member reaches the item")
	}
}

// Crafted assignment rows that point at another organization's collection
// grant nothing, neither in the vault nor in the orgs routes.
func TestCrossOrgAssignmentRowsGrantNothing(t *testing.T) {
	e := newEnv(t)
	alice := e.NewUser("alice@example.com")
	bob := e.NewUser("bob@example.com")
	carol := e.NewUser("carol@example.com")
	a := e.newOrg(alice)
	b := e.newOrg(bob)
	carolID := e.add(alice, a, carol, model.MembershipUser, nil)
	colB := e.newCollection(bob, b, nil)
	e.exec(`INSERT INTO users_collections (user_uuid, collection_uuid, manage) VALUES (?, ?, 1)`, bob.UserID, colB)
	itemB := e.orgItem(bob, b, colB)

	// A direct assignment of carol (member of A only) to B's collection, and
	// a group of A with B's collection and with access to all collections.
	e.exec(`INSERT INTO users_collections (user_uuid, collection_uuid, manage) VALUES (?, ?, 1)`, carol.UserID, colB)
	gid := crypto.NewUUID()
	now := "2026-01-01T00:00:00.000000Z"
	e.exec(`INSERT INTO groups (uuid, organizations_uuid, name, access_all, creation_date, revision_date) VALUES (?, ?, 'g', 1, ?, ?)`, gid, a.ID, now, now)
	e.exec(`INSERT INTO groups_users (groups_uuid, users_organizations_uuid) VALUES (?, ?)`, gid, carolID)
	e.exec(`INSERT INTO collections_groups (collections_uuid, groups_uuid, manage) VALUES (?, ?, 1)`, colB, gid)

	if sees(t, carol, itemB, colB) {
		t.Fatal("member of org A reaches org B's item through a crafted row")
	}
	for _, p := range []string{a.path("/collections/" + colB), a.path("/collections/" + colB + "/details"), b.path("/collections/" + colB + "/details")} {
		if st := status(carol, "GET", p, nil); st != http.StatusNotFound {
			t.Errorf("GET %s: %d", p, st)
		}
	}
	if st := status(carol, "GET", "/api/ciphers/organization-details?organizationId="+b.ID, nil); st != http.StatusNotFound {
		t.Errorf("org B listing: %d", st)
	}
	// Carol may not put an item of A into B's collection either.
	if st := status(carol, "POST", "/api/ciphers/create", map[string]any{"cipher": map[string]any{"type": 2,
		"name": a.Key.EncryptString("x"), "organizationId": a.ID, "secureNote": map[string]any{"type": 0}},
		"collectionIds": []string{colB}}); st/100 == 2 {
		t.Errorf("item of org A created into org B's collection: %d", st)
	}
	// Bob still sees his own item.
	if !sees(t, bob, itemB, colB) {
		t.Fatal("bob lost his item")
	}
}

// Read-only and hide-passwords assignments: the collection details of the
// sync and the cipher flags agree, and a read-only member cannot edit.
func TestReadOnlyAndHidePasswordsAgree(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	user := e.NewUser("user@example.com")
	o := e.newOrg(owner)
	uid := e.add(owner, o, user, model.MembershipUser, nil)
	ro := e.newCollection(owner, o, []map[string]any{{"id": uid, "readOnly": true}})
	hide := e.newCollection(owner, o, []map[string]any{{"id": uid, "hidePasswords": true}})
	e.exec(`INSERT INTO users_collections (user_uuid, collection_uuid, manage) VALUES (?, ?, 1), (?, ?, 1)`, owner.UserID, ro, owner.UserID, hide)
	roItem := e.orgItem(owner, o, ro)
	hideItem := e.orgItem(owner, o, hide)

	v := view(t, user)
	if c := v.collections[ro]; c == nil || c["readOnly"] != true || c["hidePasswords"] != false || c["manage"] != false {
		t.Fatalf("read-only collection details: %v", c)
	}
	if c := v.collections[hide]; c == nil || c["readOnly"] != false || c["hidePasswords"] != true || c["manage"] != false {
		t.Fatalf("hide-passwords collection details: %v", c)
	}
	if c := v.ciphers[roItem]; c == nil || c["edit"] != false || c["viewPassword"] != true {
		t.Fatalf("read-only cipher: %v", c)
	}
	if c := v.ciphers[hideItem]; c == nil || c["edit"] != true || c["viewPassword"] != false {
		t.Fatalf("hide-passwords cipher: %v", c)
	}
	edit := map[string]any{"type": 1, "name": o.Key.EncryptString("changed"), "organizationId": o.ID,
		"login": map[string]any{"username": o.Key.EncryptString("u")}}
	if st := status(user, "PUT", "/api/ciphers/"+roItem, edit); st/100 == 2 {
		t.Fatalf("read-only member edited the item: %d", st)
	}
	if st := status(user, "DELETE", "/api/ciphers/"+roItem, nil); st/100 == 2 {
		t.Fatalf("read-only member deleted the item: %d", st)
	}
	// Neither may the read-only member manage the collection.
	if st := status(user, "PUT", o.path("/collections/"+ro), map[string]any{"name": o.Key.EncryptString("x")}); st/100 == 2 {
		t.Fatalf("read-only member edited the collection: %d", st)
	}
}

// Manager and manage semantics, shared by the sync details and the
// admin console: Managers and Users alike manage a collection only with the
// manage option; full read/write access ("can edit") is not enough (the
// rule vaultwarden adopted for GHSA-h4hq-rgvh-wh27 and the one of
// bitwarden/server). An own assignment without manage overrides a group's
// manage option for every role, like bitwarden/server's
// UserCollectionDetails.
func TestManageSemantics(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	mgr := e.NewUser("mgr@example.com")
	user := e.NewUser("user@example.com")
	o := e.newOrg(owner)
	mid := e.add(owner, o, mgr, model.MembershipManager, nil)
	uid := e.add(owner, o, user, model.MembershipUser, nil)
	col := e.newCollection(owner, o, []map[string]any{{"id": mid}, {"id": uid}})
	managed := e.newCollection(owner, o, []map[string]any{{"id": mid, "manage": true}, {"id": uid, "manage": true}})

	mv, uv := view(t, mgr), view(t, user)
	for name, v := range map[string]vaultView{"manager": mv, "user": uv} {
		if c := v.collections[col]; c == nil || c["manage"] != false {
			t.Errorf("%s's read/write collection shown as managed: %v", name, c)
		}
		if c := v.collections[managed]; c == nil || c["manage"] != true {
			t.Errorf("%s's manage collection: %v", name, c)
		}
	}
	rename := map[string]any{"name": o.Key.EncryptString("renamed"), "users": []any{
		map[string]any{"id": mid, "manage": true}, map[string]any{"id": uid, "manage": true}}, "groups": []any{}}
	for name, c := range map[string]*testutil.Client{"manager": mgr, "user": user} {
		if st := status(c, "GET", o.path("/collections/"+col+"/details"), nil); st != http.StatusNotFound {
			t.Errorf("%s reads a read/write collection in the admin console: %d", name, st)
		}
		if st := status(c, "PUT", o.path("/collections/"+col), rename); st != http.StatusNotFound {
			t.Errorf("%s edits a read/write collection: %d", name, st)
		}
		if st := status(c, "GET", o.path("/collections/"+managed+"/details"), nil); st != http.StatusOK {
			t.Errorf("%s reads a managed collection: %d", name, st)
		}
	}
	if st := status(mgr, "PUT", o.path("/collections/"+managed), rename); st != http.StatusOK {
		t.Errorf("manager edits a managed collection: %d", st)
	}
	// Collection deletion is limited (limitCollectionDeletion): the manage
	// option is no permission to delete, for a Manager either.
	if st := status(mgr, "DELETE", o.path("/collections/"+managed), nil); st != http.StatusNotFound {
		t.Errorf("manager deletes a managed collection: %d", st)
	}

	// A group with manage on col: the own assignment without manage wins.
	var g map[string]any
	owner.MustPostJSON(o.path("/groups"), map[string]any{"name": "g",
		"collections": []any{map[string]any{"id": col, "manage": true}}, "users": []string{mid, uid}}, &g)
	for name, c := range map[string]*testutil.Client{"manager": mgr, "user": user} {
		if st := status(c, "PUT", o.path("/collections/"+col), rename); st/100 == 2 {
			t.Errorf("%s's own non-manage assignment overridden by a group: %d", name, st)
		}
	}
	// Without an own assignment the group's manage option counts.
	owner.MustPutJSON(o.path("/collections/"+col), map[string]any{"name": o.Key.EncryptString("c"),
		"users": []any{}, "groups": []any{map[string]any{"id": g["id"], "manage": true}}}, nil)
	if st := status(mgr, "GET", o.path("/collections/"+col+"/details"), nil); st != http.StatusOK {
		t.Errorf("manager with the group's manage option reads the collection: %d", st)
	}

	// A Manager with access to all collections is shown Delete any
	// collection and may delete.
	e.exec(`UPDATE users_organizations SET access_all=1 WHERE uuid=?`, mid)
	if st := status(mgr, "DELETE", o.path("/collections/"+managed), nil); st != http.StatusOK {
		t.Errorf("manager with access to all collections deletes: %d", st)
	}
}

// A Manager with only "can edit" (no manage option) on a collection may
// neither rename it, rewrite its access (PUT, bulk-access) nor delete it.
func TestManagerWithoutManageOptionCannotManageCollection(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	mgr := e.NewUser("mgr@example.com")
	victim := e.NewUser("victim@example.com")
	o := e.newOrg(owner)
	mid := e.add(owner, o, mgr, model.MembershipManager, nil)
	vid := e.add(owner, o, victim, model.MembershipUser, nil)
	col := e.newCollection(owner, o, []map[string]any{
		{"id": mid, "readOnly": false, "hidePasswords": false, "manage": false},
		{"id": vid, "readOnly": false, "hidePasswords": false, "manage": false},
	})
	takeover := []any{map[string]any{"id": mid, "manage": true}}
	if st := status(mgr, "PUT", o.path("/collections/"+col), map[string]any{"name": o.Key.EncryptString("pwned"),
		"users": takeover, "groups": []any{}}); st != http.StatusNotFound {
		t.Errorf("edit collection and access: %d, want 404", st)
	}
	if st := status(mgr, "POST", o.path("/collections/bulk-access"), map[string]any{
		"collectionIds": []string{col}, "users": takeover, "groups": []any{}}); st/100 == 2 {
		t.Errorf("bulk-access: %d", st)
	}
	if st := status(mgr, "DELETE", o.path("/collections/"+col), nil); st != http.StatusNotFound {
		t.Errorf("delete collection: %d, want 404", st)
	}
	if st := status(mgr, "DELETE", o.path("/collections"), map[string]any{"ids": []string{col}}); st/100 == 2 {
		t.Errorf("bulk delete collection: %d", st)
	}
	// Nothing changed: the victim keeps access, the manager did not gain manage.
	var users []map[string]any
	owner.MustGetJSON(o.path("/collections/"+col+"/users"), &users)
	if len(users) != 2 {
		t.Fatalf("collection access changed: %v", users)
	}
	for _, u := range users {
		if u["manage"] != false {
			t.Errorf("access changed: %v", u)
		}
	}
}

// Owners and Admins without access_all only see their assigned
// collections in their own vault, like upstream; the vault's cipher list
// and the orgs collection list agree, and the item routes still reach the
// others.
func TestOwnerUnassignedCollectionNotInOwnVault(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	o := e.newOrg(owner)
	// The creator of an organization gets access_all; take it away.
	e.exec(`UPDATE users_organizations SET access_all=0 WHERE user_uuid=? AND org_uuid=?`, owner.UserID, o.ID)
	col := e.newCollection(owner, o, nil)
	item := e.orgItem(owner, o, col)
	v := view(t, owner)
	if _, ok := v.collections[col]; ok {
		t.Error("unassigned collection in the owner's vault")
	}
	if _, ok := v.ciphers[item]; ok {
		t.Error("item of an unassigned collection in the owner's vault")
	}
	if st := status(owner, "GET", "/api/ciphers/"+item, nil); st != http.StatusOK {
		t.Errorf("owner reaching the item: %d", st)
	}
	var details map[string]any
	owner.MustGetJSON(o.path("/collections/"+col+"/details"), &details)
	if details["manage"] != true || details["readOnly"] != false {
		t.Errorf("owner's details access: %v", details)
	}
}

// With groups disabled, group assignments grant nothing in the vault either.
func TestGroupsDisabledGrantNothing(t *testing.T) {
	e := newEnv(t, groupsOff)
	owner := e.NewUser("owner@example.com")
	user := e.NewUser("user@example.com")
	o := e.newOrg(owner)
	uid := e.add(owner, o, user, model.MembershipUser, nil)
	col := e.newCollection(owner, o, nil)
	e.exec(`INSERT INTO users_collections (user_uuid, collection_uuid, manage) VALUES (?, ?, 1)`, owner.UserID, col)
	item := e.orgItem(owner, o, col)
	// Rows left from when groups were enabled.
	now := "2026-01-01T00:00:00.000000Z"
	full, viaCol := crypto.NewUUID(), crypto.NewUUID()
	e.exec(`INSERT INTO groups (uuid, organizations_uuid, name, access_all, creation_date, revision_date) VALUES (?, ?, 'a', 1, ?, ?), (?, ?, 'b', 0, ?, ?)`,
		full, o.ID, now, now, viaCol, o.ID, now, now)
	e.exec(`INSERT INTO groups_users (groups_uuid, users_organizations_uuid) VALUES (?, ?), (?, ?)`, full, uid, viaCol, uid)
	e.exec(`INSERT INTO collections_groups (collections_uuid, groups_uuid, manage) VALUES (?, ?, 1)`, col, viaCol)
	if sees(t, user, item, col) {
		t.Fatal("group access with groups disabled")
	}
}

// Custom role permissions only count while custom roles are enabled, in the
// vault's organization listings too.
func TestCustomPermissionsNeedCustomRoles(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		var opts []func(*config.Config)
		if enabled {
			opts = append(opts, customRoles)
		}
		e := newEnv(t, opts...)
		owner := e.NewUser("owner@example.com")
		c := e.NewUser("custom@example.com")
		o := e.newOrg(owner)
		e.add(owner, o, c, model.MembershipUser, nil)
		e.exec(`UPDATE users_organizations SET atype=4, edit_any_collection=1, access_import_export=1 WHERE user_uuid=? AND org_uuid=?`, c.UserID, o.ID)
		st := status(c, "GET", "/api/ciphers/organization-details?organizationId="+o.ID, nil)
		if enabled != (st == http.StatusOK) {
			t.Errorf("custom roles %v: organization details %d", enabled, st)
		}
	}
}

// The organization import creates collections of the organization that the
// orgs routes list, with a trimmed external id; who may create them follows
// the shared rules.
func TestOrgImportCollectionsMatchOrgs(t *testing.T) {
	e := newEnv(t, customRoles)
	owner := e.NewUser("owner@example.com")
	custom := e.NewUser("custom@example.com")
	user := e.NewUser("user@example.com")
	outsider := e.NewUser("outsider@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, custom, model.MembershipCustom, map[string]any{"permissions": map[string]any{"createNewCollections": true}})
	e.add(owner, o, user, model.MembershipUser, nil)
	other := e.newOrg(outsider)

	body := func(_ *testutil.Client, colName, ext string) map[string]any {
		return map[string]any{
			"ciphers":                 []any{map[string]any{"type": 2, "name": o.Key.EncryptString("note"), "secureNote": map[string]any{"type": 0}}},
			"collections":             []any{map[string]any{"name": colName, "externalId": ext}},
			"collectionRelationships": []any{map[string]any{"key": 0, "value": 0}},
		}
	}
	imp := func(c *testutil.Client, orgID string, b map[string]any) int {
		return status(c, "POST", "/api/ciphers/import-organization?organizationId="+orgID, b)
	}
	if st := imp(owner, o.ID, body(owner, o.Key.EncryptString("imported"), "  ext-1 ")); st/100 != 2 {
		t.Fatalf("owner import: %d", st)
	}
	var list map[string]any
	owner.MustGetJSON(o.path("/collections"), &list)
	var imported map[string]any
	for _, x := range list["data"].([]any) {
		if c := x.(map[string]any); c["externalId"] == "ext-1" {
			imported = c
		}
	}
	if imported == nil || imported["organizationId"] != o.ID {
		t.Fatalf("imported collection not listed by orgs (external id trimmed): %v", list)
	}
	var details map[string]any
	if st := owner.GetJSON(o.path("/collections/"+imported["id"].(string)+"/details"), &details); st != http.StatusOK {
		t.Fatalf("details of imported collection: %d", st)
	}
	var od map[string]any
	owner.MustGetJSON("/api/ciphers/organization-details?organizationId="+o.ID, &od)
	found := false
	for _, x := range od["data"].([]any) {
		ids, _ := x.(map[string]any)["collectionIds"].([]any)
		if len(ids) == 1 && ids[0] == imported["id"] {
			found = true
		}
	}
	if !found {
		t.Fatal("imported item not linked to the imported collection")
	}

	// Plain-text names are rejected like in the collection routes.
	if st := imp(owner, o.ID, body(owner, "plain name", "")); st != http.StatusBadRequest {
		t.Errorf("plain-text collection name: %d", st)
	}
	// A Custom member allowed to create collections gets the manage option
	// on them, so the orgs routes show them to that member.
	if st := imp(custom, o.ID, body(custom, o.Key.EncryptString("mine"), "ext-2")); st/100 != 2 {
		t.Fatalf("custom import: %d", st)
	}
	custom.MustGetJSON(o.path("/collections"), &list)
	if data := list["data"].([]any); len(data) != 1 || data[0].(map[string]any)["externalId"] != "ext-2" {
		t.Fatalf("custom member's collections: %v", data)
	}
	// A plain User may not create collections, an outsider not import at all.
	if st := imp(user, o.ID, body(user, o.Key.EncryptString("x"), "")); st != http.StatusBadRequest {
		t.Errorf("user creating collections by import: %d", st)
	}
	if st := imp(outsider, o.ID, body(outsider, o.Key.EncryptString("x"), "")); st != http.StatusNotFound {
		t.Errorf("outsider import: %d", st)
	}
	// Importing into an existing collection of another organization creates
	// a new collection instead of linking to the foreign one.
	foreign := e.newCollection(outsider, other, nil)
	b := body(owner, o.Key.EncryptString("y"), "")
	b["collections"].([]any)[0].(map[string]any)["id"] = foreign
	if st := imp(owner, o.ID, b); st/100 != 2 {
		t.Fatalf("import with foreign collection id: %d", st)
	}
	var n int
	e.Deps.Store.DB().QueryRow(`SELECT COUNT(*) FROM ciphers_collections WHERE collection_uuid=?`, foreign).Scan(&n)
	if n != 0 {
		t.Fatal("import linked an item into another organization's collection")
	}
}

// Deleting an organization through the API removes the attachment files of
// its items (and only those) after the database delete, and tells every
// former member's clients to sync.
func TestDeleteOrgRemovesAttachmentFiles(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	member := e.NewUser("member@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, member, model.MembershipUser, nil)
	col := e.newCollection(owner, o, nil)
	item := e.orgItem(owner, o, col)
	att := owner.UploadAttachment(item, o.Key, "f.txt", []byte("2.encrypted-bytes"))
	other := e.newOrg(member)
	otherItem := e.orgItem(member, other)
	otherAtt := member.UploadAttachment(otherItem, other.Key, "g.txt", []byte("2.other-bytes"))
	if _, err := e.Deps.Files.Size(storage.Attachments, item+"/"+att); err != nil {
		t.Fatalf("attachment file not stored: %v", err)
	}

	if st := status(member, "DELETE", o.path(""), map[string]any{"masterPasswordHash": member.PasswordHash()}); st != http.StatusForbidden {
		t.Fatalf("delete by a member: %d", st)
	}
	before := len(e.Notifier.Recorded())
	if st := status(owner, "DELETE", o.path(""), map[string]any{"masterPasswordHash": owner.PasswordHash()}); st != http.StatusOK {
		t.Fatalf("delete: %d", st)
	}
	if _, err := e.Deps.Files.Size(storage.Attachments, item+"/"+att); err == nil {
		t.Error("attachment file left behind")
	}
	if _, err := e.Deps.Files.Size(storage.Attachments, otherItem+"/"+otherAtt); err != nil {
		t.Errorf("other organization's attachment file removed: %v", err)
	}
	notified := map[string]bool{}
	for _, n := range e.Notifier.Recorded()[before:] {
		if n.Type == app.SyncOrgKeys {
			for _, u := range n.UserIDs {
				notified[u] = true
			}
		}
	}
	if !notified[member.UserID] || !notified[owner.UserID] {
		t.Errorf("members not told to sync: %v", notified)
	}
	if st := status(owner, "GET", "/api/ciphers/"+item, nil); st != http.StatusNotFound {
		t.Errorf("item of the deleted organization: %d", st)
	}
}
