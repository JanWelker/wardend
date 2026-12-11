package orgs_test

import (
	"fmt"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

const evRange = "?start=2026-01-01T00:00:00.000Z&end=2027-01-01T00:00:00.000Z"

// TestRoleMatrix checks every guard against every role.
func TestRoleMatrix(t *testing.T) {
	e := newEnv(t, customRoles)
	owner := e.NewUser("owner@example.com")
	o := e.newOrg(owner)
	clients := map[string]*testutil.Client{"owner": owner}
	add := func(name string, typ int, extra map[string]any) {
		c := e.NewUser(name + "@example.com")
		e.add(owner, o, c, typ, extra)
		clients[name] = c
	}
	add("admin", model.MembershipAdmin, nil)
	add("manager", model.MembershipManager, nil) // legacy Manager
	add("user", model.MembershipUser, nil)
	add("custom", model.MembershipCustom, map[string]any{"permissions": map[string]any{"manageUsers": true}})
	add("revoked", model.MembershipUser, nil)
	if st := status(owner, "PUT", o.path("/users/"+e.memberID(o, "revoked@example.com")+"/revoke"), nil); st != 200 {
		t.Fatalf("revoke: %d", st)
	}
	clients["outsider"] = e.NewUser("outsider@example.com")
	if m := e.membership(o, "manager@example.com"); m.Type != model.MembershipManager {
		t.Fatalf("manager type = %d", m.Type)
	}
	if m := e.membership(o, "custom@example.com"); m.Type != model.MembershipCustom || !m.ManageUsers {
		t.Fatalf("custom membership = %+v", m)
	}

	n := 0
	inviteBody := func() any {
		n++
		return map[string]any{"emails": []string{fmt.Sprintf("new%d@example.com", n)}, "type": 2, "collections": []any{}}
	}
	roles := []string{"owner", "admin", "manager", "user", "custom", "revoked", "outsider"}
	tests := []struct {
		name   string
		method string
		path   string
		body   func(c *testutil.Client) any
		want   []int // in the order of roles
	}{
		{"get org", "GET", "", nil, []int{200, 403, 403, 403, 403, 403, 404}},
		{"public key", "GET", "/public-key", nil, []int{200, 200, 200, 200, 200, 403, 404}},
		{"list members", "GET", "/users", nil, []int{200, 200, 404, 403, 200, 403, 404}},
		{"mini details", "GET", "/users/mini-details", nil, []int{200, 200, 200, 403, 200, 403, 404}},
		{"invite", "POST", "/users/invite", func(*testutil.Client) any { return inviteBody() }, []int{200, 200, 403, 403, 200, 403, 404}},
		{"list policies", "GET", "/policies", nil, []int{200, 200, 403, 403, 403, 403, 404}},
		{"put policy", "PUT", "/policies/1", func(*testutil.Client) any { return map[string]any{"enabled": false, "data": nil} },
			[]int{200, 200, 403, 403, 403, 403, 404}},
		{"master password policy", "GET", "/policies/master-password", nil, []int{200, 200, 200, 200, 200, 403, 404}},
		{"create collection", "POST", "/collections", func(*testutil.Client) any {
			return map[string]any{"name": o.Key.EncryptString("x"), "users": []any{}, "groups": []any{}}
		}, []int{200, 200, 403, 403, 403, 403, 404}},
		{"create group", "POST", "/groups", func(*testutil.Client) any {
			return map[string]any{"name": "g", "collections": []any{}, "users": []any{}}
		}, []int{200, 200, 403, 403, 403, 403, 404}},
		{"group details", "GET", "/groups/details", nil, []int{200, 200, 403, 403, 200, 403, 404}},
		{"events", "GET", "/events" + evRange, nil, []int{200, 200, 403, 403, 403, 403, 404}},
		{"api key", "POST", "/api-key", func(c *testutil.Client) any { return map[string]any{"masterPasswordHash": c.PasswordHash()} },
			[]int{200, 403, 403, 403, 403, 403, 404}},
		{"private key", "GET", "/private-key", nil, []int{200, 200, 403, 403, 200, 403, 404}},
	}
	for _, tc := range tests {
		for i, role := range roles {
			c := clients[role]
			var body any
			if tc.body != nil {
				body = tc.body(c)
			}
			if got := status(c, tc.method, o.path(tc.path), body); got != tc.want[i] {
				t.Errorf("%s as %s: got %d, want %d", tc.name, role, got, tc.want[i])
			}
		}
	}

	// Member management by role against targets of each role.
	targets := []string{"owner", "admin", "manager", "user"}
	actors := []struct {
		role string
		may  map[string]bool
	}{
		{"owner", map[string]bool{"admin": true, "manager": true, "user": true}}, // not self
		{"admin", map[string]bool{"manager": true, "user": true}},                // admin itself: self; owner: no
		{"custom", map[string]bool{"user": true}},
		{"manager", map[string]bool{}},
		{"user", map[string]bool{}},
	}
	for _, a := range actors {
		for _, tgt := range targets {
			id := e.memberID(o, tgt+"@example.com")
			st := status(clients[a.role], "PUT", o.path("/users/"+id+"/revoke"), nil)
			ok := st == 200
			if ok != a.may[tgt] {
				t.Errorf("%s revoking %s: %d", a.role, tgt, st)
			}
			if ok {
				if st := status(owner, "PUT", o.path("/users/"+id+"/restore"), nil); st != 200 {
					t.Fatalf("restore %s: %d", tgt, st)
				}
			}
		}
	}
}

// TestCrossOrgIDOR: an admin of org A can't reach org B's objects, neither
// through org A's path nor through org B's.
func TestCrossOrgIDOR(t *testing.T) {
	e := newEnv(t)
	alice := e.NewUser("alice@example.com")
	bob := e.NewUser("bob@example.com")
	victim := e.NewUser("victim@example.com")
	a, b := e.newOrg(alice), e.newOrg(bob)
	vid := e.add(bob, b, victim, model.MembershipUser, nil)
	colB := e.newCollection(bob, b, nil)
	var g map[string]any
	if st := bob.PostJSON(b.path("/groups"), map[string]any{"name": "g", "collections": []any{}, "users": []any{}}, &g); st != 200 {
		t.Fatalf("group: %d", st)
	}
	gid := g["id"].(string)
	enc := a.Key.EncryptString("x")
	key, _ := testutil.RSAEncrypt(victim.PublicKey, a.Key.Bytes())
	cases := []struct {
		method, path string
		body         any
	}{
		{"GET", "/users/" + vid, nil},
		{"PUT", "/users/" + vid, map[string]any{"type": 2, "collections": []any{}}},
		{"DELETE", "/users/" + vid, nil},
		{"PUT", "/users/" + vid + "/revoke", nil},
		{"PUT", "/users/" + vid + "/restore", nil},
		{"POST", "/users/" + vid + "/confirm", map[string]any{"key": key}},
		{"POST", "/users/" + vid + "/reinvite", nil},
		{"GET", "/users/" + vid + "/events" + evRange, nil},
		{"GET", "/collections/" + colB, nil},
		{"GET", "/collections/" + colB + "/details", nil},
		{"GET", "/collections/" + colB + "/users", nil},
		{"PUT", "/collections/" + colB, map[string]any{"name": enc, "users": []any{}, "groups": []any{}}},
		{"DELETE", "/collections/" + colB, nil},
		{"GET", "/groups/" + gid, nil},
		{"GET", "/groups/" + gid + "/details", nil},
		{"GET", "/groups/" + gid + "/users", nil},
		{"PUT", "/groups/" + gid, map[string]any{"name": "x", "collections": []any{}, "users": []any{}}},
		{"DELETE", "/groups/" + gid, nil},
	}
	for _, c := range cases {
		// Org A's path with org B's object ids.
		if st := status(alice, c.method, a.path(c.path), c.body); st != 404 && st != 400 {
			t.Errorf("%s %s via own org: %d", c.method, c.path, st)
		}
		// Org B's path directly.
		if st := status(alice, c.method, b.path(c.path), c.body); st != 404 {
			t.Errorf("%s %s via other org: %d", c.method, c.path, st)
		}
	}
	// Bulk endpoints with foreign ids report per-id failures or refuse.
	var res map[string]any
	alice.PostJSON(a.path("/users/remove"), map[string]any{"ids": []string{vid}}, &res)
	if _, err := e.Deps.Store.GetMembership(t.Context(), vid, b.ID); err != nil {
		t.Fatal("bulk remove deleted another org's member")
	}
	if st := status(alice, "POST", a.path("/collections/bulk-access"), map[string]any{"collectionIds": []string{colB},
		"users": []any{}, "groups": []any{}}); st != 404 {
		t.Errorf("bulk access to foreign collection: %d", st)
	}
	if st := status(alice, "POST", a.path("/collections/delete"), map[string]any{"ids": []string{colB}}); st != 404 {
		t.Errorf("bulk delete foreign collection: %d", st)
	}
	if st := status(alice, "POST", a.path("/groups/delete"), map[string]any{"ids": []string{gid}}); st != 404 {
		t.Errorf("bulk delete foreign group: %d", st)
	}
	// Assigning org B's collection or group when inviting into org A.
	if st := status(alice, "POST", a.path("/users/invite"), map[string]any{"emails": []string{"x@example.com"}, "type": 2,
		"collections": []any{map[string]any{"id": colB}}}); st != 400 {
		t.Errorf("invite with foreign collection: %d", st)
	}
	if st := status(alice, "POST", a.path("/users/invite"), map[string]any{"emails": []string{"x@example.com"}, "type": 2,
		"groups": []string{gid}}); st != 400 {
		t.Errorf("invite with foreign group: %d", st)
	}
	colA := e.newCollection(alice, a, nil)
	if st := status(alice, "PUT", a.path("/collections/"+colA), map[string]any{"name": enc,
		"users": []any{map[string]any{"id": vid}}, "groups": []any{}}); st != 400 {
		t.Errorf("collection with foreign member: %d", st)
	}
	if st := status(alice, "POST", a.path("/groups"), map[string]any{"name": "g", "collections": []any{map[string]any{"id": colB}},
		"users": []any{}}); st != 400 {
		t.Errorf("group with foreign collection: %d", st)
	}
	// Policies and events of org B are not alice's.
	if st := status(alice, "PUT", b.path("/policies/1"), map[string]any{"enabled": true}); st != 404 {
		t.Errorf("foreign policy: %d", st)
	}
	if st := status(alice, "GET", b.path("/events"+evRange), nil); st != 404 {
		t.Errorf("foreign events: %d", st)
	}
	// Malformed ids are 404 too.
	if st := status(alice, "GET", "/api/organizations/not-a-uuid", nil); st != 404 {
		t.Errorf("malformed org id: %d", st)
	}
}

func TestEscalationAndLastOwner(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	admin := e.NewUser("admin@example.com")
	user := e.NewUser("user@example.com")
	o := e.newOrg(owner)
	adminID := e.add(owner, o, admin, model.MembershipAdmin, nil)
	userID := e.add(owner, o, user, model.MembershipUser, nil)
	ownerID := e.memberID(o, owner.Email)

	expect := func(c *testutil.Client, method, path string, body any, want int) {
		t.Helper()
		if st, msg := c.ErrorMessage(method, o.path(path), body); st != want {
			t.Errorf("%s %s: %d %q, want %d", method, path, st, msg, want)
		}
	}
	// Admins can't create, promote to, modify or remove owners.
	expect(admin, "POST", "/users/invite", map[string]any{"emails": []string{"x@example.com"}, "type": 0}, 400)
	expect(admin, "PUT", "/users/"+userID, map[string]any{"type": 0}, 400)
	expect(admin, "PUT", "/users/"+adminID, map[string]any{"type": 0}, 400)
	expect(admin, "PUT", "/users/"+ownerID, map[string]any{"type": 2}, 400)
	expect(admin, "DELETE", "/users/"+ownerID, nil, 400)
	expect(admin, "PUT", "/users/"+ownerID+"/revoke", nil, 400)
	// The last owner can't be demoted, removed or leave.
	expect(owner, "PUT", "/users/"+ownerID, map[string]any{"type": 1}, 400)
	expect(owner, "DELETE", "/users/"+ownerID, nil, 400)
	expect(owner, "POST", "/leave", nil, 400)
	if st, msg := owner.ErrorMessage("DELETE", "/api/accounts", map[string]any{"masterPasswordHash": owner.PasswordHash()}); st == 200 {
		t.Errorf("deleting the last owner's account: %d %s", st, msg)
	}
	// Owner can promote; then the first owner may leave.
	expect(owner, "PUT", "/users/"+adminID, map[string]any{"type": 0}, 200)
	if m := e.membership(o, admin.Email); m.Type != model.MembershipOwner || !m.AccessAll {
		t.Fatalf("promoted: %+v", m)
	}
	expect(owner, "POST", "/leave", nil, 200)
	// Admin's own role: a user can't edit themselves into admin.
	expect(user, "PUT", "/users/"+userID, map[string]any{"type": 1}, 403)
}

func TestCustomCannotEscalate(t *testing.T) {
	e := newEnv(t, customRoles)
	owner := e.NewUser("owner@example.com")
	custom := e.NewUser("custom@example.com")
	user := e.NewUser("user@example.com")
	o := e.newOrg(owner)
	customID := e.add(owner, o, custom, model.MembershipCustom, map[string]any{"permissions": map[string]any{"manageUsers": true}})
	userID := e.add(owner, o, user, model.MembershipUser, nil)
	col := e.newCollection(owner, o, nil)
	expect := func(method, path string, body any, want int) {
		t.Helper()
		if st, msg := custom.ErrorMessage(method, o.path(path), body); st != want {
			t.Errorf("%s %s: %d %q, want %d", method, path, st, msg, want)
		}
	}
	// No admins, no permissions they don't hold, no collections they don't manage, not themselves.
	expect("POST", "/users/invite", map[string]any{"emails": []string{"a@example.com"}, "type": 1}, 400)
	expect("PUT", "/users/"+userID, map[string]any{"type": 4, "permissions": map[string]any{"managePolicies": true}}, 400)
	expect("PUT", "/users/"+userID, map[string]any{"type": 2, "collections": []any{map[string]any{"id": col}}}, 400)
	expect("PUT", "/users/"+customID, map[string]any{"type": 4, "permissions": map[string]any{"manageUsers": true, "managePolicies": true}}, 400)
	expect("PUT", "/users/"+userID, map[string]any{"type": 4, "permissions": map[string]any{"manageUsers": true}}, 200)
	expect("PUT", "/users/"+userID, map[string]any{"type": 4, "permissions": map[string]any{"manageUsers": "yes"}}, 400)
}

func TestCollectionAccess(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	mgr := e.NewUser("mgr@example.com")
	user := e.NewUser("user@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, mgr, model.MembershipCustom, nil)
	userID := e.add(owner, o, user, model.MembershipUser, nil)
	mgrID := e.memberID(o, mgr.Email)
	mine := e.newCollection(owner, o, []map[string]any{{"id": mgrID, "manage": true}, {"id": userID, "readOnly": true}})
	other := e.newCollection(owner, o, nil)
	editOnly := e.newCollection(owner, o, []map[string]any{{"id": mgrID, "manage": false}})

	// The manager (a legacy Manager: custom roles are off) edits the
	// collections it has the manage option on only; "can edit" is not enough.
	if st := status(mgr, "GET", o.path("/collections/"+editOnly+"/details"), nil); st != 404 {
		t.Errorf("manager reading a can-edit collection: %d", st)
	}
	if st := status(mgr, "GET", o.path("/collections/"+mine+"/details"), nil); st != 200 {
		t.Errorf("manager reading assigned: %d", st)
	}
	if st := status(mgr, "GET", o.path("/collections/"+other+"/details"), nil); st != 404 {
		t.Errorf("manager reading unassigned: %d", st)
	}
	if st := status(mgr, "DELETE", o.path("/collections/"+other), nil); st != 404 {
		t.Errorf("manager deleting unassigned: %d", st)
	}
	// A read-only user can't touch the collection in the admin console.
	for _, p := range []string{"/collections/" + mine, "/collections/" + mine + "/users"} {
		if st := status(user, "GET", o.path(p), nil); st != 403 && st != 404 {
			t.Errorf("user GET %s: %d", p, st)
		}
	}
	// The user's own view lists only the assigned collection.
	var cols map[string]any
	user.MustGetJSON("/api/collections", &cols)
	data := cols["data"].([]any)
	if len(data) != 1 || data[0].(map[string]any)["id"] != mine {
		t.Fatalf("user collections: %v", data)
	}
	if d := data[0].(map[string]any); d["readOnly"] != true {
		t.Errorf("readOnly not kept: %v", d)
	}
	// Sync section.
	var sync map[string]any
	user.MustGetJSON("/api/sync", &sync)
	if c, _ := sync["collections"].([]any); len(c) != 1 {
		t.Errorf("sync collections: %v", sync["collections"])
	}
	// Removing the user removes their access.
	if st := status(owner, "DELETE", o.path("/users/"+userID), nil); st != 200 {
		t.Fatalf("remove: %d", st)
	}
	user.MustGetJSON("/api/collections", &cols)
	if len(cols["data"].([]any)) != 0 {
		t.Errorf("collections after removal: %v", cols)
	}
}

func TestGroupGrantsCollections(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	user := e.NewUser("user@example.com")
	o := e.newOrg(owner)
	uid := e.add(owner, o, user, model.MembershipUser, nil)
	col := e.newCollection(owner, o, nil)
	var g map[string]any
	if st := owner.PostJSON(o.path("/groups"), map[string]any{"name": "g",
		"collections": []any{map[string]any{"id": col, "readOnly": true}}, "users": []string{uid}}, &g); st != 200 {
		t.Fatalf("group: %d", st)
	}
	var cols map[string]any
	user.MustGetJSON("/api/collections", &cols)
	if len(cols["data"].([]any)) != 1 {
		t.Fatalf("collections via group: %v", cols)
	}
	var users []string
	owner.MustGetJSON(o.path("/groups/"+g["id"].(string)+"/users"), &users)
	if len(users) != 1 || users[0] != uid {
		t.Errorf("group users: %v", users)
	}
	if st := status(owner, "DELETE", o.path("/groups/"+g["id"].(string)), nil); st != 200 {
		t.Fatalf("delete group: %d", st)
	}
	user.MustGetJSON("/api/collections", &cols)
	if len(cols["data"].([]any)) != 0 {
		t.Errorf("collections after group deletion: %v", cols)
	}
}

// A Custom member with Manage users and Manage groups can't reach
// collections they don't manage through bulk access or groups.
func TestCustomCannotReachCollectionsViaGroups(t *testing.T) {
	e := newEnv(t, customRoles)
	owner := e.NewUser("owner@example.com")
	custom := e.NewUser("custom@example.com")
	o := e.newOrg(owner)
	cid := e.add(owner, o, custom, model.MembershipCustom, map[string]any{"permissions": map[string]any{"manageUsers": true, "manageGroups": true}})
	col := e.newCollection(owner, o, nil)
	if st := status(custom, "POST", o.path("/collections/bulk-access"), map[string]any{"collectionIds": []string{col},
		"users": []any{map[string]any{"id": cid, "manage": true}}, "groups": []any{}}); st != 404 {
		t.Errorf("bulk access to unmanaged collection: %d", st)
	}
	var all, colGroup map[string]any
	owner.MustPostJSON(o.path("/groups"), map[string]any{"name": "all", "accessAll": true, "collections": []any{}, "users": []any{}}, &all)
	owner.MustPostJSON(o.path("/groups"), map[string]any{"name": "c", "collections": []any{map[string]any{"id": col}}, "users": []any{}}, &colGroup)
	for _, gid := range []string{all["id"].(string), colGroup["id"].(string)} {
		if st := status(custom, "POST", o.path("/users/invite"), map[string]any{"emails": []string{"sock@example.com"}, "type": 2,
			"groups": []string{gid}}); st != 400 {
			t.Errorf("invite into group %s: %d", gid, st)
		}
	}
	other := e.NewUser("other@example.com")
	oid := e.add(owner, o, other, model.MembershipUser, nil)
	if st := status(custom, "PUT", o.path("/groups/"+colGroup["id"].(string)), map[string]any{"name": "c",
		"collections": []any{map[string]any{"id": col}}, "users": []string{oid}}); st != 400 {
		t.Errorf("adding a member to a group of unmanaged collections: %d", st)
	}
}

// Confirming hands the member the organization key, so it follows the role
// hierarchy like every other member action: a Custom member with Manage users
// confirms only Users and Custom members, an Admin everyone but Owners; on
// the single and on the bulk route.
func TestConfirmFollowsRoleHierarchy(t *testing.T) {
	e := newEnv(t, customRoles)
	owner, admin, custom := e.NewUser("owner@example.com"), e.NewUser("admin@example.com"), e.NewUser("custom@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, admin, model.MembershipAdmin, nil)
	e.add(owner, o, custom, model.MembershipCustom, map[string]any{"permissions": map[string]any{"manageUsers": true}})
	// Accepted invitees (mail disabled: existing accounts are accepted at once).
	invitee := func(email string, typ int) (*testutil.Client, string) {
		t.Helper()
		u := e.NewUser(email)
		if st, msg := owner.ErrorMessage("POST", o.path("/users/invite"), map[string]any{
			"emails": []string{u.Email}, "type": typ, "collections": []any{}, "groups": []any{}}); st != 200 {
			t.Fatalf("invite %s: %d %s", email, st, msg)
		}
		return u, e.memberID(o, u.Email)
	}
	confirm := func(by, u *testutil.Client, id string) int {
		t.Helper()
		key, err := testutil.RSAEncrypt(u.PublicKey, o.Key.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		return status(by, "POST", o.path("/users/"+id+"/confirm"), map[string]any{"key": key})
	}
	newOwner, ownerID := invitee("newowner@example.com", model.MembershipOwner)
	newAdmin, adminID := invitee("newadmin@example.com", model.MembershipAdmin)
	newUser, userID := invitee("newuser@example.com", model.MembershipUser)

	for _, tc := range []struct {
		name   string
		by, u  *testutil.Client
		id     string
		wantOK bool
	}{
		{"custom confirms owner", custom, newOwner, ownerID, false},
		{"custom confirms admin", custom, newAdmin, adminID, false},
		{"admin confirms owner", admin, newOwner, ownerID, false},
		{"custom confirms user", custom, newUser, userID, true},
		{"admin confirms admin", admin, newAdmin, adminID, true},
	} {
		if st := confirm(tc.by, tc.u, tc.id); (st == 200) != tc.wantOK {
			t.Errorf("%s: %d", tc.name, st)
		}
	}
	if m := e.membership(o, newOwner.Email); m.Status != model.MembershipAccepted || m.AKey != "" {
		t.Fatalf("owner invitee confirmed by a lower role: status %d", m.Status)
	}

	// The bulk route answers per member and confirms nothing it may not.
	key, err := testutil.RSAEncrypt(newOwner.PublicKey, o.Key.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if st := custom.PostJSON(o.path("/users/confirm"), map[string]any{"keys": []any{map[string]any{"id": ownerID, "key": key}}}, &out); st != 200 {
		t.Fatalf("bulk confirm: %d", st)
	}
	if d, _ := out["data"].([]any); len(d) != 1 || d[0].(map[string]any)["error"] == "" {
		t.Errorf("bulk confirm result: %v", out)
	}
	if m := e.membership(o, newOwner.Email); m.Status != model.MembershipAccepted {
		t.Errorf("bulk confirm by a Custom member confirmed an Owner: status %d", m.Status)
	}
	// The Owner still can.
	if st := confirm(owner, newOwner, ownerID); st != 200 {
		t.Errorf("owner confirms owner: %d", st)
	}
}
