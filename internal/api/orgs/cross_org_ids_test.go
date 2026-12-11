package orgs_test

import (
	"context"
	"testing"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// TestCrossOrgIDsOnEveryOrgRoute checks cross-organization ids. It supplements TestCrossOrgIDOR
// with the routes it does not cover: the remaining bulk member endpoints,
// member/group ids inside group, collection and bulk-access bodies, the
// account-recovery details route, an org id smuggled in query or body, and
// the vault (admin) routes that take collection ids.
//
// The attacker (alice) owns org A and is also a plain member of org B, so
// the store's membership lookups for B succeed for her: only the per-object
// org checks stand between her and B's objects.
func TestCrossOrgIDsOnEveryOrgRoute(t *testing.T) {
	e := newEnv(t, withMail)
	alice := e.NewUser("alice@example.com")
	bob := e.NewUser("bob@example.com")
	victim := e.NewUser("victim@example.com")
	a, b := e.newOrg(alice), e.newOrg(bob)
	vid := e.add(bob, b, victim, model.MembershipUser, nil)
	aliceInB := e.add(bob, b, alice, model.MembershipUser, nil)
	colA := e.newCollection(alice, a, nil)
	colB := e.newCollection(bob, b, []map[string]any{{"id": vid}})
	var gB, gA map[string]any
	bob.MustPostJSON(b.path("/groups"), map[string]any{"name": "gb", "collections": []any{map[string]any{"id": colB}},
		"users": []string{vid}}, &gB)
	alice.MustPostJSON(a.path("/groups"), map[string]any{"name": "ga", "collections": []any{}, "users": []any{}}, &gA)
	gid, gaid := gB["id"].(string), gA["id"].(string)
	itemB := e.orgItem(bob, b, colB)
	enc := a.Key.EncryptString("x")

	// Account recovery on in B, victim enrolled.
	// Written to the store: the API refuses account recovery without the
	// single organization policy, which this test's shared members rule out.
	recovery := func(orgID string) {
		t.Helper()
		err := e.Deps.Store.UpsertPolicy(context.Background(), &model.OrgPolicy{ID: crypto.NewUUID(), OrgID: orgID,
			Type: 8, Enabled: true, Data: `{"autoEnrollEnabled":false}`, RevisionDate: e.Clock.Now()})
		if err != nil {
			t.Fatal(err)
		}
	}
	recovery(b.ID)
	if st := status(victim, "PUT", b.path("/users/"+victim.UserID+"/reset-password-enrollment"),
		map[string]any{"resetPasswordKey": testutil.EncRSA, "masterPasswordHash": victim.PasswordHash()}); st != 200 {
		t.Fatalf("enrol: %d", st)
	}
	recovery(a.ID)

	snapshot := func() string {
		t.Helper()
		var s string
		for _, q := range []string{
			`SELECT COUNT(*) FROM users_collections cu JOIN collections c ON c.uuid=cu.collection_uuid WHERE c.org_uuid='` + b.ID + `'`,
			`SELECT COUNT(*) FROM users_collections WHERE user_uuid='` + victim.UserID + `'`,
			`SELECT COUNT(*) FROM collections_groups WHERE groups_uuid='` + gid + `' OR collections_uuid='` + colB + `'`,
			`SELECT COUNT(*) FROM groups_users WHERE groups_uuid='` + gid + `' OR users_organizations_uuid='` + vid + `'`,
			`SELECT COUNT(*) FROM ciphers_collections WHERE collection_uuid='` + colB + `' OR cipher_uuid='` + itemB + `'`,
			`SELECT COUNT(*) FROM collections WHERE org_uuid='` + b.ID + `'`,
			`SELECT status || ':' || atype FROM users_organizations WHERE uuid='` + vid + `'`,
			`SELECT COUNT(*) FROM org_policies WHERE org_uuid='` + b.ID + `' AND enabled=1`,
		} {
			var v string
			if err := e.Deps.Store.DB().QueryRow(q).Scan(&v); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
			s += v + "|"
		}
		return s
	}
	before := snapshot()

	type req struct {
		method, path string
		body         any
	}
	refused := func(c *testutil.Client, r req) {
		t.Helper()
		st, msg := c.ErrorMessage(r.method, r.path, r.body)
		if st >= 200 && st < 300 {
			t.Errorf("%s %s: %d %q (accepted)", r.method, r.path, st, msg)
		}
	}
	for _, r := range []req{
		// ids of org B inside bodies of org A's routes
		{"PUT", a.path("/groups/" + gaid), map[string]any{"name": "ga", "collections": []any{}, "users": []string{vid}}},
		{"POST", a.path("/groups"), map[string]any{"name": "g2", "collections": []any{}, "users": []string{vid}}},
		{"POST", a.path("/collections/bulk-access"), map[string]any{"collectionIds": []string{colA},
			"users": []any{map[string]any{"id": vid, "manage": true}}, "groups": []any{}}},
		{"POST", a.path("/collections/bulk-access"), map[string]any{"collectionIds": []string{colA},
			"users": []any{}, "groups": []any{map[string]any{"id": gid, "manage": true}}}},
		{"POST", a.path("/collections"), map[string]any{"name": enc, "users": []any{},
			"groups": []any{map[string]any{"id": gid, "manage": true}}}},
		{"POST", a.path("/collections"), map[string]any{"name": enc,
			"users": []any{map[string]any{"id": vid, "manage": true}}, "groups": []any{}}},
		{"PUT", a.path("/users/" + e.memberID(a, alice.Email)), map[string]any{"type": 0,
			"collections": []any{map[string]any{"id": colB, "manage": true}}, "groups": []string{gid}}},
		{"GET", a.path("/users/" + vid + "/reset-password-details"), nil},
		{"PUT", a.path("/users/" + vid + "/recover-account"), map[string]any{"resetMasterPassword": false, "resetTwoFactor": true}},
		{"GET", a.path("/users/" + vid + "/events" + evRange), nil},
		{"GET", a.path("/groups/" + gid + "/users"), nil},
		// org B's admin routes as a plain member of B
		{"GET", b.path("/users/" + vid + "/reset-password-details"), nil},
		{"PUT", b.path("/collections/" + colB), map[string]any{"name": enc, "users": []any{map[string]any{"id": aliceInB, "manage": true}}, "groups": []any{}}},
		{"POST", b.path("/collections/bulk-access"), map[string]any{"collectionIds": []string{colB},
			"users": []any{map[string]any{"id": aliceInB, "manage": true}}, "groups": []any{}}},
		// vault routes with collection ids of the other organization
		{"POST", "/api/ciphers/create", map[string]any{"cipher": map[string]any{"type": 2, "name": enc, "organizationId": a.ID,
			"secureNote": map[string]any{"type": 0}}, "collectionIds": []string{colB}}},
		{"POST", "/api/ciphers/admin", map[string]any{"cipher": map[string]any{"type": 2, "name": enc, "organizationId": a.ID,
			"secureNote": map[string]any{"type": 0}}, "collectionIds": []string{colB}}},
		{"GET", "/api/ciphers/" + itemB + "/admin", nil},
		{"PUT", "/api/ciphers/" + itemB + "/collections-admin", map[string]any{"collectionIds": []string{}}},
		{"GET", "/api/ciphers/organization-details?organizationId=" + b.ID, nil},
		{"DELETE", "/api/ciphers/" + itemB + "/admin", nil},
	} {
		refused(alice, r)
	}

	// Bulk member endpoints of org A with org B's membership id: per-id
	// failure, nothing changes in B.
	for _, r := range []req{
		{"POST", a.path("/users/confirm"), map[string]any{"keys": []any{map[string]any{"id": vid, "key": "4.abc"}}}},
		{"PUT", a.path("/users/revoke"), map[string]any{"ids": []string{vid}}},
		{"PATCH", a.path("/users/revoke"), map[string]any{"ids": []string{vid}}},
		{"PUT", a.path("/users/restore"), map[string]any{"ids": []string{vid}}},
		{"POST", a.path("/users/reinvite"), map[string]any{"ids": []string{vid}}},
		{"DELETE", a.path("/users"), map[string]any{"ids": []string{vid}}},
		{"POST", a.path("/groups/delete"), map[string]any{"ids": []string{gid}}},
		{"POST", a.path("/collections/delete"), map[string]any{"ids": []string{colB}}},
	} {
		alice.Do(r.method, r.path, r.body).Body.Close()
	}
	var keys map[string]any
	alice.MustPostJSON(a.path("/users/public-keys"), map[string]any{"ids": []string{vid}}, &keys)
	if d := keys["data"].([]any); len(d) != 0 {
		t.Errorf("public keys of another org's member: %v", d)
	}

	// An org id in query or body does not redirect a route to org B
	// (Go handlers read {orgId} from the path only).
	alice.Do("PUT", a.path("/policies/1?orgId="+b.ID+"&organizationId="+b.ID),
		map[string]any{"enabled": true, "organizationId": b.ID, "orgId": b.ID}).Body.Close()
	var members map[string]any
	alice.MustGetJSON(a.path("/users?orgId="+b.ID+"&organizationId="+b.ID), &members)
	for _, m := range members["data"].([]any) {
		if m.(map[string]any)["id"] == vid {
			t.Error("member list of A shows B's member with ?orgId=B")
		}
	}

	// Organization import into A naming B's collection id creates a new
	// collection in A instead of writing into B's.
	alice.Do("POST", "/api/ciphers/import-organization?organizationId="+a.ID, map[string]any{
		"ciphers":                 []any{map[string]any{"type": 2, "name": enc, "secureNote": map[string]any{"type": 0}}},
		"collections":             []any{map[string]any{"id": colB, "name": enc}},
		"collectionRelationships": []any{map[string]any{"key": 0, "value": 0}},
	}).Body.Close()

	if after := snapshot(); after != before {
		t.Errorf("org B's assignments changed through org A ids:\nbefore %s\nafter  %s", before, after)
	}
}
