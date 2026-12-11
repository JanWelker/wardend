package orgs_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// Regression tests for flaws that were published against other password
// managers' organization code (vaultwarden security advisories). Each test
// replays the advisory's request sequence; a comment names the advisory and
// the flaw.

// getBody returns the status and raw body of a GET.
func getBody(c *testutil.Client, path string) (code int, body string) {
	resp := c.Do("GET", path, nil)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// inviteAccepted invites u with mail enabled and accepts, but does not
// confirm: the membership stays "accepted".
func (e *env) inviteAccepted(owner *testutil.Client, o *org, u *testutil.Client, typ int) string {
	e.t.Helper()
	if st, msg := owner.ErrorMessage("POST", o.path("/users/invite"), map[string]any{"emails": []string{u.Email}, "type": typ,
		"collections": []any{}, "groups": []any{}}); st != http.StatusOK {
		e.t.Fatalf("invite %s: %d %s", u.Email, st, msg)
	}
	id := e.memberID(o, u.Email)
	mail, ok := e.Mailer.Last("OrgInvite", u.Email)
	if !ok {
		e.t.Fatal("no invite mail")
	}
	if st, msg := u.ErrorMessage("POST", o.path("/users/"+id+"/accept"), map[string]any{"token": mail.Args["token"]}); st != http.StatusOK {
		e.t.Fatalf("accept: %d %s", st, msg)
	}
	if m := e.membership(o, u.Email); m.Status != model.MembershipAccepted {
		e.t.Fatalf("status %d, want accepted", m.Status)
	}
	return id
}

// GHSA-j4h8-vch3-f797 (CVE-2025-24365): the guard let the organizationId
// query parameter replace the id of the path, so the role was checked in the
// caller's own organization while the handler acted on the one in the path.
// An owner of org A must get nothing on org B's path, whatever the query
// says.
func TestAdvisoryOrgIDQueryCannotRedirectGuard(t *testing.T) {
	e := newEnv(t)
	alice := e.NewUser("alice@example.com")
	bob := e.NewUser("bob@example.com")
	a, b := e.newOrg(alice), e.newOrg(bob)
	col := e.newCollection(bob, b, nil)
	enc := a.Key.EncryptString("x")
	cases := []struct {
		method, path string
		body         any
	}{
		{"DELETE", "", map[string]any{"masterPasswordHash": alice.PasswordHash()}},
		{"POST", "/delete", map[string]any{"masterPasswordHash": alice.PasswordHash()}},
		{"POST", "/users/invite", map[string]any{"emails": []string{alice.Email}, "type": 0, "collections": []any{}}},
		{"POST", "/api-key", map[string]any{"masterPasswordHash": alice.PasswordHash()}},
		{"PUT", "/policies/1", map[string]any{"enabled": true}},
		{"POST", "/collections", map[string]any{"name": enc, "users": []any{}, "groups": []any{}}},
		{"DELETE", "/collections/" + col, nil},
		{"POST", "/groups", map[string]any{"name": "g", "collections": []any{}, "users": []any{}}},
		{"GET", "/users", nil},
		{"GET", "/events" + evRange, nil},
	}
	for _, c := range cases {
		for _, q := range []string{"?organizationId=" + a.ID, "?organizationid=" + a.ID, "&organizationId=" + a.ID} {
			p := b.path(c.path)
			if strings.Contains(c.path, "?") {
				p += strings.TrimPrefix(q, "?")
			} else {
				p += "?" + strings.TrimPrefix(q, "&")
			}
			if st := status(alice, c.method, p, c.body); st/100 == 2 {
				t.Errorf("%s %s answered %d", c.method, p, st)
			}
		}
	}
	// Nothing happened to org B.
	if _, err := e.Deps.Store.GetOrganization(t.Context(), b.ID); err != nil {
		t.Fatal("org B was deleted")
	}
	if _, err := e.Deps.Store.GetCollection(t.Context(), col, b.ID); err != nil {
		t.Fatal("org B's collection was deleted")
	}
	if _, err := e.Deps.Store.GetMembershipByUser(t.Context(), alice.UserID, b.ID); err == nil {
		t.Fatal("alice joined org B")
	}
}

// GHSA-r32r-j5jq-3w4m (CVE-2026-27802): bulk-access applied user and group
// assignments to every collection id of the body without checking that the
// caller may manage each one, so a Manager could give themself access to
// collections they were not assigned to.
func TestAdvisoryBulkAccessNeedsManageOfEveryCollection(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	mgr := e.NewUser("mgr@example.com")
	o := e.newOrg(owner)
	mid := e.add(owner, o, mgr, model.MembershipManager, nil)
	own := e.newCollection(owner, o, []map[string]any{{"id": mid}})
	readOnly := e.newCollection(owner, o, []map[string]any{{"id": mid, "readOnly": true}})
	foreign := e.newCollection(owner, o, nil)

	assigned := func(col string) bool {
		_, ok := view(t, mgr).collections[col]
		return ok
	}
	self := []map[string]any{{"id": mid, "readOnly": false, "hidePasswords": false, "manage": true}}
	for name, cols := range map[string][]string{
		"unassigned collection":     {foreign},
		"read-only assignment":      {readOnly},
		"managed and unassigned":    {own, foreign},
		"unassigned listed first":   {foreign, own},
		"read-only among assigned":  {own, readOnly},
		"unassigned among assigned": {own, readOnly, foreign},
	} {
		if st := status(mgr, "POST", o.path("/collections/bulk-access"), map[string]any{"collectionIds": cols,
			"users": self, "groups": []any{}}); st/100 == 2 {
			t.Errorf("%s: bulk-access answered %d", name, st)
		}
	}
	if assigned(foreign) {
		t.Fatal("the manager gave themself access to an unassigned collection")
	}
	var d map[string]any
	owner.MustGetJSON(o.path("/collections/"+readOnly+"/details"), &d)
	for _, u := range d["users"].([]any) {
		if x := u.(map[string]any); x["id"] == mid && (x["readOnly"] != true || x["manage"] == true) {
			t.Fatalf("the read-only assignment was upgraded: %v", x)
		}
	}
}

// GHSA-jjxg-p3v6-52ww (CVE-2026-33420) and GHSA-rqf8-2568-r7mc: a Manager
// without access to all collections and without assignments could list every
// collection with its user and group mappings (/collections/details) and the
// whole member and group matrix (/users?includeCollections&includeGroups,
// /groups/details).
func TestAdvisoryUnassignedManagerSeesNoOrgStructure(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	mgr := e.NewUser("mgr@example.com")
	user := e.NewUser("user@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, mgr, model.MembershipManager, nil)
	uid := e.add(owner, o, user, model.MembershipUser, nil)
	col := e.newCollection(owner, o, []map[string]any{{"id": uid}})
	var g map[string]any
	owner.MustPostJSON(o.path("/groups"), map[string]any{"name": "secret-group",
		"collections": []any{map[string]any{"id": col}}, "users": []string{uid}}, &g)
	if m := e.membership(o, mgr.Email); m.AccessAll || m.Type != model.MembershipManager {
		t.Fatalf("setup: %+v", m)
	}

	secrets := []string{col, uid, g["id"].(string), user.Email}
	for _, p := range []string{
		"/collections",
		"/collections/details",
		"/users?includeCollections=true&includeGroups=true",
		"/users",
		"/groups/details",
	} {
		st, body := getBody(mgr, o.path(p))
		for _, s := range secrets {
			if strings.Contains(body, s) {
				t.Errorf("GET %s (%d) leaks %q: %s", p, st, s, body)
			}
		}
	}
	// The matrix endpoints refuse outright.
	for _, p := range []string{"/users?includeCollections=true&includeGroups=true", "/groups/details"} {
		if st, _ := getBody(mgr, o.path(p)); st/100 == 2 {
			t.Errorf("GET %s: %d", p, st)
		}
	}
}

// GHSA-937x-3j8m-7w7p (CVE-2026-43913): the purge of an organization vault
// only checked the Owner type, not the membership status, so an invitee who
// had accepted an Owner invitation but was not confirmed yet could delete
// every item. Every destructive or secret-revealing owner route must refuse
// an accepted-only Owner.
func TestAdvisoryAcceptedOwnerCannotActAsOwner(t *testing.T) {
	e := newEnv(t, withMail)
	owner := e.NewUser("owner@example.com")
	invitee := e.NewUser("invitee@example.com")
	o := e.newOrg(owner)
	col := e.newCollection(owner, o, nil)
	e.exec(`INSERT INTO users_collections (user_uuid, collection_uuid, manage) VALUES (?, ?, 1)`, owner.UserID, col)
	item := e.orgItem(owner, o, col)
	e.inviteAccepted(owner, o, invitee, model.MembershipOwner)

	pw := map[string]any{"masterPasswordHash": invitee.PasswordHash()}
	reqs := []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/ciphers/purge?organizationId=" + o.ID, pw},
		{"DELETE", o.path(""), pw},
		{"POST", o.path("/delete"), pw},
		{"POST", o.path("/api-key"), pw},
		{"POST", o.path("/rotate-api-key"), pw},
		{"GET", o.path("/export"), nil},
		{"GET", "/api/organizations/" + o.ID + "/export", nil},
		{"GET", "/api/ciphers/organization-details?organizationId=" + o.ID, nil},
		{"POST", "/api/ciphers/import-organization?organizationId=" + o.ID, map[string]any{
			"ciphers":     []any{map[string]any{"type": 2, "name": o.Key.EncryptString("n"), "secureNote": map[string]any{"type": 0}}},
			"collections": []any{map[string]any{"name": o.Key.EncryptString("c")}}, "collectionRelationships": []any{map[string]any{"key": 0, "value": 0}}}},
		{"DELETE", o.path("/collections/" + col), nil},
		{"POST", o.path("/collections/delete"), map[string]any{"ids": []string{col}}},
		{"POST", o.path("/collections"), map[string]any{"name": o.Key.EncryptString("x"), "users": []any{}, "groups": []any{}}},
		{"POST", o.path("/users/invite"), map[string]any{"emails": []string{"new@example.com"}, "type": 2, "collections": []any{}}},
		{"PUT", o.path("/policies/1"), map[string]any{"enabled": true}},
		{"GET", o.path("/policies"), nil},
		{"GET", o.path("/users"), nil},
		{"GET", o.path("/events" + evRange), nil},
		{"GET", o.path("/private-key"), nil},
		{"PUT", "/api/ciphers/" + item + "/delete", nil},
		{"DELETE", "/api/ciphers/" + item + "/admin", nil},
		{"PUT", "/api/ciphers/" + item + "/collections-admin", map[string]any{"collectionIds": []string{col}}},
	}
	for _, r := range reqs {
		if st := status(invitee, r.method, r.path, r.body); st/100 == 2 {
			t.Errorf("accepted Owner: %s %s answered %d", r.method, r.path, st)
		}
	}
	if _, err := e.Deps.Store.GetOrganization(t.Context(), o.ID); err != nil {
		t.Fatal("organization was deleted")
	}
	if st := status(owner, "GET", "/api/ciphers/"+item, nil); st != http.StatusOK {
		t.Fatalf("item was purged or deleted: %d", st)
	}
	if _, err := e.Deps.Store.GetCollection(t.Context(), col, o.ID); err != nil {
		t.Fatal("collection was deleted")
	}
	if _, err := e.Deps.Store.GetUserByEmail(t.Context(), "new@example.com"); err == nil {
		t.Fatal("the accepted Owner invited a member")
	}
}

// GHSA-569v-845w-g82p (CVE-2026-43912) and GHSA-xwf8-pjh7-h589: group and
// member requests stored membership, collection and group ids of another
// organization. An access-all group of org A holding the attacker's org B
// membership then granted the attacker org B's items. Every such request must
// be refused and must grant nothing.
func TestAdvisoryCrossOrgIDsInGroupsAndMemberEdits(t *testing.T) {
	e := newEnv(t)
	alice := e.NewUser("alice@example.com") // owner of A, plain user of B
	bob := e.NewUser("bob@example.com")     // owner of B
	a, b := e.newOrg(alice), e.newOrg(bob)
	aliceInB := e.add(bob, b, alice, model.MembershipUser, nil)
	colB := e.newCollection(bob, b, nil)
	e.exec(`INSERT INTO users_collections (user_uuid, collection_uuid, manage) VALUES (?, ?, 1)`, bob.UserID, colB)
	itemB := e.orgItem(bob, b, colB)
	var gB map[string]any
	bob.MustPostJSON(b.path("/groups"), map[string]any{"name": "gb", "accessAll": true, "collections": []any{}, "users": []any{}}, &gB)
	aliceInA := e.memberID(a, alice.Email)
	colA := e.newCollection(alice, a, nil)

	noAccess := func(step string) {
		t.Helper()
		if st := status(alice, "GET", "/api/ciphers/"+itemB, nil); st == http.StatusOK {
			t.Fatalf("%s: alice reads org B's item", step)
		}
		if _, ok := view(t, alice).ciphers[itemB]; ok {
			t.Fatalf("%s: org B's item is in alice's sync", step)
		}
		var n int
		e.Deps.Store.DB().QueryRow(`SELECT COUNT(*) FROM groups_users gu JOIN groups g ON g.uuid=gu.groups_uuid
			WHERE g.organizations_uuid=? AND gu.users_organizations_uuid=?`, a.ID, aliceInB).Scan(&n)
		if n != 0 {
			t.Fatalf("%s: a group of org A holds alice's org B membership", step)
		}
		e.Deps.Store.DB().QueryRow(`SELECT COUNT(*) FROM collections_groups cg JOIN collections c ON c.uuid=cg.collections_uuid
			WHERE c.org_uuid=? AND cg.groups_uuid IN (SELECT uuid FROM groups WHERE organizations_uuid=?)`, b.ID, a.ID).Scan(&n)
		if n != 0 {
			t.Fatalf("%s: a group of org A holds a collection of org B", step)
		}
	}

	var gA map[string]any
	alice.MustPostJSON(a.path("/groups"), map[string]any{"name": "ga", "accessAll": true, "collections": []any{}, "users": []string{aliceInA}}, &gA)
	gid := gA["id"].(string)
	reqs := []struct {
		name, method, path string
		body               any
	}{
		{"create group with a member of org B", "POST", "/groups", map[string]any{"name": "g", "accessAll": true, "collections": []any{}, "users": []string{aliceInB}}},
		{"create group with a collection of org B", "POST", "/groups", map[string]any{"name": "g", "collections": []any{map[string]any{"id": colB, "readOnly": false}}, "users": []any{}}},
		{"update group with a member of org B", "PUT", "/groups/" + gid, map[string]any{"name": "ga", "accessAll": true, "collections": []any{}, "users": []string{aliceInA, aliceInB}}},
		{"update group with a collection of org B", "PUT", "/groups/" + gid, map[string]any{"name": "ga", "accessAll": true, "collections": []any{map[string]any{"id": colB}}, "users": []string{aliceInA}}},
		{"edit own membership with a group of org B", "PUT", "/users/" + aliceInA, map[string]any{"type": 0, "collections": []any{}, "groups": []string{gB["id"].(string)}}},
		{"edit own membership with a collection of org B", "PUT", "/users/" + aliceInA, map[string]any{"type": 0, "collections": []any{map[string]any{"id": colB}}, "groups": []any{}}},
		{"invite with a group of org B", "POST", "/users/invite", map[string]any{"emails": []string{"x@example.com"}, "type": 2, "collections": []any{}, "groups": []string{gB["id"].(string)}}},
		{"collection with a member of org B", "PUT", "/collections/" + colA, map[string]any{"name": a.Key.EncryptString("c"), "users": []any{map[string]any{"id": aliceInB}}, "groups": []any{}}},
		{"collection with a group of org B", "PUT", "/collections/" + colA, map[string]any{"name": a.Key.EncryptString("c"), "users": []any{}, "groups": []any{map[string]any{"id": gB["id"]}}}},
	}
	for _, r := range reqs {
		if st := status(alice, r.method, a.path(r.path), r.body); st != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", r.name, st)
		}
		noAccess(r.name)
	}
}

// GHSA-69q9-v8p6-xvx3 (CVE-2026-95814) is covered in the vault package; this
// is the orgs side: a revoked or accepted-only member keeps no admin console
// access to collections or their details.
//
// GHSA-64mc-4p6f-r7x9: the events of a cipher were readable by an Admin or
// Owner whose membership was revoked or not yet confirmed.
func TestAdvisoryUnconfirmedAdminCannotReadEvents(t *testing.T) {
	e := newEnv(t, withMail)
	owner := e.NewUser("owner@example.com")
	admin := e.NewUser("admin@example.com")
	revoked := e.NewUser("revoked@example.com")
	pending := e.NewUser("pending@example.com")
	o := e.newOrg(owner)
	col := e.newCollection(owner, o, nil)
	e.exec(`INSERT INTO users_collections (user_uuid, collection_uuid, manage) VALUES (?, ?, 1)`, owner.UserID, col)
	item := e.orgItem(owner, o, col)
	e.add(owner, o, admin, model.MembershipAdmin, nil)
	revID := e.add(owner, o, revoked, model.MembershipAdmin, nil)
	e.inviteAccepted(owner, o, pending, model.MembershipAdmin)

	// An event about the item exists, and a confirmed admin reads it.
	now := testutil.Epoch.Format("2006-01-02T15:04:05.000Z")
	if st := status(owner, "POST", "/events/collect", []any{map[string]any{"type": 1107, "date": now, "cipherId": item}}); st/100 != 2 {
		t.Fatalf("collect: %d", st)
	}
	events := func(c *testutil.Client) int {
		var out struct{ Data []any }
		if st := c.GetJSON("/api/ciphers/"+item+"/events"+evRange, &out); st/100 != 2 {
			return -st
		}
		return len(out.Data)
	}
	if n := events(admin); n < 1 {
		t.Fatalf("a confirmed admin sees %d cipher events", n)
	}
	if st := status(owner, "PUT", o.path("/users/"+revID+"/revoke"), nil); st != http.StatusOK {
		t.Fatalf("revoke: %d", st)
	}
	for name, c := range map[string]*testutil.Client{"revoked admin": revoked, "accepted-only admin": pending} {
		if n := events(c); n > 0 {
			t.Errorf("%s reads %d cipher events", name, n)
		}
		for _, p := range []string{"/events" + evRange, "/users/" + revID + "/events" + evRange} {
			if st := status(c, "GET", o.path(p), nil); st/100 == 2 {
				t.Errorf("%s: GET %s answered %d", name, p, st)
			}
		}
	}
}

// Vaultwarden 46ae59ea/895ec2b1 (event log forgery): POST /events/collect
// stored events for organizations and ciphers the caller cannot reach and for
// server-only event types, falsifying the audit log of the organization.
func TestAdvisoryCollectCannotForgeEvents(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	member := e.NewUser("member@example.com")
	stranger := e.NewUser("stranger@example.com")
	o := e.newOrg(owner)
	col := e.newCollection(owner, o, nil)
	e.exec(`INSERT INTO users_collections (user_uuid, collection_uuid, manage) VALUES (?, ?, 1)`, owner.UserID, col)
	item := e.orgItem(owner, o, col)
	e.add(owner, o, member, model.MembershipUser, nil) // no collection: cannot see the item

	count := func() (org, cipher int) {
		var out struct{ Data []any }
		owner.MustGetJSON(o.path("/events"+evRange), &out)
		org = len(out.Data)
		out.Data = nil
		owner.MustGetJSON("/api/ciphers/"+item+"/events"+evRange, &out)
		return org, len(out.Data)
	}
	beforeOrg, beforeCipher := count()
	now := testutil.Epoch.Format("2006-01-02T15:04:05.000Z")
	var forged []any
	for _, typ := range []int{1000, 1100, 1105, 1107, 1114, 1500, 1501, 1600, 1601, 1602, 1700, 2000, 99999} {
		forged = append(forged,
			map[string]any{"type": typ, "date": now, "organizationId": o.ID},
			map[string]any{"type": typ, "date": now, "cipherId": item},
			map[string]any{"type": typ, "date": now, "cipherId": item, "organizationId": o.ID})
	}
	for _, c := range []*testutil.Client{stranger, member} {
		if st := status(c, "POST", "/events/collect", forged); st/100 != 2 {
			t.Fatalf("collect by %s: %d", c.Email, st)
		}
	}
	// Only the member's own genuine export events (1600/1602) may appear.
	var evs struct{ Data []map[string]any }
	owner.MustGetJSON(o.path("/events"+evRange), &evs)
	if len(evs.Data) <= beforeOrg {
		t.Fatal("no genuine export event stored: the test cannot tell forgery from nothing")
	}
	for _, ev := range evs.Data {
		if ev["actingUserId"] == stranger.UserID {
			t.Errorf("event of a stranger stored: %v", ev)
		}
		if ev["actingUserId"] == member.UserID && ev["type"] != float64(1600) && ev["type"] != float64(1602) {
			t.Errorf("forged event type stored: %v", ev)
		}
	}
	if _, cipher := count(); cipher != beforeCipher {
		t.Errorf("cipher events %d -> %d: forged events were stored", beforeCipher, cipher)
	}
}

// failingInvites is a mailer that cannot deliver org invitations to one
// address.
type failingInvites struct {
	*app.RecordingMailer
	bad string
}

func (f failingInvites) SendOrgInvite(ctx context.Context, inv app.OrgInvite) error {
	if strings.EqualFold(inv.To, f.bad) {
		return errors.New("smtp down")
	}
	return f.RecordingMailer.SendOrgInvite(ctx, inv)
}

// GHSA-v576-3wvq-xh3c: the rollback of a failed invitation mail deleted the
// account of the address even when the account existed before the request
// (the "user was created" flag was not reset per address), destroying a
// victim's whole vault. Invite [new address, existing user] with the mail to
// the second failing.
func TestAdvisoryFailedInviteMailKeepsExistingAccount(t *testing.T) {
	e := newEnv(t, withMail)
	owner := e.NewUser("owner@example.com")
	victim := e.NewUser("victim@example.com")
	e.Deps.Mailer = failingInvites{RecordingMailer: e.Mailer, bad: victim.Email}
	o := e.newOrg(owner)
	cipher := victim.UserKey.EncryptString("x")
	_ = cipher
	var created map[string]any
	victim.MustPostJSON("/api/folders", map[string]any{"name": victim.UserKey.EncryptString("keep")}, &created)

	st := status(owner, "POST", o.path("/users/invite"), map[string]any{"emails": []string{"fresh@example.com", victim.Email},
		"type": 2, "collections": []any{}, "groups": []any{}})
	if st/100 == 2 {
		t.Fatalf("invite answered %d although the mail to the second address failed", st)
	}
	if _, err := e.Deps.Store.GetUserByEmail(t.Context(), victim.Email); err != nil {
		t.Fatalf("the existing account was deleted: %v", err)
	}
	if st := victim.GetJSON("/api/folders/"+created["id"].(string), nil); st != http.StatusOK {
		t.Fatalf("the existing account lost its data: %d", st)
	}
	if _, err := e.Deps.Store.GetMembershipByUser(t.Context(), victim.UserID, o.ID); err == nil {
		t.Fatal("the failed invitation left a membership behind")
	}
	// The placeholder created for the first address stays: its mail went out.
	if _, err := e.Deps.Store.GetUserByEmail(t.Context(), "fresh@example.com"); err != nil {
		t.Fatalf("the invited new address was rolled back: %v", err)
	}
}

// GHSA-hxqh-ff5p-wfr3 (CVE-2026-47159): POST /organizations/domain/sso/verified
// answered with the organization identifier claimed for an email's domain, to
// anyone, which enumerated tenants and memberships. Wardend has no SSO, so
// the answer must be the same for every email.
func TestAdvisorySSOVerifiedRevealsNothing(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	other := e.NewUser("other@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, other, model.MembershipUser, nil)
	var answers []string
	for _, email := range []string{owner.Email, other.Email, "unknown@example.com", ""} {
		for _, c := range []*testutil.Client{owner, other} {
			resp := c.Do("POST", "/api/organizations/domain/sso/verified", map[string]any{"email": email})
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode/100 != 2 {
				t.Fatalf("status %d", resp.StatusCode)
			}
			answers = append(answers, string(b))
			if strings.Contains(string(b), o.ID) {
				t.Fatalf("the answer names the organization: %s", b)
			}
		}
	}
	for _, a := range answers {
		if a != answers[0] {
			t.Fatalf("answers differ by email: %q vs %q", a, answers[0])
		}
	}
	if st := status(e.NewClient("anon@example.com"), "POST", "/api/organizations/domain/sso/verified", map[string]any{"email": owner.Email}); st != http.StatusUnauthorized {
		t.Fatalf("unauthenticated: %d", st)
	}
}
