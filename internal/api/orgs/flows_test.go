package orgs_test

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

func TestInviteAcceptConfirmWithMail(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	bob := e.NewUser("bob@example.com")
	eve := e.NewUser("eve@example.com")
	e.Config.SMTP.Host, e.Config.SMTP.From = "smtp.invalid", "w@example.com" // mail on from here
	o := e.newOrg(owner)

	if st := status(owner, "POST", o.path("/users/invite"), map[string]any{"emails": []string{bob.Email}, "type": 2}); st != 200 {
		t.Fatalf("invite: %d", st)
	}
	id := e.memberID(o, bob.Email)
	mail, ok := e.Mailer.Last("OrgInvite", bob.Email)
	if !ok {
		t.Fatal("no invite mail")
	}
	tok := mail.Args["token"]
	if inv, _ := mail.Args["invite"].(app.OrgInvite); !inv.ExistingUser || inv.OrgID != o.ID || inv.MemberID != id {
		t.Errorf("invite mail for an existing account: %+v", inv)
	}
	if st := status(owner, "POST", o.path("/users/invite"), map[string]any{"emails": []string{"newbie@example.com"}, "type": 2}); st != 200 {
		t.Fatalf("invite new: %d", st)
	}
	if m, ok := e.Mailer.Last("OrgInvite", "newbie@example.com"); !ok || m.Args["invite"].(app.OrgInvite).ExistingUser {
		t.Errorf("invite mail for a new address: %v %+v", ok, m.Args)
	}
	if m := e.membership(o, bob.Email); m.Status != model.MembershipInvited {
		t.Fatalf("status %d", m.Status)
	}
	// An invited member is not confirmed: no admin access, not in the profile.
	if st := status(bob, "GET", o.path("/users"), nil); st != 403 {
		t.Errorf("invited member listing users: %d", st)
	}
	// The token is bound to bob and this membership.
	if st := status(eve, "POST", o.path("/users/"+id+"/accept"), map[string]any{"token": tok}); st != 400 {
		t.Errorf("accept by another user: %d", st)
	}
	other := e.newOrg(eve)
	if st := status(bob, "POST", other.path("/users/"+id+"/accept"), map[string]any{"token": tok}); st != 400 {
		t.Errorf("accept with another org in the path: %d", st)
	}
	if st := status(bob, "POST", o.path("/users/"+id+"/accept"), map[string]any{"token": "garbage"}); st != 400 {
		t.Errorf("accept with a bad token: %d", st)
	}
	// Policies by token: only for the org the token is for.
	q := "/policies/token?token=" + url.QueryEscape(tok.(string))
	if st := status(eve, "GET", o.path(q), nil); st != 200 {
		t.Errorf("policies by token: %d", st)
	}
	if st := status(eve, "GET", other.path(q), nil); st != 400 {
		t.Errorf("policies by token, other org: %d", st)
	}
	if st := status(bob, "POST", o.path("/users/"+id+"/accept"), map[string]any{"token": tok}); st != 200 {
		t.Fatalf("accept: %d", st)
	}
	if _, ok := e.Mailer.Last("OrgInviteAccepted", owner.Email); !ok {
		t.Error("no accepted mail to the inviter")
	}
	if st := status(bob, "POST", o.path("/users/"+id+"/accept"), map[string]any{"token": tok}); st != 400 {
		t.Errorf("accepting twice: %d", st)
	}
	e.confirm(owner, o, bob, id)
	if _, ok := e.Mailer.Last("OrgInviteConfirmed", bob.Email); !ok {
		t.Error("no confirmed mail")
	}
	var prof map[string]any
	bob.MustGetJSON("/api/accounts/profile", &prof)
	orgs := prof["organizations"].([]any)
	if len(orgs) != 1 {
		t.Fatalf("profile orgs: %v", orgs)
	}
	po := orgs[0].(map[string]any)
	if po["id"] != o.ID || po["status"] != float64(2) || po["type"] != float64(2) || po["key"] == "" || po["object"] != "profileOrganization" {
		t.Errorf("profile org: %v", po)
	}
	// Confirming twice fails; the confirm pushes an org key sync.
	key, _ := testutil.RSAEncrypt(bob.PublicKey, o.Key.Bytes())
	if st := status(owner, "POST", o.path("/users/"+id+"/confirm"), map[string]any{"key": key}); st != 400 {
		t.Errorf("confirming twice: %d", st)
	}
}

func TestInviteNewUserWithoutMail(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.SignupsAllowed = false })
	srvOwner := e.NewClient("owner@example.com")
	// Signups are closed; open them just for the owner.
	e.Config.SignupsAllowed = true
	srvOwner.MustRegister()
	srvOwner.MustLogin()
	e.Config.SignupsAllowed = false
	o := e.newOrg(srvOwner)

	if st := status(srvOwner, "POST", o.path("/users/invite"), map[string]any{"emails": []string{"New@Example.com"}, "type": 2}); st != 200 {
		t.Fatalf("invite: %d", st)
	}
	if m := e.membership(o, "new@example.com"); m.Status != model.MembershipInvited {
		t.Fatalf("status %d", m.Status)
	}
	// The invitation lets the new user register although signups are closed;
	// registration accepts the membership.
	nu := e.NewClient("new@example.com")
	nu.MustRegister()
	nu.MustLogin()
	m := e.membership(o, "new@example.com")
	if m.Status != model.MembershipAccepted {
		t.Fatalf("status after registration: %d", m.Status)
	}
	e.confirm(srvOwner, o, nu, m.ID)
	// Inviting an existing member again fails.
	if st := status(srvOwner, "POST", o.path("/users/invite"), map[string]any{"emails": []string{"new@example.com"}, "type": 2}); st != 400 {
		t.Errorf("duplicate invite: %d", st)
	}
}

func TestTwoFactorPolicyRevokes(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	with := e.NewUser("with@example.com")
	without := e.NewUser("without@example.com")
	admin := e.NewUser("admin@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, with, model.MembershipUser, nil)
	e.add(owner, o, without, model.MembershipUser, nil)
	e.add(owner, o, admin, model.MembershipAdmin, nil)
	e.enable2FA(with.UserID)
	if st := status(owner, "PUT", o.path("/policies/0"), map[string]any{"enabled": true, "data": nil}); st != 200 {
		t.Fatalf("enable policy: %d", st)
	}
	if m := e.membership(o, without.Email); m.Status != model.MembershipRevoked {
		t.Errorf("non-compliant member status %d", m.Status)
	}
	if m := e.membership(o, with.Email); m.Status != model.MembershipConfirmed {
		t.Errorf("compliant member status %d", m.Status)
	}
	if m := e.membership(o, admin.Email); m.Status != model.MembershipConfirmed {
		t.Errorf("admin status %d", m.Status)
	}
	// Restoring is refused until the member has 2FA; then the old status comes back.
	id := e.memberID(o, without.Email)
	if st := status(owner, "PUT", o.path("/users/"+id+"/restore"), nil); st != 400 {
		t.Errorf("restore without 2FA: %d", st)
	}
	e.enable2FA(without.UserID)
	if st := status(owner, "PUT", o.path("/users/"+id+"/restore"), nil); st != 200 {
		t.Fatalf("restore: %d", st)
	}
	if m := e.membership(o, without.Email); m.Status != model.MembershipConfirmed {
		t.Errorf("restored status %d", m.Status)
	}
	// Revoked members don't pass guards.
	if st := status(owner, "PUT", o.path("/users/"+id+"/revoke"), nil); st != 200 {
		t.Fatal("revoke")
	}
	if st := status(without, "GET", o.path("/policies/master-password"), nil); st != 403 {
		t.Errorf("revoked member: %d", st)
	}
	var cols map[string]any
	without.MustGetJSON("/api/collections", &cols)
	if len(cols["data"].([]any)) != 0 {
		t.Errorf("revoked member sees collections: %v", cols)
	}
}

func TestSingleOrgPolicy(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	other := e.NewUser("other@example.com")
	u := e.NewUser("u@example.com")
	o, o2 := e.newOrg(owner), e.newOrg(other)
	e.add(owner, o, u, model.MembershipUser, nil)
	e.add(other, o2, u, model.MembershipUser, nil)
	if st := status(owner, "PUT", o.path("/policies/3"), map[string]any{"enabled": true}); st != 200 {
		t.Fatalf("enable: %d", st)
	}
	if m := e.membership(o, u.Email); m.Status != model.MembershipRevoked {
		t.Errorf("member of two orgs not revoked: %d", m.Status)
	}
	// A member under the policy can't create or join another organization.
	v := e.NewUser("v@example.com")
	e.add(owner, o, v, model.MembershipUser, nil)
	if st := status(v, "POST", "/api/organizations", map[string]any{"name": "x", "billingEmail": v.Email,
		"collectionName": o.Key.EncryptString("c"), "key": testutil.EncRSA}); st != 400 {
		t.Errorf("create org under single-org policy: %d", st)
	}
	if st := status(other, "POST", o2.path("/users/invite"), map[string]any{"emails": []string{v.Email}, "type": 2}); st != 400 {
		t.Errorf("joining another org under single-org policy: %d", st)
	}
}

func TestMasterPasswordPolicy(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	u := e.NewUser("u@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, u, model.MembershipUser, nil)
	for _, bad := range []any{map[string]any{"minLength": 5}, map[string]any{"minComplexity": 9}, "str", []int{1}} {
		if st := status(owner, "PUT", o.path("/policies/1"), map[string]any{"enabled": true, "data": bad}); st != 400 {
			t.Errorf("data %v: %d", bad, st)
		}
	}
	// The newer shape with a nested policy.
	if st := status(owner, "PUT", o.path("/policies/1/vnext"), map[string]any{"policy": map[string]any{"enabled": true,
		"data": map[string]any{"minLength": 14, "requireUpper": true}}}); st != 200 {
		t.Fatalf("put: %d", st)
	}
	var p map[string]any
	u.MustGetJSON(o.path("/policies/master-password"), &p)
	if p["enabled"] != true {
		t.Errorf("policy: %v", p)
	}
	mp, err := e.Deps.Hooks.Policies().MasterPasswordPolicy(t.Context(), u.UserID)
	if err != nil || mp["minLength"] == nil || *mp["minLength"].(*int) != 14 || mp["requireUpper"] != true {
		t.Errorf("merged policy: %v %v", mp, err)
	}
	var sync map[string]any
	u.MustGetJSON("/api/sync", &sync)
	if ps, _ := sync["policies"].([]any); len(ps) != 1 {
		t.Errorf("sync policies: %v", sync["policies"])
	}
	if st := status(owner, "PUT", o.path("/policies/99"), map[string]any{"enabled": true}); st != 400 {
		t.Errorf("unknown policy type: %d", st)
	}
}

func TestEvents(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	u := e.NewUser("u@example.com")
	o := e.newOrg(owner)
	id := e.add(owner, o, u, model.MembershipUser, nil)
	var evs map[string]any
	owner.MustGetJSON(o.path("/events"+evRange), &evs)
	types := map[float64]bool{}
	for _, ev := range evs["data"].([]any) {
		types[ev.(map[string]any)["type"].(float64)] = true
	}
	if !types[1500] || !types[1501] {
		t.Errorf("events: %v", evs)
	}
	owner.MustGetJSON(o.path("/users/"+id+"/events"+evRange), &evs)
	if len(evs["data"].([]any)) == 0 {
		t.Error("no member events")
	}
	if st := status(owner, "GET", o.path("/events?start=bad&end=bad"), nil); st != 400 {
		t.Errorf("bad dates: %d", st)
	}
	// A client export event for an org the user is not in is dropped.
	stranger := e.NewUser("s@example.com")
	now := testutil.Epoch.Format("2006-01-02T15:04:05.000Z")
	if st := status(stranger, "POST", "/events/collect", []any{map[string]any{"type": 1602, "date": now, "organizationId": o.ID}}); st != 200 && st != 204 {
		t.Fatalf("collect: %d", st)
	}
	if st := status(u, "POST", "/events/collect", []any{map[string]any{"type": 1602, "date": now, "organizationId": o.ID}}); st != 200 && st != 204 {
		t.Fatalf("collect: %d", st)
	}
	owner.MustGetJSON(o.path("/events"+evRange), &evs)
	n := 0
	for _, ev := range evs["data"].([]any) {
		m := ev.(map[string]any)
		if m["type"] == float64(1602) {
			n++
			if m["actingUserId"] != u.UserID {
				t.Errorf("export event by %v", m["actingUserId"])
			}
		}
	}
	if n != 1 {
		t.Errorf("export events: %d", n)
	}
	// Cipher events of unknown ciphers are empty, not an error.
	var ce map[string]any
	u.MustGetJSON("/api/ciphers/00000000-0000-4000-8000-000000000000/events"+evRange, &ce)
	if len(ce["data"].([]any)) != 0 {
		t.Errorf("cipher events: %v", ce)
	}
}

func TestPublicImport(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	o := e.newOrg(owner)
	var k map[string]any
	if st := owner.PostJSON(o.path("/api-key"), map[string]any{"masterPasswordHash": "wrong"}, &k); st != 400 {
		t.Errorf("api key with a wrong password: %d", st)
	}
	owner.MustPostJSON(o.path("/api-key"), map[string]any{"masterPasswordHash": owner.PasswordHash()}, &k)
	login := func(secret string) (int, string) {
		st, out := owner.Token(url.Values{"grant_type": {"client_credentials"}, "client_id": {"organization." + o.ID},
			"client_secret": {secret}, "scope": {"api.organization"}})
		tok, _ := out["access_token"].(string)
		return st, tok
	}
	st, tok := login(k["apiKey"].(string))
	if st != 200 || tok == "" {
		t.Fatalf("org api login: %d", st)
	}
	imp := func(token string, body any) int {
		c := e.NewClient("anon@example.com")
		c.AccessToken = token
		return status(c, "POST", "/api/public/organization/import", body)
	}
	body := map[string]any{
		"members": []any{
			map[string]any{"email": "dir1@example.com", "externalId": "d1"},
			map[string]any{"email": "dir2@example.com", "externalId": "d2"},
		},
		"groups":            []any{map[string]any{"name": "Eng", "externalId": "g1", "memberExternalIds": []string{"d1"}}},
		"overwriteExisting": false,
	}
	if st := imp("", body); st != 401 {
		t.Errorf("import without a token: %d", st)
	}
	if st := imp(owner.AccessToken, body); st != 401 {
		t.Errorf("import with a user token: %d", st)
	}
	if st := imp(tok, body); st != 200 && st != 204 {
		t.Fatalf("import: %d", st)
	}
	if m := e.membership(o, "dir1@example.com"); m.Type != model.MembershipUser || m.ExternalID == nil || *m.ExternalID != "d1" {
		t.Errorf("imported member: %+v", m)
	}
	var gs map[string]any
	owner.MustGetJSON(o.path("/groups"), &gs)
	if d := gs["data"].([]any); len(d) != 1 {
		t.Fatalf("groups: %v", d)
	} else {
		var users []string
		owner.MustGetJSON(o.path("/groups/"+d[0].(map[string]any)["id"].(string)+"/users"), &users)
		if len(users) != 1 || users[0] != e.memberID(o, "dir1@example.com") {
			t.Errorf("group members: %v", users)
		}
	}
	// A second sync updates the same group.
	if st := imp(tok, body); st != 200 && st != 204 {
		t.Fatalf("import again: %d", st)
	}
	owner.MustGetJSON(o.path("/groups"), &gs)
	if d := gs["data"].([]any); len(d) != 1 {
		t.Errorf("groups after second import: %d", len(d))
	}
	// Deleted members are revoked; owners never.
	body["members"] = []any{map[string]any{"email": "dir1@example.com", "externalId": "d1", "deleted": true},
		map[string]any{"email": owner.Email, "externalId": "o", "deleted": true}}
	body["overwriteExisting"] = true
	if st := imp(tok, body); st != 200 && st != 204 {
		t.Fatalf("import 2: %d", st)
	}
	if m := e.membership(o, "dir1@example.com"); m.Status != model.MembershipRevoked {
		t.Errorf("deleted member status %d", m.Status)
	}
	if m := e.membership(o, owner.Email); m.Status != model.MembershipConfirmed {
		t.Errorf("owner status %d", m.Status)
	}
	if _, err := e.Deps.Store.GetMembershipByEmail(t.Context(), "dir2@example.com", o.ID); err == nil {
		t.Error("overwriteExisting kept a member missing from the import")
	}
	// Rotating the key ends old tokens.
	owner.MustPostJSON(o.path("/rotate-api-key"), map[string]any{"masterPasswordHash": owner.PasswordHash()}, &k)
	if st := imp(tok, body); st != 401 {
		t.Errorf("import with a token of the old key: %d", st)
	}
	// Another org's token is not this org's.
	other := e.NewUser("other@example.com")
	o2 := e.newOrg(other)
	other.MustPostJSON(o2.path("/api-key"), map[string]any{"masterPasswordHash": other.PasswordHash()}, &k)
	if st, _ := login(k["apiKey"].(string)); st == 200 {
		t.Error("org B's key logs in as org A")
	}
}

func TestAdminResetPassword(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	u := e.NewUser("u@example.com")
	admin := e.NewUser("admin@example.com")
	o := e.newOrg(owner)
	id := e.add(owner, o, u, model.MembershipUser, nil)
	ownerID := e.memberID(o, owner.Email)
	e.add(owner, o, admin, model.MembershipAdmin, nil)
	// Not without mail.
	if st := status(u, "PUT", o.path("/users/"+u.UserID+"/reset-password-enrollment"), map[string]any{"resetPasswordKey": testutil.EncRSA,
		"masterPasswordHash": u.PasswordHash()}); st != 400 {
		t.Errorf("enrolment without mail: %d", st)
	}
	e.Config.SMTP.Host, e.Config.SMTP.From = "smtp.invalid", "w@example.com"
	if st := status(owner, "PUT", o.path("/policies/3"), map[string]any{"enabled": true}); st != 200 {
		t.Fatalf("single org policy: %d", st)
	}
	if st := status(owner, "PUT", o.path("/policies/8"), map[string]any{"enabled": true, "data": map[string]any{"autoEnrollEnabled": false}}); st != 200 {
		t.Fatalf("policy: %d", st)
	}
	enroll := func(c *testutil.Client, pw string) int {
		return status(c, "PUT", o.path("/users/"+c.UserID+"/reset-password-enrollment"), map[string]any{"resetPasswordKey": testutil.EncRSA, "masterPasswordHash": pw})
	}
	if st := enroll(u, "wrong"); st != 400 {
		t.Errorf("enrol with a wrong password: %d", st)
	}
	if st := status(u, "PUT", o.path("/users/"+owner.UserID+"/reset-password-enrollment"), map[string]any{"resetPasswordKey": testutil.EncRSA,
		"masterPasswordHash": u.PasswordHash()}); st != 400 {
		t.Errorf("enrol someone else: %d", st)
	}
	if st := enroll(u, u.PasswordHash()); st != 200 {
		t.Fatalf("enrol: %d", st)
	}
	if st := enroll(owner, owner.PasswordHash()); st != 200 {
		t.Fatalf("enrol owner: %d", st)
	}
	var det map[string]any
	admin.MustGetJSON(o.path("/users/"+id+"/reset-password-details"), &det)
	if det["resetPasswordKey"] != testutil.EncRSA {
		t.Errorf("details: %v", det)
	}
	// An admin can't recover an owner; a user can't recover anyone.
	reset := map[string]any{"newMasterPasswordHash": "new-hash", "key": testutil.EncSym}
	if st := status(admin, "PUT", o.path("/users/"+ownerID+"/reset-password"), reset); st != 400 {
		t.Errorf("admin recovering owner: %d", st)
	}
	if st := status(u, "PUT", o.path("/users/"+ownerID+"/reset-password"), reset); st != 403 {
		t.Errorf("user recovering owner: %d", st)
	}
	if st := status(admin, "PUT", o.path("/users/"+id+"/reset-password"), reset); st != 200 {
		t.Fatalf("reset: %d", st)
	}
	if _, ok := e.Mailer.Last("AdminResetPassword", u.Email); !ok {
		t.Error("no reset mail")
	}
	e.RequireLogoutPush(t, u.UserID, 0)
	// The old session is dead (security stamp rotated).
	if st := status(u, "GET", "/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Errorf("old token after reset: %d", st)
	}
}

func TestDeleteOrg(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	u := e.NewUser("u@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, u, model.MembershipUser, nil)
	if st := status(owner, "DELETE", o.path(""), map[string]any{"masterPasswordHash": "wrong"}); st != 400 {
		t.Errorf("delete with a wrong password: %d", st)
	}
	if st := status(u, "DELETE", o.path(""), map[string]any{"masterPasswordHash": u.PasswordHash()}); st != 403 {
		t.Errorf("delete by a user: %d", st)
	}
	if st := status(owner, "DELETE", o.path(""), map[string]any{"masterPasswordHash": owner.PasswordHash()}); st != 200 {
		t.Fatalf("delete: %d", st)
	}
	if _, err := e.Deps.Store.GetOrganization(t.Context(), o.ID); err == nil {
		t.Error("org still exists")
	}
	var prof map[string]any
	u.MustGetJSON("/api/accounts/profile", &prof)
	if len(prof["organizations"].([]any)) != 0 {
		t.Error("membership survived")
	}
}

// Removing the last 2FA provider revokes memberships in organizations that
// require two-step login (orgs implements app.Policies.EnforceTwoFactorPolicy
// for the twofactor module), and the user's 2FA event fans out to the
// organization's event log.
func TestDisabling2FARevokesUnderPolicy(t *testing.T) {
	e := newEnv(t, withMail)
	owner := e.NewUser("owner@example.com")
	u := e.NewUser("u@example.com")
	other := e.NewUser("other@example.com")
	o := e.newOrg(owner)
	e.enable2FA(u.UserID)
	e.add(owner, o, u, model.MembershipUser, nil)
	e.enable2FA(other.UserID) // not a member: unaffected
	if st := status(owner, "PUT", o.path("/policies/0"), map[string]any{"enabled": true}); st != 200 {
		t.Fatalf("enable 2FA policy: %d", st)
	}
	if m := e.membership(o, u.Email); m.Status != model.MembershipConfirmed {
		t.Fatalf("member with 2FA revoked by policy: %d", m.Status)
	}
	if st := status(other, "PUT", "/api/two-factor/disable", map[string]any{"masterPasswordHash": other.PasswordHash(), "type": 0}); st != 200 {
		t.Fatalf("other disable: %d", st)
	}
	if m := e.membership(o, u.Email); m.Status != model.MembershipConfirmed {
		t.Fatalf("another user's 2FA change revoked u: %d", m.Status)
	}
	if st := status(u, "PUT", "/api/two-factor/disable", map[string]any{"masterPasswordHash": u.PasswordHash(), "type": 0}); st != 200 {
		t.Fatalf("disable: %d", st)
	}
	if m := e.membership(o, u.Email); m.Status != model.MembershipRevoked {
		t.Fatalf("membership not revoked: %d", m.Status)
	}
	if _, ok := e.Mailer.Last("TwoFactorRemovedFromOrg", u.Email); !ok {
		t.Error("no removal mail")
	}
	var evs map[string]any
	owner.MustGetJSON(o.path("/events"+evRange), &evs)
	types := map[float64]bool{}
	for _, ev := range evs["data"].([]any) {
		types[ev.(map[string]any)["type"].(float64)] = true
	}
	if !types[1520] || !types[1003] {
		t.Errorf("org events: %v", types)
	}
}

// Without mail the directory import accepts existing accounts at once, so it
// runs the same join checks as the interactive invite: a member another
// organization's single-organization policy binds, or one without 2FA under
// this organization's two-step login policy, is added as Invited instead.
func TestPublicImportRunsJoinPolicies(t *testing.T) {
	e := newEnv(t)
	owner, other := e.NewUser("owner@example.com"), e.NewUser("other@example.com")
	bound, no2fa, free := e.NewUser("bound@example.com"), e.NewUser("no2fa@example.com"), e.NewUser("free@example.com")
	o, o2 := e.newOrg(owner), e.newOrg(other)
	if st := status(owner, "PUT", o.path("/policies/3"), map[string]any{"enabled": true}); st != http.StatusOK {
		t.Fatalf("enable single org: %d", st)
	}
	e.add(owner, o, bound, model.MembershipUser, nil)
	// The interactive invite is refused for the bound member.
	if st := status(other, "POST", o2.path("/users/invite"), map[string]any{"emails": []string{bound.Email}, "type": 2}); st != http.StatusBadRequest {
		t.Fatalf("interactive invite under single-org policy: %d", st)
	}
	e.enable2FA(other.UserID)
	if st := status(other, "PUT", o2.path("/policies/0"), map[string]any{"enabled": true}); st != http.StatusOK {
		t.Fatalf("enable two-step login policy: %d", st)
	}
	e.enable2FA(free.UserID)

	var k map[string]any
	other.MustPostJSON(o2.path("/api-key"), map[string]any{"masterPasswordHash": other.PasswordHash()}, &k)
	st, out := other.Token(url.Values{"grant_type": {"client_credentials"}, "client_id": {"organization." + o2.ID},
		"client_secret": {k["apiKey"].(string)}, "scope": {"api.organization"}})
	tok, _ := out["access_token"].(string)
	if st != http.StatusOK || tok == "" {
		t.Fatalf("org api login: %d", st)
	}
	c := e.NewClient("anon@example.com")
	c.AccessToken = tok
	if st := status(c, "POST", "/api/public/organization/import", map[string]any{"members": []any{
		map[string]any{"email": bound.Email, "externalId": "b"},
		map[string]any{"email": no2fa.Email, "externalId": "n"},
		map[string]any{"email": free.Email, "externalId": "f"},
	}, "groups": []any{}, "overwriteExisting": false}); st/100 != 2 {
		t.Fatalf("import: %d", st)
	}
	for _, tc := range []struct {
		email string
		want  int
	}{{bound.Email, model.MembershipInvited}, {no2fa.Email, model.MembershipInvited}, {free.Email, model.MembershipAccepted}} {
		m := e.membership(o2, tc.email)
		if m.Status != tc.want {
			t.Errorf("%s: status %d, want %d", tc.email, m.Status, tc.want)
		}
		if m.ExternalID == nil || *m.ExternalID == "" {
			t.Errorf("%s: external id not kept", tc.email)
		}
	}
	// Re-inviting runs the check again and still refuses.
	if st := status(other, "POST", o2.path("/users/"+e.memberID(o2, bound.Email)+"/reinvite"), nil); st != http.StatusBadRequest {
		t.Errorf("reinvite of the bound member: %d", st)
	}
}
