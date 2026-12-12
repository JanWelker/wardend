package orgs_test

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

func inviteBody(email string, typ int) map[string]any {
	return map[string]any{"emails": []string{email}, "type": typ, "collections": []any{}, "groups": []any{}}
}

func personalNote(c *testutil.Client) int {
	return status(c, "POST", "/api/ciphers", map[string]any{"type": 2, "name": c.UserKey.EncryptString("n"), "secureNote": map[string]any{"type": 0}})
}

func syncOrgs(t *testing.T, c *testutil.Client) []any {
	t.Helper()
	var sync map[string]any
	c.MustGetJSON("/api/sync", &sync)
	orgs, _ := sync["profile"].(map[string]any)["organizations"].([]any)
	return orgs
}

// Any user can create an organization. Inviting an existing account must
// change nothing for that account until its user accepts: no policy, no
// confirm, no organization in the vault, with mail and without (the default
// test server has no mail). This was the organization injection of the ETH
// Zurich analysis with any registered user as attacker: without mail the
// invite was accepted at once.
func TestInviteNeedsTheInviteesConsent(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []func(*config.Config)
	}{{"without mail", nil}, {"with mail", []func(*config.Config){withMail}}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.opts...)
			victim := e.NewUser("victim@example.com")
			mallory := e.NewUser("mallory@example.com")
			o := e.newOrg(mallory)
			for _, p := range []string{"/policies/5", "/policies/6"} {
				if st := status(mallory, "PUT", o.path(p), map[string]any{"enabled": true, "data": nil}); st != http.StatusOK {
					t.Fatalf("enable %s: %d", p, st)
				}
			}
			if st, msg := mallory.ErrorMessage("POST", o.path("/users/invite"), inviteBody(victim.Email, model.MembershipUser)); st != http.StatusOK {
				t.Fatalf("invite: %d %s", st, msg)
			}
			m := e.membership(o, victim.Email)
			if m.Status != model.MembershipInvited {
				t.Fatalf("status after invite = %d, want invited", m.Status)
			}
			// Reinvite does not accept either.
			if st := status(mallory, "POST", o.path("/users/"+m.ID+"/reinvite"), nil); st != http.StatusOK {
				t.Fatalf("reinvite: %d", st)
			}
			if m := e.membership(o, victim.Email); m.Status != model.MembershipInvited {
				t.Fatalf("status after reinvite = %d, want invited", m.Status)
			}
			if st := personalNote(victim); st != http.StatusOK {
				t.Errorf("the inviting organization's policy applies before acceptance: personal item %d", st)
			}
			// Confirm needs an Accepted member: no key can be pushed in.
			key, err := testutil.RSAEncrypt(victim.PublicKey, o.Key.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if st := status(mallory, "POST", o.path("/users/"+m.ID+"/confirm"), map[string]any{"key": key}); st != http.StatusBadRequest {
				t.Errorf("confirm of an invited member = %d, want 400", st)
			}
			if orgs := syncOrgs(t, victim); len(orgs) != 0 {
				t.Errorf("victim's sync lists %d organizations", len(orgs))
			}
			// The invitee may decline.
			if st := status(victim, "POST", o.path("/leave"), nil); st != http.StatusOK {
				t.Fatalf("decline (leave while invited) = %d", st)
			}
			if _, err := e.Deps.Store.GetMembership(t.Context(), m.ID, o.ID); err == nil {
				t.Error("membership still exists after declining")
			}
		})
	}
}

// Accepting is the consent: after it the policies apply (as upstream, to
// Accepted and Confirmed members), and the member can still leave before
// and after confirmation.
func TestAcceptedMemberIsBoundAndCanLeave(t *testing.T) {
	e := newEnv(t)
	owner, bob, carol := e.NewUser("owner@example.com"), e.NewUser("bob@example.com"), e.NewUser("carol@example.com")
	o := e.newOrg(owner)
	if st := status(owner, "PUT", o.path("/policies/5"), map[string]any{"enabled": true, "data": nil}); st != http.StatusOK {
		t.Fatalf("enable policy: %d", st)
	}
	for _, u := range []*testutil.Client{bob, carol} {
		if st := status(owner, "POST", o.path("/users/invite"), inviteBody(u.Email, model.MembershipUser)); st != http.StatusOK {
			t.Fatalf("invite: %d", st)
		}
		e.accept(owner, o, u, e.memberID(o, u.Email), nil)
		if st := personalNote(u); st == http.StatusOK {
			t.Errorf("%s: policy does not apply after accepting", u.Email)
		}
	}
	// Accepted, not confirmed: leaving removes the membership and the policy.
	if st := status(bob, "POST", o.path("/leave"), nil); st != http.StatusOK {
		t.Fatalf("leave while accepted = %d", st)
	}
	if st := personalNote(bob); st != http.StatusOK {
		t.Errorf("policy still applies after leaving: %d", st)
	}
	// Confirmed: leaving works as before.
	e.confirm(owner, o, carol, e.memberID(o, carol.Email))
	if st := status(carol, "POST", o.path("/leave"), nil); st != http.StatusOK {
		t.Fatalf("leave while confirmed = %d", st)
	}
	// A revoked member may leave too (the other routes stay closed, see
	// TestRevokedMemberCanLeave).
	dave := e.NewUser("dave@example.com")
	id := e.add(owner, o, dave, model.MembershipUser, nil)
	if st := status(owner, "PUT", o.path("/users/"+id+"/revoke"), nil); st != http.StatusOK {
		t.Fatalf("revoke: %d", st)
	}
	if st := status(dave, "POST", o.path("/leave"), nil); st != http.StatusOK {
		t.Errorf("leave while revoked = %d, want 200", st)
	}
}

// An invitation tells the inviter nothing about the invited address that
// upstream would not: whether an account exists, its name, avatar, second
// factor, public key or other memberships stay hidden until the invitation
// is accepted.
func TestInviteDoesNotRevealTheAccount(t *testing.T) {
	e := newEnv(t)
	victim := e.NewUser("victim@example.com")
	e.enable2FA(victim.UserID)
	// The victim is in another organization with the single organization policy.
	other := e.NewUser("other@example.com")
	oo := e.newOrg(other)
	if st := status(other, "PUT", oo.path("/policies/3"), map[string]any{"enabled": true}); st != http.StatusOK {
		t.Fatalf("single org: %d", st)
	}
	e.add(other, oo, victim, model.MembershipUser, nil)

	mallory := e.NewUser("mallory@example.com")
	o := e.newOrg(mallory)
	for _, email := range []string{victim.Email, "nobody@example.com"} {
		if st, msg := mallory.ErrorMessage("POST", o.path("/users/invite"), inviteBody(email, model.MembershipUser)); st != http.StatusOK {
			t.Fatalf("invite %s: %d %s", email, st, msg)
		}
	}
	strip := func(v map[string]any) map[string]any {
		out := map[string]any{}
		for k, x := range v {
			if k != "id" && k != "email" {
				out[k] = x
			}
		}
		return out
	}
	var listed struct{ Data []map[string]any }
	mallory.MustGetJSON(o.path("/users?includeGroups=true&includeCollections=true"), &listed)
	var mini struct{ Data []map[string]any }
	mallory.MustGetJSON(o.path("/users/mini-details"), &mini)
	byEmail := func(rows []map[string]any) map[string]map[string]any {
		out := map[string]map[string]any{}
		for _, r := range rows {
			out[r["email"].(string)] = r
		}
		return out
	}
	for _, rows := range [][]map[string]any{listed.Data, mini.Data} {
		m := byEmail(rows)
		a, b := strip(m[victim.Email]), strip(m["nobody@example.com"])
		if a == nil || b == nil {
			t.Fatalf("members missing: %v", rows)
		}
		for k := range a {
			if !equalJSON(a[k], b[k]) {
				t.Errorf("%s differs between an existing and an unknown address: %v vs %v", k, a[k], b[k])
			}
		}
		if a["userId"] != nil {
			t.Errorf("invited member's user id disclosed: %v", a["userId"])
		}
	}
	ids := []string{e.memberID(o, victim.Email), e.memberID(o, "nobody@example.com")}
	var keys struct{ Data []map[string]any }
	mallory.MustPostJSON(o.path("/users/public-keys"), map[string]any{"ids": ids}, &keys)
	if len(keys.Data) != 0 {
		t.Errorf("public keys of invited members disclosed: %v", keys.Data)
	}
	// Both invite links are offered whatever the address.
	for _, id := range ids {
		var link map[string]any
		if st := mallory.GetJSON(o.path("/users/"+id+"/invite-link"), &link); st != http.StatusOK {
			t.Fatalf("invite link: %d", st)
		}
		for k, want := range map[string]string{"loginUrl": "true", "signupUrl": "false"} {
			u, err := url.Parse(link[k].(string))
			if err != nil {
				t.Fatal(err)
			}
			q, _ := url.ParseQuery(strings.TrimPrefix(u.EscapedFragment(), "/accept-organization/?"))
			if q.Get("orgUserHasExistingUser") != want || q.Get("token") == "" || q.Get("organizationUserId") != id {
				t.Errorf("%s = %s", k, link[k])
			}
		}
	}
}

func equalJSON(a, b any) bool {
	switch x := a.(type) {
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !equalJSON(x[i], y[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k := range x {
			if !equalJSON(x[k], y[k]) {
				return false
			}
		}
		return true
	default:
		return a == b
	}
}

// The invite link is for members who may invite: it follows the role
// hierarchy, needs an Invited member, and another organization's admin
// cannot fetch it.
func TestInviteLinkAuthorization(t *testing.T) {
	e := newEnv(t, customRoles)
	owner, admin, user := e.NewUser("owner@example.com"), e.NewUser("admin@example.com"), e.NewUser("user@example.com")
	custom := e.NewUser("custom@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, admin, model.MembershipAdmin, nil)
	e.add(owner, o, user, model.MembershipUser, nil)
	e.add(owner, o, custom, model.MembershipCustom, map[string]any{"permissions": map[string]any{"manageUsers": true}})
	invite := func(email string, typ int) string {
		t.Helper()
		if st := status(owner, "POST", o.path("/users/invite"), inviteBody(email, typ)); st != http.StatusOK {
			t.Fatalf("invite: %d", st)
		}
		return e.memberID(o, email)
	}
	invOwner, invUser := invite("o2@example.com", model.MembershipOwner), invite("u2@example.com", model.MembershipUser)
	invAdmin := invite("a2@example.com", model.MembershipAdmin)
	stranger := e.NewUser("stranger@example.com")
	so := e.newOrg(stranger)
	_ = so
	userID := e.memberID(o, user.Email)

	for _, tc := range []struct {
		name string
		by   *testutil.Client
		path string
		want int
	}{
		{"owner gets an owner's link", owner, o.path("/users/" + invOwner + "/invite-link"), 200},
		{"admin gets a user's link", admin, o.path("/users/" + invUser + "/invite-link"), 200},
		{"admin not an owner's", admin, o.path("/users/" + invOwner + "/invite-link"), 400},
		{"custom manage users not an admin's", custom, o.path("/users/" + invAdmin + "/invite-link"), 400},
		{"custom manage users gets a user's", custom, o.path("/users/" + invUser + "/invite-link"), 200},
		{"plain user", user, o.path("/users/" + invUser + "/invite-link"), 403},
		{"other organization's owner", stranger, o.path("/users/" + invUser + "/invite-link"), 404},
		{"member id of another org through own org", stranger, so.path("/users/" + invUser + "/invite-link"), 404},
		{"not invited", owner, o.path("/users/" + userID + "/invite-link"), 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out map[string]any
			if st := tc.by.GetJSON(tc.path, &out); st != tc.want {
				t.Errorf("= %d, want %d (%v)", st, tc.want, out)
			}
		})
	}
	// The token works only for the invited account.
	var link map[string]any
	owner.MustGetJSON(o.path("/users/"+invUser+"/invite-link"), &link)
	lu, _ := url.Parse(link["loginUrl"].(string))
	q, _ := url.ParseQuery(strings.TrimPrefix(lu.EscapedFragment(), "/accept-organization/?"))
	if st := status(admin, "POST", o.path("/users/"+invUser+"/accept"), map[string]any{"token": q.Get("token")}); st != http.StatusBadRequest {
		t.Errorf("accept by another account = %d, want 400", st)
	}
}

// Every path that makes a membership Accepted runs the accept-time checks.
// With the recovery policy's automatic enrolment the member must send a
// recovery key on accept, with mail and without (it used to be skipped
// without mail, where invites were accepted at once and confirm let the
// member in unenrolled).
func TestAcceptChecksOnEveryPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts []func(*config.Config)
	}{{"without mail", nil}, {"with mail", []func(*config.Config){withMail}}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, tc.opts...)
			owner := e.NewUser("owner@example.com")
			o := e.newOrg(owner)
			if st := status(owner, "PUT", o.path("/policies/3"), map[string]any{"enabled": true}); st != http.StatusOK {
				t.Fatalf("single org: %d", st)
			}
			if st := status(owner, "PUT", o.path("/policies/8"), map[string]any{"enabled": true,
				"data": map[string]any{"autoEnrollEnabled": true}}); st != http.StatusOK {
				t.Fatalf("account recovery: %d", st)
			}
			if st := status(owner, "PUT", o.path("/policies/0"), map[string]any{"enabled": true}); st != http.StatusOK {
				t.Fatalf("two-step login: %d", st)
			}
			accept := func(u *testutil.Client, id string, body map[string]any) (int, string) {
				t.Helper()
				body["token"] = e.inviteToken(owner, o, u, id)
				return u.ErrorMessage("POST", o.path("/users/"+id+"/accept"), body)
			}
			invite := func(u *testutil.Client) string {
				t.Helper()
				if st := status(owner, "POST", o.path("/users/invite"), inviteBody(u.Email, model.MembershipUser)); st != http.StatusOK {
					t.Fatalf("invite: %d", st)
				}
				id := e.memberID(o, u.Email)
				if st := status(owner, "POST", o.path("/users/"+id+"/reinvite"), nil); st != http.StatusOK {
					t.Fatalf("reinvite: %d", st)
				}
				if m := e.membership(o, u.Email); m.Status != model.MembershipInvited {
					t.Fatalf("status before accept = %d", m.Status)
				}
				return id
			}

			bob := e.NewUser("bob@example.com")
			e.enable2FA(bob.UserID)
			id := invite(bob)
			if st, _ := accept(bob, id, map[string]any{}); st != http.StatusBadRequest {
				t.Errorf("accept without recovery key = %d, want 400", st)
			}
			if st, msg := accept(bob, id, map[string]any{"resetPasswordKey": testutil.EncRSA}); st != http.StatusOK {
				t.Fatalf("accept with recovery key: %d %s", st, msg)
			}
			if m := e.membership(o, bob.Email); m.ResetPasswordKey == nil || m.Status != model.MembershipAccepted {
				t.Fatalf("after accept: status %d, enrolled %v", m.Status, m.ResetPasswordKey != nil)
			}
			e.confirm(owner, o, bob, id)

			// Two-step login: refused without a second factor.
			carol := e.NewUser("carol@example.com")
			id = invite(carol)
			if st, _ := accept(carol, id, map[string]any{"resetPasswordKey": testutil.EncRSA}); st != http.StatusBadRequest {
				t.Errorf("accept without 2FA = %d, want 400", st)
			}
			// Single organization: refused while a member elsewhere.
			dave := e.NewUser("dave@example.com")
			e.enable2FA(dave.UserID)
			e.newOrg(dave)
			id = invite(dave)
			if st, _ := accept(dave, id, map[string]any{"resetPasswordKey": testutil.EncRSA}); st != http.StatusBadRequest {
				t.Errorf("accept while in another organization = %d, want 400", st)
			}
		})
	}
}

// A user who registers with a pending invitation (mail off, signups closed:
// the invitation link lets them register) is not accepted by registering;
// they accept with the link like everyone else, so the accept-time checks
// run.
func TestRegistrationDoesNotAcceptInvitations(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	o := e.newOrg(owner)
	if st := status(owner, "POST", o.path("/users/invite"), inviteBody("new@example.com", model.MembershipUser)); st != http.StatusOK {
		t.Fatalf("invite: %d", st)
	}
	nu := e.NewClient("new@example.com")
	e.registerInvited(owner, o, nu, e.membership(o, nu.Email).ID)
	nu.MustLogin()
	m := e.membership(o, nu.Email)
	if m.Status != model.MembershipInvited {
		t.Fatalf("status after registration = %d, want invited", m.Status)
	}
	e.accept(owner, o, nu, m.ID, nil)
	e.confirm(owner, o, nu, m.ID)
}

// With mail enabled the invitation link travels by mail only: the inviter
// gets 400 from the invite-link route, and no answer the inviter sees
// carries the token (it proves control of the invited address).
func TestInviteLinkOnlyByMailWhenMailEnabled(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com" })
	owner := e.NewUser("owner@example.com")
	e.NewUser("existing@example.com")
	o := e.newOrg(owner)
	for _, email := range []string{"existing@example.com", "new@example.com"} {
		resp := owner.Do("POST", o.path("/users/invite"), inviteBody(email, model.MembershipUser))
		inviteAnswer, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("invite %s: %d", email, resp.StatusCode)
		}
		m, ok := e.Mailer.Last("OrgInvite", email)
		if !ok {
			t.Fatalf("no invite mail to %s", email)
		}
		token := m.Args["token"].(string)
		id := e.memberID(o, email)
		answers := [][]byte{inviteAnswer}
		for _, path := range []string{o.path("/users/" + id + "/invite-link"), o.path("/users"), o.path("/users/" + id)} {
			resp := owner.Do("GET", path, nil)
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if strings.HasSuffix(path, "/invite-link") && resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("invite link with mail enabled: %d", resp.StatusCode)
			}
			answers = append(answers, b)
		}
		for _, b := range answers {
			if strings.Contains(string(b), token) {
				t.Fatalf("an answer to the inviter carries the invitation token: %s", b)
			}
		}
	}
}
