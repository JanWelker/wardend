package orgs_test

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// env is a test server with helpers for organizations.
type env struct {
	*testutil.Server
	t *testing.T
}

func customRoles(c *config.Config) {
	c.Lookup = config.MapLookup(map[string]string{"WARDEND_ORG_CUSTOM_ROLES": "true"})
}

func withMail(c *config.Config) {
	c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com"
}

func newEnv(t *testing.T, opts ...func(*config.Config)) *env {
	t.Helper()
	srv := testutil.NewServer(t, opts...)
	return &env{Server: srv, t: t}
}

// org is an organization with its symmetric key.
type org struct {
	ID  string
	Key testutil.SymmetricKey
}

func (e *env) newOrg(owner *testutil.Client) *org {
	e.t.Helper()
	k := testutil.NewSymmetricKey()
	wrapped, err := testutil.RSAEncrypt(owner.PublicKey, k.Bytes())
	if err != nil {
		e.t.Fatal(err)
	}
	rk := testutil.NewRSAKey()
	var out map[string]any
	st := owner.PostJSON("/api/organizations", map[string]any{
		"name": "Org", "billingEmail": owner.Email, "collectionName": k.EncryptString("Default"),
		"key":  wrapped,
		"keys": map[string]any{"publicKey": testutil.PublicKeyB64(rk), "encryptedPrivateKey": k.Encrypt(testutil.PrivateKeyDER(rk))},
	}, &out)
	if st != http.StatusOK {
		e.t.Fatalf("create org: %d %v", st, out)
	}
	return &org{ID: out["id"].(string), Key: k}
}

func (o *org) path(p string) string { return "/api/organizations/" + o.ID + p }

// memberID returns the membership id of email in o, as seen by c.
func (e *env) memberID(o *org, email string) string {
	e.t.Helper()
	u, err := e.Deps.Store.GetUserByEmail(context.Background(), email)
	if err != nil {
		e.t.Fatal(err)
	}
	m, err := e.Deps.Store.GetMembershipByUser(context.Background(), u.ID, o.ID)
	if err != nil {
		e.t.Fatalf("membership of %s: %v", email, err)
	}
	return m.ID
}

func (e *env) membership(o *org, email string) *model.Membership {
	e.t.Helper()
	u, err := e.Deps.Store.GetUserByEmail(context.Background(), email)
	if err != nil {
		e.t.Fatal(err)
	}
	m, err := e.Deps.Store.GetMembershipByUser(context.Background(), u.ID, o.ID)
	if err != nil {
		e.t.Fatalf("membership of %s: %v", email, err)
	}
	return m
}

// add invites an existing user, lets them accept with the token of the
// invitation mail (mail enabled) or of the invite link (mail disabled), and
// confirms them with the org key wrapped for their public key.
func (e *env) add(owner *testutil.Client, o *org, u *testutil.Client, typ int, extra map[string]any) string {
	e.t.Helper()
	body := map[string]any{"emails": []string{u.Email}, "type": typ, "collections": []any{}, "groups": []any{}}
	for k, v := range extra {
		body[k] = v
	}
	if st, msg := owner.ErrorMessage("POST", o.path("/users/invite"), body); st != http.StatusOK {
		e.t.Fatalf("invite %s: %d %s", u.Email, st, msg)
	}
	id := e.memberID(o, u.Email)
	e.accept(owner, o, u, id, nil)
	e.confirm(owner, o, u, id)
	return id
}

// inviteToken returns the invitation token of member id: from the mail when
// mail is enabled, otherwise from the invite link inviter may fetch.
func (e *env) inviteToken(inviter *testutil.Client, o *org, u *testutil.Client, id string) string {
	e.t.Helper()
	if e.Config.MailEnabled() {
		mail, ok := e.Mailer.Last("OrgInvite", u.Email)
		if !ok {
			e.t.Fatal("no invite mail")
		}
		return mail.Args["token"].(string)
	}
	var link map[string]any
	if st := inviter.GetJSON(o.path("/users/"+id+"/invite-link"), &link); st != http.StatusOK {
		e.t.Fatalf("invite link: %d %v", st, link)
	}
	lu, err := url.Parse(link["loginUrl"].(string))
	if err != nil {
		e.t.Fatal(err)
	}
	q, err := url.ParseQuery(strings.TrimPrefix(lu.EscapedFragment(), "/accept-organization/?"))
	if err != nil {
		e.t.Fatal(err)
	}
	return q.Get("token")
}

// registerInvited registers u, invited as member id and without an account,
// the way the web vault does from the invitation link: with the invitation
// token instead of an email verification token.
func (e *env) registerInvited(inviter *testutil.Client, o *org, u *testutil.Client, id string) {
	e.t.Helper()
	body := u.RegisterBody("")
	delete(body, "emailVerificationToken")
	body["orgInviteToken"], body["organizationUserId"] = e.inviteToken(inviter, o, u, id), id
	if st, msg := u.ErrorMessage("POST", "/identity/accounts/register/finish", body); st != http.StatusOK {
		e.t.Fatalf("register %s through the invitation: %d %s", u.Email, st, msg)
	}
}

// accept accepts member id as u with its invitation token; extra adds body
// fields (resetPasswordKey).
func (e *env) accept(inviter *testutil.Client, o *org, u *testutil.Client, id string, extra map[string]any) {
	e.t.Helper()
	body := map[string]any{"token": e.inviteToken(inviter, o, u, id)}
	for k, v := range extra {
		body[k] = v
	}
	if st, msg := u.ErrorMessage("POST", o.path("/users/"+id+"/accept"), body); st != http.StatusOK {
		e.t.Fatalf("accept: %d %s", st, msg)
	}
}

func (e *env) confirm(by *testutil.Client, o *org, u *testutil.Client, id string) {
	e.t.Helper()
	key, err := testutil.RSAEncrypt(u.PublicKey, o.Key.Bytes())
	if err != nil {
		e.t.Fatal(err)
	}
	if st, msg := by.ErrorMessage("POST", o.path("/users/"+id+"/confirm"), map[string]any{"key": key}); st != http.StatusOK {
		e.t.Fatalf("confirm %s: %d %s", u.Email, st, msg)
	}
}

func (e *env) newCollection(by *testutil.Client, o *org, users []map[string]any) string {
	e.t.Helper()
	if users == nil {
		users = []map[string]any{}
	}
	var out map[string]any
	st := by.PostJSON(o.path("/collections"), map[string]any{"name": o.Key.EncryptString("c"), "users": users, "groups": []any{}}, &out)
	if st != http.StatusOK {
		e.t.Fatalf("create collection: %d %v", st, out)
	}
	return out["id"].(string)
}

func (e *env) enable2FA(userID string) {
	e.t.Helper()
	err := e.Deps.Store.UpsertTwoFactor(context.Background(), &model.TwoFactor{ID: crypto.NewUUID(), UserID: userID,
		Type: 0, Enabled: true, Data: "{}"})
	if err != nil {
		e.t.Fatal(err)
	}
}

func status(c *testutil.Client, method, path string, body any) int {
	resp := c.Do(method, path, body)
	resp.Body.Close()
	return resp.StatusCode
}
