package identity_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
	"github.com/JanWelker/wardend/internal/testutil/fakeoidc"
)

// Registration completes an existing account only when it is an invited
// placeholder (no password, no keys, never linked to an SSO identity) and the
// request proves the address. An account created by an SSO login is
// finished through set-password after the provider login, never through
// registration.

// legacyRegisterBody is what old clients post to /identity/accounts/register.
func legacyRegisterBody(c *testutil.Client) map[string]any {
	return map[string]any{
		"email": c.Email, "masterPasswordHash": c.PasswordHash(), "key": c.ProtectedKey,
		"kdf": 0, "kdfIterations": c.KDFIter,
		"keys": map[string]any{"publicKey": c.PublicKey, "encryptedPrivateKey": c.EncPrivateKey},
	}
}

// tokenRegisterBody is the current registration body with one invite token
// field set instead of an email verification token.
func tokenRegisterBody(c *testutil.Client, fields map[string]any) map[string]any {
	body := c.RegisterBody("")
	delete(body, "emailVerificationToken")
	for k, v := range fields {
		body[k] = v
	}
	return body
}

// ssoAccount starts an SSO server (mail off unless opts turn it on) where
// sso@example.com logged in through the provider once and has no master
// password yet. other is a second client for the same address, with its own
// password and keys.
func ssoAccount(t *testing.T, opts ...func(*config.Config)) (s *testutil.SSO, owner, other *testutil.Client) {
	t.Helper()
	s = testutil.NewSSOServer(t, opts...)
	s.Provider.SetUser(fakeoidc.User{Subject: "sub-sso", Email: "sso@example.com", EmailVerified: fakeoidc.True})
	owner = s.NewClient("sso@example.com")
	owner.MustSSOLogin()
	other = s.NewClient("sso@example.com")
	other.Password = "another password"
	other.MasterKey = testutil.MasterKey(other.Password, other.Email, other.KDFIter)
	other.StretchedKey = testutil.StretchMasterKey(other.MasterKey)
	other.ProtectedKey = other.StretchedKey.Encrypt(other.UserKey.Bytes())
	return s, owner, other
}

// refused checks that a registration answered 400 and that the password
// it carried does not log in.
func refused(t *testing.T, what string, st int, c *testutil.Client) {
	t.Helper()
	if st != http.StatusBadRequest {
		t.Fatalf("%s: register = %d, want 400", what, st)
	}
	if login, _ := c.Login(); login == http.StatusOK {
		t.Fatalf("%s: the registered password logs in", what)
	}
}

func signInvite(t *testing.T, srv *testutil.Server, c *auth.InviteClaims, subject string) string {
	t.Helper()
	c.Subject = subject
	tok, err := srv.Deps.Auth.Sign(auth.KindInvite, c, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// emergencyInvite stores an Invited emergency grant of grantor to email and
// returns its id and a token for it (mailed, or handed to the grantor).
func emergencyInvite(t *testing.T, srv *testutil.Server, grantor *testutil.Client, email string, handover bool) (id, token string) {
	t.Helper()
	now := srv.Clock.Now()
	e := &model.EmergencyAccess{ID: crypto.NewUUID(), GrantorID: grantor.UserID, Email: &email, Status: 0, WaitTimeDays: 7, UpdatedAt: now, CreatedAt: now}
	if err := srv.Deps.Store.CreateEmergencyAccess(t.Context(), e); err != nil {
		t.Fatal(err)
	}
	c := &auth.EmergencyInviteClaims{Email: email, EmergencyID: e.ID, GrantorName: grantor.Email, GrantorEmail: grantor.Email, Handover: handover}
	c.Subject = e.ID
	tok, err := srv.Deps.Auth.Sign(auth.KindEmergencyInvite, c, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return e.ID, tok
}

// An emergency invitation of an SSO account (mail off) does not let
// registration set a password on it.
func TestSSOAccountNotCompletedAfterEmergencyInvite(t *testing.T) {
	s, owner, other := ssoAccount(t)
	inviter := s.NewUser("inviter@example.com")
	s.Config.SignupsAllowed = false
	if st := inviter.PostJSON("/api/emergency-access/invite",
		map[string]any{"email": owner.Email, "type": 0, "waitTimeDays": 7}, nil); st/100 != 2 {
		t.Fatalf("emergency invite: %d", st)
	}
	refused(t, "legacy", other.PostJSON("/identity/accounts/register", legacyRegisterBody(other), nil), other)
	// The owner still finishes the account through set-password.
	owner.MustSetSSOPassword()
	owner.MustLogin()
}

// Signup rules that admit the address (domain list, open signups, also with
// mail on) do not let registration set a password on an SSO account.
func TestSSOAccountNotCompletedBySignupRules(t *testing.T) {
	for name, opt := range map[string]func(*config.Config){
		"domain list": func(c *config.Config) {
			c.SignupsAllowed = false
			c.SignupsDomainsAllowed = []string{"example.com"}
		},
		"open, mail on": func(c *config.Config) {
			c.SignupsAllowed = true
			c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com"
		},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, other := ssoAccount(t, opt)
			refused(t, "legacy", other.PostJSON("/identity/accounts/register", legacyRegisterBody(other), nil), other)
			st, _ := other.Register()
			refused(t, "verification token", st, other)
		})
	}
}

// Even proof of the address (a mailed verification token, an admin or
// emergency invite token) does not complete an SSO account by registration.
func TestSSOAccountNotCompletedWithProof(t *testing.T) {
	s, _, other := ssoAccount(t, func(c *config.Config) {
		c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com"
	})
	grantor := s.NewUser("grantor@example.com")
	s.Config.SignupsVerify = true
	if st := other.PostJSON("/identity/accounts/register/send-verification-email",
		map[string]any{"email": other.Email}, nil); st != http.StatusNoContent {
		t.Fatalf("send-verification-email: %d", st)
	}
	m, ok := s.Mailer.Last("RegisterVerifyEmail", other.Email)
	if !ok {
		t.Fatal("no verification mail")
	}
	st := other.PostJSON("/identity/accounts/register/finish", other.RegisterBody(m.Args["token"].(string)), nil)
	refused(t, "mailed verification token", st, other)

	admin := signInvite(t, s.Server, &auth.InviteClaims{Email: other.Email, OrgID: app.AdminInviteID, MemberID: app.AdminInviteID}, other.Email)
	st = other.PostJSON("/identity/accounts/register/finish",
		tokenRegisterBody(other, map[string]any{"orgInviteToken": admin, "organizationUserId": app.AdminInviteID}), nil)
	refused(t, "admin invite token", st, other)

	id, tok := emergencyInvite(t, s.Server, grantor, other.Email, false)
	st = other.PostJSON("/identity/accounts/register/finish",
		tokenRegisterBody(other, map[string]any{"acceptEmergencyAccessId": id, "acceptEmergencyAccessInviteToken": tok}), nil)
	refused(t, "mailed emergency invite token", st, other)
}

// An account that was unlinked from its SSO identity, or that already has
// keys, is not a placeholder either.
func TestUnlinkedOrKeyedAccountNotCompleted(t *testing.T) {
	s, owner, other := ssoAccount(t, func(c *config.Config) { c.SignupsDomainsAllowed = []string{"example.com"} })
	ctx := t.Context()
	u, err := s.Deps.Store.GetUserByEmail(ctx, owner.Email)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Deps.Store.UnlinkSSOIdentity(ctx, u.ID, s.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	admin := signInvite(t, s.Server, &auth.InviteClaims{Email: other.Email, OrgID: app.AdminInviteID, MemberID: app.AdminInviteID}, other.Email)
	adminBody := func(c *testutil.Client) map[string]any {
		return tokenRegisterBody(c, map[string]any{"orgInviteToken": admin, "organizationUserId": app.AdminInviteID})
	}
	refused(t, "unlinked, legacy", other.PostJSON("/identity/accounts/register", legacyRegisterBody(other), nil), other)
	refused(t, "unlinked, admin invite token", other.PostJSON("/identity/accounts/register/finish", adminBody(other), nil), other)

	// A passwordless account that holds a wrapped user key.
	keyed := accounts.NewUser(s.Deps, "keyed@example.com")
	if err := s.Deps.Store.CreateUser(ctx, keyed); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Deps.Store.DB().ExecContext(ctx, `UPDATE users SET akey=? WHERE uuid=?`, testutil.EncSym, keyed.ID); err != nil {
		t.Fatal(err)
	}
	k := s.NewClient("keyed@example.com")
	admin = signInvite(t, s.Server, &auth.InviteClaims{Email: k.Email, OrgID: app.AdminInviteID, MemberID: app.AdminInviteID}, k.Email)
	refused(t, "keyed, admin invite token", k.PostJSON("/identity/accounts/register/finish", adminBody(k), nil), k)
}

// Control: with signups closed and no invitation the SSO account is refused
// as well, and a new address is not affected by any of this.
func TestSSOAccountControl(t *testing.T) {
	s, _, other := ssoAccount(t)
	s.Config.SignupsAllowed = false
	refused(t, "legacy", other.PostJSON("/identity/accounts/register", legacyRegisterBody(other), nil), other)
	s.Config.SignupsAllowed = true
	fresh := s.NewClient("fresh@example.com")
	if st := fresh.PostJSON("/identity/accounts/register", legacyRegisterBody(fresh), nil); st != http.StatusOK {
		t.Fatalf("legacy registration of a new address: %d", st)
	}
	fresh.MustLogin()
}

// An emergency invitation (any user can send one to any address) never
// opens a closed server without mail: not by itself, not with the link the
// grantor holds, and not through a row older versions wrote for it.
func TestEmergencyInviteDoesNotOpenClosedServer(t *testing.T) {
	srv := testutil.NewServer(t)
	inviter := srv.NewUser("inviter@example.com")
	srv.Config.SignupsAllowed = false
	if st := inviter.PostJSON("/api/emergency-access/invite",
		map[string]any{"email": "x@example.com", "type": 0, "waitTimeDays": 7}, nil); st/100 != 2 {
		t.Fatalf("invite: %d", st)
	}
	x := srv.NewClient("x@example.com")
	refused(t, "legacy", x.PostJSON("/identity/accounts/register", legacyRegisterBody(x), nil), x)
	if st, _ := x.Register(); st != http.StatusBadRequest {
		t.Fatalf("send-verification-email or finish: %d", st)
	}

	id, tok := emergencyInvite(t, srv, inviter, "y@example.com", true)
	y := srv.NewClient("y@example.com")
	st := y.PostJSON("/identity/accounts/register/finish",
		tokenRegisterBody(y, map[string]any{"acceptEmergencyAccessId": id, "acceptEmergencyAccessInviteToken": tok}), nil)
	refused(t, "handed-over link", st, y)

	if _, err := srv.Deps.Store.DB().ExecContext(t.Context(),
		`INSERT INTO invitations (email, origin) VALUES ('z@example.com', 'emergency')`); err != nil {
		t.Fatal(err)
	}
	z := srv.NewClient("z@example.com")
	refused(t, "old emergency row", z.PostJSON("/identity/accounts/register", legacyRegisterBody(z), nil), z)

	// Control: an admin invitation row still opens it (mail off).
	if err := srv.Deps.Store.AddInvitation(t.Context(), "w@example.com"); err != nil {
		t.Fatal(err)
	}
	w := srv.NewClient("w@example.com")
	if st := w.PostJSON("/identity/accounts/register", legacyRegisterBody(w), nil); st != http.StatusOK {
		t.Fatalf("admin invitation: %d", st)
	}
}

// An organization-invited placeholder (no password) is completed only with
// the invitation token: whoever merely knows the invited address cannot
// register it first and lock the invited person out.
func TestInvitedPlaceholderNeedsInviteToken(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.SignupsDomainsAllowed = []string{"example.com"} })
	ctx := t.Context()
	st := srv.Deps.Store
	u := accounts.NewUser(srv.Deps, "pat@example.com")
	if err := st.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := st.AddInvitation(ctx, u.Email); err != nil {
		t.Fatal(err)
	}
	org := &model.Organization{ID: crypto.NewUUID(), Name: "o", BillingEmail: "o@example.com"}
	if err := st.CreateOrganization(ctx, org); err != nil {
		t.Fatal(err)
	}
	m := &model.Membership{ID: crypto.NewUUID(), UserID: u.ID, OrgID: org.ID, Status: model.MembershipInvited, Type: model.MembershipUser}
	if err := st.CreateMembership(ctx, m); err != nil {
		t.Fatal(err)
	}
	other := srv.NewClient(u.Email)
	other.Password = "someone else"
	other.MasterKey = testutil.MasterKey(other.Password, other.Email, other.KDFIter)
	other.StretchedKey = testutil.StretchMasterKey(other.MasterKey)
	other.ProtectedKey = other.StretchedKey.Encrypt(other.UserKey.Bytes())
	refused(t, "legacy", other.PostJSON("/identity/accounts/register", legacyRegisterBody(other), nil), other)
	code, _ := other.Register()
	refused(t, "unverified token", code, other)

	tok := signInvite(t, srv, &auth.InviteClaims{Email: u.Email, OrgID: org.ID, MemberID: m.ID}, u.ID)
	pat := srv.NewClient(u.Email)
	if code := pat.PostJSON("/identity/accounts/register/finish",
		tokenRegisterBody(pat, map[string]any{"orgInviteToken": tok, "organizationUserId": m.ID}), nil); code != http.StatusOK {
		t.Fatalf("registration with the invitation token: %d", code)
	}
	pat.MustLogin()
}
