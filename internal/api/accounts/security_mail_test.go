package accounts_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// securityMails returns the events of the SecurityChange mails sent to to.
func securityMails(srv *testutil.Server, to string) []string {
	var out []string
	for _, m := range srv.Mailer.Sent() {
		if m.Kind == "SecurityChange" && m.To == to {
			out = append(out, m.Args["event"].(string))
		}
	}
	return out
}

func wantEvents(t *testing.T, srv *testutil.Server, to string, want ...string) {
	t.Helper()
	got := securityMails(srv, to)
	if len(got) != len(want) {
		t.Fatalf("security mails to %s: %v, want %v", to, got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("security mails to %s: %v, want %v", to, got, want)
		}
	}
}

func TestSecurityMailPasswordAndKDF(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("pw@example.com")

	// A refused change sends nothing.
	if st := c.PostJSON("/api/accounts/password", map[string]any{"masterPasswordHash": "wrong"}, nil); st/100 == 2 {
		t.Fatalf("wrong password accepted: %d", st)
	}
	wantEvents(t, srv, c.Email)

	changePassword(t, c, "a brand new password")
	wantEvents(t, srv, c.Email, app.SecurityPasswordChanged)
	m, _ := srv.Mailer.Last("SecurityChange", c.Email)
	if m.Args["ip"] == "" || m.Args["at"].(time.Time).IsZero() {
		t.Fatalf("mail lacks ip or time: %v", m.Args)
	}
	c.MustLogin()

	newIter := testutil.ClientKDFIter * 2
	mk := testutil.MasterKey(c.Password, c.Email, newIter)
	kdf := map[string]any{"kdfType": 0, "iterations": newIter}
	c.MustPostJSON("/api/accounts/kdf", map[string]any{
		"masterPasswordHash": c.PasswordHash(),
		"authenticationData": map[string]any{"salt": c.Email, "kdf": kdf,
			"masterPasswordAuthenticationHash": testutil.MasterPasswordHash(mk, c.Password)},
		"unlockData": map[string]any{"salt": c.Email, "kdf": kdf,
			"masterKeyWrappedUserKey": testutil.StretchMasterKey(mk).Encrypt(c.UserKey.Bytes())},
	}, nil)
	wantEvents(t, srv, c.Email, app.SecurityPasswordChanged, app.SecurityKDFChanged)
}

func TestSecurityMailSessionsAndAPIKey(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("keys@example.com")

	if st := c.PostJSON("/api/accounts/security-stamp", map[string]any{"masterPasswordHash": "wrong"}, nil); st/100 == 2 {
		t.Fatalf("wrong password accepted: %d", st)
	}
	if st := c.PostJSON("/api/accounts/api-key", map[string]any{"masterPasswordHash": "wrong"}, nil); st/100 == 2 {
		t.Fatalf("wrong password accepted: %d", st)
	}
	wantEvents(t, srv, c.Email)

	var k map[string]any
	c.MustPostJSON("/api/accounts/api-key", map[string]any{"masterPasswordHash": c.PasswordHash()}, &k)
	c.MustPostJSON("/api/accounts/rotate-api-key", map[string]any{"masterPasswordHash": c.PasswordHash()}, &k)
	c.MustPostJSON("/api/accounts/security-stamp", map[string]any{"masterPasswordHash": c.PasswordHash()}, nil)
	wantEvents(t, srv, c.Email, app.SecurityAPIKey, app.SecurityAPIKey, app.SecuritySessions)
	// Nothing secret in any of them.
	for _, m := range srv.Mailer.Sent() {
		for _, v := range m.Args {
			if v == k["apiKey"] {
				t.Fatalf("API key in mail args: %v", m.Args)
			}
		}
	}
}

// A client that repeats an action cannot flood the mailbox: the first mails
// of a burst go out, the rest are dropped by the per-recipient budget.
func TestSecurityMailPerRecipientBudget(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.MailPerRecipientPerHour = 2 })
	c := srv.NewUser("flood@example.com")
	for range 5 {
		c.MustPostJSON("/api/accounts/api-key", map[string]any{"masterPasswordHash": c.PasswordHash()}, nil)
	}
	wantEvents(t, srv, c.Email, app.SecurityAPIKey, app.SecurityAPIKey)
}

// The notice goes to the address the account had, not to the new one, and
// does not name the new address.
func TestSecurityMailEmailChangeGoesToOldAddress(t *testing.T) {
	srv := testutil.NewServer(t, withMail)
	c := srv.NewUser("old@example.com")
	oldEmail, newEmail := c.Email, "new@example.com"
	c.MustPostJSON("/api/accounts/email-token", map[string]any{"masterPasswordHash": c.PasswordHash(), "newEmail": newEmail}, nil)
	mk := testutil.MasterKey(c.Password, newEmail, c.KDFIter)
	body := map[string]any{
		"masterPasswordHash":    c.PasswordHash(),
		"newEmail":              newEmail,
		"newMasterPasswordHash": testutil.MasterPasswordHash(mk, c.Password),
		"key":                   testutil.StretchMasterKey(mk).Encrypt(c.UserKey.Bytes()),
		"token":                 "not-the-code",
	}
	if st := c.PostJSON("/api/accounts/email", body, nil); st/100 == 2 {
		t.Fatalf("wrong code accepted: %d", st)
	}
	wantEvents(t, srv, oldEmail)

	c.MustPostJSON("/api/accounts/email-token", map[string]any{"masterPasswordHash": c.PasswordHash(), "newEmail": newEmail}, nil)
	m, ok := srv.Mailer.Last("ChangeEmail", newEmail)
	if !ok {
		t.Fatal("no change-email mail")
	}
	body["token"] = m.Args["token"]
	c.MustPostJSON("/api/accounts/email", body, nil)
	wantEvents(t, srv, oldEmail, app.SecurityEmailChanged)
	wantEvents(t, srv, newEmail)
}

type failingMailer struct{ app.Mailer }

func (failingMailer) SendSecurityChange(context.Context, string, app.SecurityNotice) error {
	return errors.New("queue full")
}

// A mailer that fails (full queue, closed) never fails the change.
func TestSecurityMailFailureDoesNotFailRequest(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("fail@example.com")
	srv.Deps.Mailer = failingMailer{srv.Deps.Mailer}
	changePassword(t, c, "another password")
	c.MustLogin()
	if st := c.PostJSON("/api/accounts/security-stamp", map[string]any{"masterPasswordHash": c.PasswordHash()}, nil); st != http.StatusOK {
		t.Fatalf("deauthorize with failing mailer: %d", st)
	}
}

// With mail off the server's mailer discards everything (the recording
// mailer with Discard set): the request succeeds and nothing is kept.
func TestSecurityMailOffSendsNothing(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("off@example.com")
	off := &app.RecordingMailer{Discard: true}
	srv.Deps.Mailer = off
	if st := c.PostJSON("/api/accounts/security-stamp", map[string]any{"masterPasswordHash": c.PasswordHash()}, nil); st != http.StatusOK {
		t.Fatalf("deauthorize with mail off: %d", st)
	}
	if n := len(off.Sent()) + len(securityMails(srv, c.Email)); n != 0 {
		t.Fatalf("%d mails recorded with mail off", n)
	}
}
