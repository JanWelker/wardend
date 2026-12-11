package accounts_test

import (
	"fmt"
	"net/http"
	"net/url"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// L5: the personal API key logs in without master password or 2FA, so it
// must not survive "deauthorize sessions" or a password change.
func TestAPIKeyDroppedWithSessions(t *testing.T) {
	srv := testutil.NewServer(t)
	apiLogin := func(c *testutil.Client, secret string) int {
		st, _ := c.Token(url.Values{
			"grant_type": {"client_credentials"}, "scope": {"api"}, "client_id": {"user." + c.UserID},
			"client_secret": {secret}, "deviceIdentifier": {c.DeviceID}, "deviceName": {"cli"}, "deviceType": {"25"},
		})
		return st
	}
	newKey := func(c *testutil.Client) string {
		var k map[string]any
		c.MustPostJSON("/api/accounts/api-key", map[string]any{"masterPasswordHash": c.PasswordHash()}, &k)
		if st := apiLogin(c, k["apiKey"].(string)); st != http.StatusOK {
			t.Fatalf("api key login: %d", st)
		}
		return k["apiKey"].(string)
	}

	a := srv.NewUser("a@example.com")
	key := newKey(a)
	a.MustPostJSON("/api/accounts/security-stamp", map[string]any{"masterPasswordHash": a.PasswordHash()}, nil)
	if st := apiLogin(a, key); st != http.StatusBadRequest {
		t.Fatalf("API key survived deauthorize sessions: %d", st)
	}

	b := srv.NewUser("b@example.com")
	key = newKey(b)
	changePassword(t, b, "a brand new password")
	if st := apiLogin(b, key); st != http.StatusBadRequest {
		t.Fatalf("API key survived a password change: %d", st)
	}
}

// L8: with a stolen access token, endpoints that check the master password
// must not be a free PBKDF2 loop: the user's budget runs out.
func TestPasswordCheckBudget(t *testing.T) {
	srv := testutil.NewServer(t)
	a := srv.NewUser("a@example.com")
	limited := false
	for i := range 40 {
		st := a.PostJSON("/api/accounts/verify-password", map[string]any{"masterPasswordHash": fmt.Sprint("wrong", i)}, nil)
		if st == http.StatusTooManyRequests {
			limited = true
			break
		}
		if st != http.StatusBadRequest {
			t.Fatalf("wrong password: %d", st)
		}
	}
	if !limited {
		t.Fatal("40 password checks in a row were not limited")
	}
	// Other users are not affected.
	b := srv.NewUser("b@example.com")
	if st := b.PostJSON("/api/accounts/verify-password", map[string]any{"masterPasswordHash": b.PasswordHash()}, nil); st != http.StatusOK {
		t.Fatalf("other user: %d", st)
	}
}

func countMails(srv *testutil.Server, kind, to string) int {
	n := 0
	for _, m := range srv.Mailer.Sent() {
		if m.Kind == kind && m.To == to {
			n++
		}
	}
	return n
}

// Edge M3: anyone can make the server mail a hint or a delete link to any
// address. Per recipient and kind only a few go out per hour; beyond that
// the endpoint answers exactly as on success but sends nothing.
func TestUnauthenticatedMailPerRecipientLimit(t *testing.T) {
	srv := testutil.NewServer(t, withMail, func(c *config.Config) {
		c.MailPerRecipientPerHour = 2
	})
	alice := srv.NewUser("alice@example.com")
	anon := srv.NewClient("x@example.com")
	for i := range 4 {
		if st := anon.PostJSON("/api/accounts/password-hint", map[string]any{"email": "Alice@Example.com"}, nil); st != http.StatusOK && st != http.StatusNoContent {
			t.Fatalf("hint %d: %d", i, st)
		}
	}
	if n := countMails(srv, "PasswordHint", alice.Email); n != 2 {
		t.Fatalf("%d hint mails, want 2", n)
	}
	// Another kind has its own budget.
	if st := anon.PostJSON("/api/accounts/delete-recover", map[string]any{"email": alice.Email}, nil); st/100 != 2 {
		t.Fatalf("delete-recover: %d", st)
	}
	if n := countMails(srv, "DeleteAccount", alice.Email); n != 1 {
		t.Fatalf("%d delete mails, want 1", n)
	}
}

// The global hourly cap bounds unauthenticated mails to all addresses.
func TestUnauthenticatedMailGlobalCap(t *testing.T) {
	srv := testutil.NewServer(t, withMail, func(c *config.Config) {
		c.MailUnauthPerHour = 2
	})
	anon := srv.NewClient("x@example.com")
	for _, e := range []string{"a@example.com", "b@example.com", "c@example.com"} {
		srv.NewUser(e)
		if st := anon.PostJSON("/api/accounts/password-hint", map[string]any{"email": e}, nil); st/100 != 2 {
			t.Fatalf("hint: %d", st)
		}
	}
	n := 0
	for _, m := range srv.Mailer.Sent() {
		if m.Kind == "PasswordHint" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d hint mails, want 2", n)
	}
}
