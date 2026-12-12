package accounts_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

func countKind(srv *testutil.Server, kind string) int {
	n := 0
	for _, m := range srv.Mailer.Sent() {
		if m.Kind == kind {
			n++
		}
	}
	return n
}

// Asking for the verification mail again follows the per-recipient mail
// limit: the first few go out, the rest answer 429.
func TestVerifyEmailMailIsLimited(t *testing.T) {
	srv := testutil.NewServer(t, withMail, func(c *config.Config) { c.MailPerRecipientPerHour = 3 })
	c := srv.NewUser("ivy@example.com")
	srv.Mailer.Reset()
	ok, limited := 0, 0
	for i := range 20 {
		switch st := c.PostJSON("/api/accounts/verify-email", nil, nil); {
		case st/100 == 2:
			ok++
		case st == http.StatusTooManyRequests:
			limited++
		default:
			t.Fatalf("call %d: %d", i, st)
		}
	}
	if n := countKind(srv, "VerifyEmail"); n != 3 || ok != 3 || limited != 17 {
		t.Fatalf("%d mails, %d ok, %d limited from 20 calls; want 3, 3, 17", n, ok, limited)
	}
}

// The global budget of mails anyone can trigger applies as well.
func TestVerifyEmailMailGlobalLimit(t *testing.T) {
	srv := testutil.NewServer(t, withMail, func(c *config.Config) { c.MailUnauthPerHour = 2 })
	srv.Mailer.Reset()
	for i, email := range []string{"a1@example.com", "a2@example.com", "a3@example.com"} {
		c := srv.NewUser(email)
		st := c.PostJSON("/api/accounts/verify-email", nil, nil)
		if want := map[bool]int{true: http.StatusOK, false: http.StatusTooManyRequests}[i < 2]; st != want {
			t.Fatalf("user %d: %d, want %d", i, st, want)
		}
	}
	if n := countKind(srv, "VerifyEmail"); n != 2 {
		t.Fatalf("%d mails, global limit is 2", n)
	}
}

// A verified account has nothing to verify: the call succeeds, sends nothing
// and does not use up the budget.
func TestVerifyEmailAlreadyVerifiedSendsNothing(t *testing.T) {
	srv := testutil.NewServer(t, withMail, func(c *config.Config) { c.MailPerRecipientPerHour = 1 })
	c := srv.NewUser("ivy@example.com")
	srv.Mailer.Reset()
	c.MustPostJSON("/api/accounts/verify-email", nil, nil)
	m, _ := srv.Mailer.Last("VerifyEmail", c.Email)
	c.MustPostJSON("/api/accounts/verify-email-token", map[string]any{"userId": c.UserID, "token": m.Args["token"]}, nil)
	srv.Mailer.Reset()
	for i := range 5 {
		if st := c.PostJSON("/api/accounts/verify-email", nil, nil); st != http.StatusOK {
			t.Fatalf("call %d on a verified account: %d", i, st)
		}
	}
	if n := countKind(srv, "VerifyEmail"); n != 0 {
		t.Fatalf("%d mails to a verified account", n)
	}
}
