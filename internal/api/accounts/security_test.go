package accounts_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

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
