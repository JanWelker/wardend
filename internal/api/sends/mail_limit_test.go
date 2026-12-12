package sends_test

import (
	"net/url"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

func countSendOTP(f *fixture, to string) int {
	n := 0
	for _, m := range f.srv.Mailer.Sent() {
		if m.Kind == "SendOTP" && m.To == to {
			n++
		}
	}
	return n
}

// The code mail of an e-mail protected Send follows the per-recipient mail
// limit: asking again and again for the same address does not mail it again
// and again, and the answer does not change when the mail is held back.
func TestEmailOTPMailPerRecipientLimit(t *testing.T) {
	f := newFixture(t, func(c *config.Config) {
		c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com"
		c.MailPerRecipientPerHour = 2
	})
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "for bob", map[string]any{"authType": 0, "emails": "bob@example.com"})
	aid := s["accessId"].(string)
	for i := range 6 {
		st, e := f.token(aid, url.Values{"email": {"bob@example.com"}})
		if st != 400 || e["send_access_error_type"] != "email_and_otp_required" {
			t.Fatalf("request %d: %d %v", i, st, e)
		}
		f.srv.Clock.Advance(5 * time.Minute) // past the lifetime of the previous code
	}
	if n := countSendOTP(f, "bob@example.com"); n != 2 {
		t.Fatalf("%d code mails to one address in an hour, limit is 2", n)
	}
}

// All e-mail protected Sends share the global budget of mails anyone can trigger.
func TestEmailOTPMailGlobalLimit(t *testing.T) {
	f := newFixture(t, func(c *config.Config) {
		c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com"
		c.MailUnauthPerHour = 3
	})
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	total := 0
	for _, addr := range []string{"a1@example.com", "a2@example.com", "a3@example.com", "a4@example.com", "a5@example.com"} {
		s := f.createText(alice, k, "for "+addr, map[string]any{"authType": 0, "emails": addr})
		f.token(s["accessId"].(string), url.Values{"email": {addr}})
		total += countSendOTP(f, addr)
	}
	if total != 3 {
		t.Fatalf("%d code mails across different addresses, global limit is 3", total)
	}
}
