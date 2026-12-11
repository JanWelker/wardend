package sends_test

import (
	"fmt"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

func behindProxy(c *config.Config) {
	c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	c.ClientIPHeader = "X-Forwarded-For"
}

func from(ip string) map[string]string { return map[string]string{"X-Forwarded-For": ip} }

// Someone who holds the link but not the password can only use up their own
// attempts: the recipient, from another address, still gets in.
func TestSendPasswordGuessesOfOneClientDoNotLockOthers(t *testing.T) {
	f := newFixture(t, behindProxy)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "x", map[string]any{"password": "right", "authType": 1})
	aid := s["accessId"].(string)

	for minute := 0; minute < 30; minute++ {
		limited := false
		for i := 0; i < 6; i++ {
			st, _ := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": fmt.Sprint("guess", minute, i)}, from("203.0.113.9"))
			limited = limited || st == 429
		}
		if minute == 0 && !limited {
			t.Fatal("the attacker's own address was never limited")
		}
		if st, _ := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": "right"}, from("198.51.100.7")); st != 200 {
			t.Fatalf("minute %d: recipient refused: %d", minute, st)
		}
		f.srv.Clock.Advance(time.Minute)
	}
}

// Many addresses together are still bounded per Send, and the budget returns
// with time instead of locking the Send for good.
func TestSendPasswordGuessesBoundedAcrossAddresses(t *testing.T) {
	f := newFixture(t, behindProxy)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "x", map[string]any{"password": "right", "authType": 1})
	aid := s["accessId"].(string)

	wrong := 0
	for i := 0; i < 400; i++ {
		ip := fmt.Sprintf("192.0.2.%d", i%250+1)
		if i >= 250 {
			ip = fmt.Sprintf("198.18.0.%d", i-249)
		}
		st, _ := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": fmt.Sprint("g", i)}, from(ip))
		if st == 401 || st == 400 {
			wrong++
		}
	}
	if wrong > 70 {
		t.Fatalf("%d guesses got through for one Send from many addresses", wrong)
	}
	if st, _ := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": "right"}, from("198.51.100.7")); st != 429 {
		t.Fatalf("per-Send ceiling not enforced: %d", st)
	}
	f.srv.Clock.Advance(2 * time.Hour)
	if st, _ := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": "right"}, from("198.51.100.7")); st != 200 {
		t.Fatalf("after the window: %d", st)
	}
}

func TestSendEmailCodeGuessesOfOneClientDoNotLockOthers(t *testing.T) {
	f := newFixture(t, behindProxy, func(c *config.Config) { c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com" })
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "for bob", map[string]any{"authType": 0, "emails": "bob@example.com"})
	aid := s["accessId"].(string)
	tok := func(ip string, extra url.Values) int {
		v := url.Values{"grant_type": {"send_access"}, "client_id": {"send"}, "send_id": {aid}, "email": {"bob@example.com"}}
		for k, vs := range extra {
			v[k] = vs
		}
		st, _ := f.anon("POST", "/identity/connect/token", v, from(ip))
		return st
	}
	tok("198.51.100.7", nil) // mails the code
	m, ok := f.srv.Mailer.Last("SendOTP", "bob@example.com")
	if !ok {
		t.Fatal("no code mailed")
	}
	limited := false
	for i := 0; i < 15; i++ {
		limited = limited || tok("203.0.113.9", url.Values{"otp": {fmt.Sprintf("00000%d", i%10)}}) == 429
	}
	if !limited {
		t.Fatal("the guessing address was never limited")
	}
	// The guesses used up the code itself (void after 3 wrong guesses, for
	// everyone), so the recipient asks for a new one. What must hold is that
	// the stranger's rate limit does not carry over to the recipient.
	if st := tok("198.51.100.7", url.Values{"otp": {m.Args["code"].(string)}}); st != 400 {
		t.Fatalf("spent code accepted or recipient rate limited: %d", st)
	}
	tok("198.51.100.7", nil) // asks for a new code
	m, _ = f.srv.Mailer.Last("SendOTP", "bob@example.com")
	if st := tok("198.51.100.7", url.Values{"otp": {m.Args["code"].(string)}}); st != 200 {
		t.Fatalf("recipient refused with a new code: %d", st)
	}
}
