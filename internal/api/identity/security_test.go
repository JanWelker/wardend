package identity_test

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/testutil"
)

func behindProxy(c *config.Config) {
	c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
}

// otherDevice is the same account on a device the server has never seen.
func otherDevice(c *testutil.Client) *testutil.Client {
	d := *c
	d.DeviceID = crypto.NewUUID()
	d.AccessToken, d.RefreshToken = "", ""
	d.ExtraHeaders = http.Header{}
	return &d
}

func failLogins(attacker *testutil.Client, ip string, n int) {
	attacker.ExtraHeaders.Set("X-Forwarded-For", ip)
	for range n {
		f := attacker.LoginForm()
		f.Set("password", "bogus-hash")
		attacker.Token(f)
	}
}

// M1 regression (was PoC TestPoCAccountLockout): failures from three source
// addresses used to exhaust the per-account budget and lock out the owner's
// correct login from anywhere. Failures are now charged per (account, IP):
// the attacker blocks only themselves.
func TestLoginFailuresDoNotLockOutOwner(t *testing.T) {
	srv := testutil.NewServer(t, behindProxy, func(c *config.Config) {
		c.LoginRateLimit = config.RateLimit{PerMinute: 10, Burst: 10} // production default
	})
	victim := srv.NewUser("victim@example.com")
	attacker := srv.NewClient("victim@example.com")
	for ip := 1; ip <= 3; ip++ {
		failLogins(attacker, fmt.Sprintf("2001:db8:0:%d::1", ip), 10)
	}
	// The attacker's own pair is exhausted.
	attacker.ExtraHeaders.Set("X-Forwarded-For", "2001:db8:0:1::2")
	if st, _ := attacker.Token(attacker.LoginForm()); st != http.StatusTooManyRequests {
		t.Fatalf("attacker pair not blocked: %d", st)
	}
	// The owner logs in from a fresh address, on a known and on a new device.
	victim.ExtraHeaders.Set("X-Forwarded-For", "198.51.100.7")
	if st, out := victim.Login(); st != http.StatusOK {
		t.Fatalf("owner locked out on a known device: %d %v", st, out)
	}
	nd := otherDevice(victim)
	nd.ExtraHeaders.Set("X-Forwarded-For", "198.51.100.8")
	if st, out := nd.Login(); st != http.StatusOK {
		t.Fatalf("owner locked out on a new device: %d %v", st, out)
	}
}

// M3: the token endpoint charges the client IP before reading the body and
// unauthenticated bodies are capped far below MaxJSONBody.
func TestTokenEndpointLimitsBeforeDecoding(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) {
		c.UnauthRateLimit = config.RateLimit{PerMinute: 1, Burst: 3}
	})
	post := func(ct string, body string) int {
		resp, err := srv.Client().Post(srv.URL+"/identity/connect/token", ct, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	big := "grant_type=password&x=" + strings.Repeat("a", 70<<10)
	if st := post("application/x-www-form-urlencoded", big); st != http.StatusRequestEntityTooLarge {
		t.Fatalf("70 KiB token body: %d", st)
	}
	post("text/plain", "junk")
	post("text/plain", "junk")
	if st := post("text/plain", "junk"); st != http.StatusTooManyRequests {
		t.Fatalf("undecodable requests not charged to the IP: %d", st)
	}
}

// L3: send-verification-email takes the same uniform floor and answers the
// same for an existing account (no mail) and a new address (mail).
func TestSendVerificationEmailUniform(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) {
		c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com"
	})
	srv.NewUser("taken@example.com")
	srv.Config.SignupsVerify = true
	anon := srv.NewClient("x@example.com")
	for _, e := range []string{"taken@example.com", "new@example.com"} {
		start := time.Now()
		st := anon.PostJSON("/identity/accounts/register/send-verification-email", map[string]any{"email": e}, nil)
		if el := time.Since(start); st != http.StatusNoContent || el < time.Second || el > 3*time.Second {
			t.Fatalf("%s: status %d after %v", e, st, el)
		}
	}
	if _, ok := srv.Mailer.Last("RegisterVerifyEmail", "taken@example.com"); ok {
		t.Fatal("verification mail for an existing account")
	}
	if _, ok := srv.Mailer.Last("RegisterVerifyEmail", "new@example.com"); !ok {
		t.Fatal("no verification mail for a new address")
	}
}

// L8: registration that cannot succeed (existing account, signups closed)
// is refused before the server runs PBKDF2 over the submitted hash.
func TestRegisterRefusedBeforeHashing(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewClient("taken@example.com")
	var tok string
	if st := c.PostJSON("/identity/accounts/register/send-verification-email",
		map[string]any{"email": c.Email}, &tok); st != http.StatusOK {
		t.Fatalf("send-verification-email %d", st)
	}
	c.MustRegister()

	srv.Config.PasswordIterations = 5_000_000
	start := time.Now()
	crypto.HashPassword("x", crypto.NewPasswordSalt(), srv.Config.PasswordIterations)
	oneHash := time.Since(start)

	start = time.Now()
	if st := c.PostJSON("/identity/accounts/register/finish", c.RegisterBody(tok), nil); st != http.StatusBadRequest {
		t.Fatalf("register over an existing account: %d", st)
	}
	if took := time.Since(start); took > oneHash/2 {
		t.Fatalf("refused registration took %v, one PBKDF2 run takes %v: it hashed first", took, oneHash)
	}
}

func refreshWith(c *testutil.Client, tok string) (int, string) {
	st, out := c.Token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {tok}, "client_id": {"web"}})
	s, _ := out["refresh_token"].(string)
	return st, s
}

// L2 regression (was PoC TestPoCRefreshPingPong): a stolen refresh token
// and the legitimate client could both keep refreshing forever. Now a
// superseded token outside the grace window revokes the device's chain.
func TestRefreshTokenReuseRevokesChain(t *testing.T) {
	srv := testutil.NewServer(t)
	v := srv.NewUser("v@example.com")
	stolen := v.RefreshToken
	st, victimTok := refreshWith(v, v.RefreshToken)
	if st != http.StatusOK {
		t.Fatalf("victim refresh %d", st)
	}
	srv.Clock.Advance(2 * time.Minute)
	if st, _ := refreshWith(v, stolen); st != http.StatusBadRequest {
		t.Fatalf("stolen previous generation accepted after the grace window: %d", st)
	}
	if st, _ := refreshWith(v, victimTok); st != http.StatusBadRequest {
		t.Fatalf("chain not revoked after reuse: %d", st)
	}
	// A fresh login starts a new chain.
	v.MustLogin()
	if st, _ := refreshWith(v, v.RefreshToken); st != http.StatusOK {
		t.Fatalf("refresh after re-login: %d", st)
	}
}

// Two client processes refreshing with the same token within the grace
// window get the same successor; the chain does not fork.
func TestRefreshGraceDoesNotFork(t *testing.T) {
	srv := testutil.NewServer(t)
	v := srv.NewUser("v@example.com")
	t0 := v.RefreshToken
	st1, a := refreshWith(v, t0)
	srv.Clock.Advance(10 * time.Second)
	st2, b := refreshWith(v, t0)
	if st1 != http.StatusOK || st2 != http.StatusOK || a == "" || a != b {
		t.Fatalf("concurrent refresh: %d %d, same successor %v", st1, st2, a == b)
	}
	st, c := refreshWith(v, a)
	if st != http.StatusOK {
		t.Fatalf("refresh with successor: %d", st)
	}
	// Two generations back is reuse even inside the window.
	if st, _ := refreshWith(v, t0); st != http.StatusBadRequest {
		t.Fatalf("grandparent token accepted: %d", st)
	}
	if st, _ := refreshWith(v, c); st != http.StatusBadRequest {
		t.Fatalf("chain survived reuse: %d", st)
	}
}

// The chain has an absolute lifetime however often it is refreshed.
func TestRefreshChainLifetime(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) {
		c.RefreshChainLifetime = 48 * time.Hour
	})
	v := srv.NewUser("v@example.com")
	tok := v.RefreshToken
	for range 3 {
		srv.Clock.Advance(20 * time.Hour)
		var st int
		st, tok = refreshWith(v, tok)
		if tok == "" {
			if st != http.StatusBadRequest {
				t.Fatalf("status %d", st)
			}
			return
		}
	}
	t.Fatal("refresh chain outlived its absolute lifetime")
}

// The per-account backstop still caps a widely distributed guess, but a
// device the account already knows is exempt from it.
func TestLoginAccountBackstop(t *testing.T) {
	srv := testutil.NewServer(t, behindProxy, func(c *config.Config) {
		c.LoginRateLimit = config.RateLimit{PerMinute: 10, Burst: 10}
		c.LoginAccountRateLimit = config.RateLimit{PerMinute: 5, Burst: 5}
	})
	victim := srv.NewUser("victim@example.com")
	attacker := srv.NewClient("victim@example.com")
	for ip := 1; ip <= 5; ip++ {
		failLogins(attacker, fmt.Sprintf("203.0.113.%d", ip), 1)
	}
	nd := otherDevice(victim)
	nd.ExtraHeaders.Set("X-Forwarded-For", "198.51.100.8")
	if st, _ := nd.Login(); st != http.StatusTooManyRequests {
		t.Fatalf("backstop not applied to an unknown device: %d", st)
	}
	victim.ExtraHeaders.Set("X-Forwarded-For", "198.51.100.9")
	if st, out := victim.Login(); st != http.StatusOK {
		t.Fatalf("known device not exempt from the backstop: %d %v", st, out)
	}
	// The exemption does not cover the per-(account, IP) budget.
	failLogins(attacker, "203.0.113.50", 10)
	victim.ExtraHeaders.Set("X-Forwarded-For", "203.0.113.50")
	if st, _ := victim.Login(); st != http.StatusTooManyRequests {
		t.Fatalf("known device bypassed the per-IP failure budget: %d", st)
	}
}
