package twofactor_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/testutil"
)

// M1: the legacy recover form and send-email-login share the login failure
// accounting, keyed per (account, IP): failures from one address do not
// block the owner elsewhere.
func TestRecoverAndSendEmailLoginFailuresPerIP(t *testing.T) {
	srv := testutil.NewServer(t, emailOn, func(c *config.Config) {
		c.LoginRateLimit = config.RateLimit{PerMinute: 1, Burst: 3}
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}
	})
	alice := srv.NewUser("alice@example.com")
	enableEmail(t, srv, alice)
	attacker := srv.NewClient(alice.Email)
	attacker.ExtraHeaders.Set("X-Forwarded-For", "203.0.113.1")
	for _, path := range []string{"/api/two-factor/recover", "/api/two-factor/send-email-login"} {
		var last int
		for range 4 {
			last = attacker.PostJSON(path, map[string]any{"email": alice.Email, "masterPasswordHash": "wrong", "recoveryCode": "x"}, nil)
		}
		if last != http.StatusTooManyRequests {
			t.Fatalf("%s: attacker pair not limited: %d", path, last)
		}
	}
	alice.ExtraHeaders.Set("X-Forwarded-For", "198.51.100.1")
	srv.Mailer.Reset()
	if st := alice.PostJSON("/api/two-factor/send-email-login", map[string]any{"email": alice.Email,
		"masterPasswordHash": alice.PasswordHash(), "deviceIdentifier": alice.DeviceID}, nil); st != http.StatusOK {
		t.Fatalf("owner blocked by another address's failures: %d", st)
	}
}

// dropMasterPassword turns c into an account without a master password
// (e.g. SSO or passkey-only), the only kind that may use the OTP.
func dropMasterPassword(t *testing.T, srv *testutil.Server, c *testutil.Client) {
	t.Helper()
	u, err := srv.Deps.Store.GetUser(t.Context(), c.UserID)
	if err != nil {
		t.Fatal(err)
	}
	u.PasswordHash = nil
	if err := srv.Deps.Store.UpdateUser(t.Context(), u); err != nil {
		t.Fatal(err)
	}
}

func requestOTP(t *testing.T, srv *testutil.Server, c *testutil.Client) string {
	t.Helper()
	if st := c.PostJSON("/api/accounts/request-otp", map[string]any{}, nil); st/100 != 2 {
		t.Fatalf("request-otp %d", st)
	}
	m, ok := srv.Mailer.Last("ProtectedActionToken", c.Email)
	if !ok {
		t.Fatal("no mail")
	}
	return fmt.Sprint(m.Args["token"])
}

// L1: a mailed OTP must not replace the master password of an account
// that has one (accounts.CheckSecret and twofactor's own checks).
func TestOTPRefusedForMasterPasswordAccounts(t *testing.T) {
	srv := testutil.NewServer(t, emailOn)
	alice := srv.NewUser("alice@example.com")
	code := requestOTP(t, srv, alice)
	if st := alice.PostJSON("/api/accounts/api-key", map[string]any{"otp": code}, nil); st != http.StatusBadRequest {
		t.Fatalf("api-key with otp instead of the master password: %d", st)
	}
	if st := alice.PostJSON("/api/two-factor/get-authenticator", map[string]any{"otp": code}, nil); st != http.StatusBadRequest {
		t.Fatalf("2FA setup with otp instead of the master password: %d", st)
	}
	if st := alice.PostJSON("/api/accounts/api-key", map[string]any{"masterPasswordHash": alice.PasswordHash()}, nil); st != http.StatusOK {
		t.Fatalf("api-key with the master password: %d", st)
	}
}

// L1 regression (was PoC TestPoCOTPRace): the per-user limit and the
// attempt counter were check-then-act, so one parallel burst evaluated far
// more guesses than allowed. Every attempt is now charged before it is
// checked: of a burst of 200, at most the limiter's burst gets through.
func TestOTPBurstBounded(t *testing.T) {
	srv := testutil.NewServer(t, emailOn, func(c *config.Config) {
		c.TwoFactorRateLimit = config.RateLimit{PerMinute: 10, Burst: 10} // production default
	})
	alice := srv.NewUser("alice@example.com")
	dropMasterPassword(t, srv, alice)
	code := requestOTP(t, srv, alice)
	const K = 200
	var wg sync.WaitGroup
	var mu sync.Mutex
	passed, issued := 0, 0
	start := make(chan struct{})
	for i := range K {
		wg.Add(1)
		go func() {
			defer wg.Done()
			guess := fmt.Sprintf("%06d", i)
			if guess == code {
				guess = "999999"
			}
			if i == K-1 {
				guess = code
			}
			<-start
			resp := alice.Do("POST", "/api/accounts/api-key", map[string]any{"otp": guess})
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			mu.Lock()
			defer mu.Unlock()
			if resp.StatusCode != http.StatusTooManyRequests {
				passed++
			}
			if strings.Contains(string(b), "apiKey") {
				issued++
			}
		}()
	}
	close(start)
	wg.Wait()
	// A correct guess is refunded, so each success may admit one more attempt.
	if passed > 10+issued || issued > 1 {
		t.Fatalf("%d of %d guesses got past the 10-attempt limit (%d keys issued)", passed, K, issued)
	}
}

// L4: wrong second factors are counted persistently with exponential
// lockout; failures before the master password checks out never count.
func TestTwoFactorLockout(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) {
		// The wrong master passwords below stay under the password step's
		// own threshold, which is not what this test is about.
		c.Lookup = config.MapLookup(map[string]string{"WARDEND_EMAIL_2FA_ENABLED": "true",
			"WARDEND_LOGIN_LOCKOUT_THRESHOLD": "20"})
	})
	alice := srv.NewUser("alice@example.com")
	key := enableTOTP(t, srv, alice)
	srv.Mailer.Reset()
	good := func() url.Values { return twoFA(0, totpCode(t, key, srv.Clock.Now())) }
	wrong := func() {
		t.Helper()
		bad := totpCode(t, key, srv.Clock.Now().Add(time.Hour))
		if st, _ := loginWith(alice, twoFA(0, bad)); st != http.StatusBadRequest {
			t.Fatalf("wrong code: %d", st)
		}
	}
	// Wrong master passwords never reach the 2FA step and cannot lock.
	for range 10 {
		f := alice.LoginForm()
		f.Set("password", "wrong")
		for k, v := range twoFA(0, "000000") {
			f[k] = v
		}
		alice.Token(f)
	}
	for range 4 {
		wrong()
	}
	if _, ok := srv.Mailer.Last("TwoFactorLockout", alice.Email); ok {
		t.Fatal("locked before the threshold")
	}
	wrong()
	if _, ok := srv.Mailer.Last("TwoFactorLockout", alice.Email); !ok {
		t.Fatal("no lockout mail")
	}
	if st, _ := loginWith(alice, good()); st != http.StatusTooManyRequests {
		t.Fatalf("correct code during lockout: %d", st)
	}
	srv.Clock.Advance(16 * time.Minute)
	for range 5 {
		wrong()
	}
	// Second lockout without a success in between: 30 minutes.
	srv.Clock.Advance(16 * time.Minute)
	if st, _ := loginWith(alice, good()); st != http.StatusTooManyRequests {
		t.Fatalf("second lockout did not double: %d", st)
	}
	srv.Clock.Advance(15 * time.Minute)
	if st, out := loginWith(alice, good()); st != http.StatusOK {
		t.Fatalf("login after lockout: %d %v", st, out)
	}
	// Success resets the count.
	for range 4 {
		wrong()
	}
	srv.Clock.Advance(time.Minute)
	if st, _ := loginWith(alice, good()); st != http.StatusOK {
		t.Fatalf("locked although success reset the count: %d", st)
	}
}

func storedTokenHash(t *testing.T, srv *testutil.Server, userID string, typ int) string {
	t.Helper()
	tf, err := srv.Deps.Store.GetTwoFactor(t.Context(), userID, typ)
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Codes []struct {
			TokenHash string `json:"tokenHash"`
		} `json:"codes"`
		TokenHash string `json:"tokenHash"` // protected-action OTP rows
	}
	if err := json.Unmarshal([]byte(tf.Data), &d); err != nil {
		t.Fatal(err)
	}
	if len(d.Codes) > 0 {
		return d.Codes[0].TokenHash
	}
	return d.TokenHash
}

// CodeQL go/weak-sensitive-data-hashing: 6-digit codes were stored as plain
// SHA-256, which a leaked database reverses with 10^6 hashes. They are now an
// HMAC under a secret kept outside the database.
func TestShortCodesAreStoredKeyed(t *testing.T) {
	srv := testutil.NewServer(t, emailOn)
	alice := srv.NewUser("alice@example.com")
	enableEmail(t, srv, alice)
	code := sendLoginMail(t, srv, alice)
	h := storedTokenHash(t, srv, alice.UserID, 1)
	if h == crypto.HashToken(code) || h != crypto.HashCode(srv.Deps.CodeKey, crypto.PurposeEmail2FA, code) {
		t.Fatalf("email 2FA code not stored as a keyed hash: %q", h)
	}

	if st := alice.PostJSON("/api/accounts/request-otp", nil, nil); st/100 != 2 {
		t.Fatalf("request-otp: %d", st)
	}
	m, _ := srv.Mailer.Last("ProtectedActionToken", alice.Email)
	otp := m.Args["token"].(string)
	h = storedTokenHash(t, srv, alice.UserID, 2000)
	if h == crypto.HashToken(otp) || h != crypto.HashCode(srv.Deps.CodeKey, crypto.PurposeProtectedAction, otp) {
		t.Fatalf("protected-action OTP not stored as a keyed hash: %q", h)
	}
}
