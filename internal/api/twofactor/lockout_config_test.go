package twofactor_test

import (
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// The lockout follows WARDEND_TWO_FACTOR_LOCKOUT_*: here 3 failures lock for
// 2 minutes, doubling up to a cap of 3 minutes.
func TestTwoFactorLockoutConfigured(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) {
		c.Lookup = config.MapLookup(map[string]string{
			"WARDEND_TWO_FACTOR_LOCKOUT_THRESHOLD": "3",
			"WARDEND_TWO_FACTOR_LOCKOUT_BASE":      "2m",
			"WARDEND_TWO_FACTOR_LOCKOUT_MAX":       "3m",
		})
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
	wrong()
	wrong()
	if _, ok := srv.Mailer.Last("TwoFactorLockout", alice.Email); ok {
		t.Fatal("locked before the configured threshold")
	}
	wrong()
	if _, ok := srv.Mailer.Last("TwoFactorLockout", alice.Email); !ok {
		t.Fatal("no lockout after 3 failures")
	}
	srv.Clock.Advance(time.Minute)
	if st, _ := loginWith(alice, good()); st != http.StatusTooManyRequests {
		t.Fatalf("still locked after 1m: %d", st)
	}
	srv.Clock.Advance(90 * time.Second) // 2m30s since the lock
	for range 3 {
		wrong()
	}
	// The second lockout would be 4m but is capped at 3m.
	srv.Clock.Advance(2*time.Minute + 30*time.Second)
	if st, _ := loginWith(alice, good()); st != http.StatusTooManyRequests {
		t.Fatalf("second lockout shorter than 3m: %d", st)
	}
	srv.Clock.Advance(time.Minute)
	if st, out := loginWith(alice, good()); st != http.StatusOK {
		t.Fatalf("lockout longer than the 3m cap: %d %v", st, out)
	}
}
