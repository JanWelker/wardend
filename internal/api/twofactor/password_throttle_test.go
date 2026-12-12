package twofactor_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

func passwordThrottle3(c *config.Config) {
	c.Lookup = config.MapLookup(map[string]string{
		"WARDEND_EMAIL_2FA_ENABLED":       "true",
		"WARDEND_LOGIN_LOCKOUT_THRESHOLD": "3",
		"WARDEND_LOGIN_LOCKOUT_BASE":      "1m",
	})
}

// The recovery form and the e-mail code request check the master password
// too, so their failures count towards the same per-address windows as the
// password grant, and a window refuses them as well. The owner's known
// device is not held by the address window, on either endpoint.
func TestPasswordThrottleCoversOtherPasswordChecks(t *testing.T) {
	srv := testutil.NewServer(t, passwordThrottle3)
	alice := srv.NewUser("alice@example.com")
	enableEmail(t, srv, alice)
	outsider := srv.NewClient(alice.Email) // a device the account does not know
	anon := srv.NewClient("anon@example.com")

	anon.PostJSON("/api/two-factor/recover", map[string]any{"email": alice.Email, "masterPasswordHash": "wrong", "recoveryCode": "x"}, nil)
	anon.PostJSON("/api/two-factor/send-email-login", map[string]any{"email": alice.Email, "masterPasswordHash": "wrong",
		"deviceIdentifier": outsider.DeviceID}, nil)
	f := outsider.LoginForm()
	f.Set("password", "wrong")
	outsider.Token(f)
	if st, out := outsider.Token(outsider.LoginForm()); st != http.StatusTooManyRequests {
		t.Fatalf("password grant after three failures on three endpoints: %d %v", st, out)
	}
	emailLogin := func(deviceID string) int {
		return anon.PostJSON("/api/two-factor/send-email-login", map[string]any{"email": alice.Email,
			"masterPasswordHash": alice.PasswordHash(), "deviceIdentifier": deviceID}, nil)
	}
	if st := emailLogin(outsider.DeviceID); st != http.StatusTooManyRequests {
		t.Fatalf("e-mail code request in a window: %d", st)
	}
	if st := anon.PostJSON("/api/two-factor/recover", map[string]any{"email": alice.Email,
		"masterPasswordHash": alice.PasswordHash(), "recoveryCode": "x"}, nil); st != http.StatusTooManyRequests {
		t.Fatalf("recovery form in a window: %d", st)
	}
	if st := emailLogin(alice.DeviceID); st != http.StatusOK {
		t.Fatalf("e-mail code request from the known device during the address window: %d", st)
	}
	srv.Clock.Advance(time.Minute)
	if st := emailLogin(outsider.DeviceID); st != http.StatusOK {
		t.Fatalf("e-mail code request after the window: %d", st)
	}
}

// Wrong second factors after a correct password count only towards the
// second-factor lockout: the password step was passed and reset.
func TestSecondFactorFailuresDoNotCountAsPasswordFailures(t *testing.T) {
	srv := testutil.NewServer(t, passwordThrottle3)
	alice := srv.NewUser("alice@example.com")
	key := enableTOTP(t, srv, alice)
	for range 4 {
		bad := totpCode(t, key, srv.Clock.Now().Add(time.Hour))
		if st, out := loginWith(alice, twoFA(0, bad)); st != http.StatusBadRequest {
			t.Fatalf("wrong code: %d %v", st, out)
		}
	}
	if _, ok := srv.Mailer.Last("LoginLockout", alice.Email); ok {
		t.Fatal("second-factor failures opened a password window")
	}
	if _, ok := srv.Mailer.Last("TwoFactorLockout", alice.Email); ok {
		t.Fatal("four wrong codes locked two-step login (threshold 5)")
	}
}
