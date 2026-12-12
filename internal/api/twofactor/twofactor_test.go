package twofactor_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/twofactor"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// totpCode is an independent TOTP implementation for the tests.
func totpCode(t testing.TB, key string, at time.Time) string {
	t.Helper()
	k, err := base32.StdEncoding.DecodeString(key)
	if err != nil {
		t.Fatal(err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(at.Unix()/30))
	m := hmac.New(sha1.New, k)
	m.Write(msg[:])
	s := m.Sum(nil)
	o := s[19] & 15
	v := (uint32(s[o])&0x7f)<<24 | uint32(s[o+1])<<16 | uint32(s[o+2])<<8 | uint32(s[o+3])
	return fmt.Sprintf("%06d", v%1_000_000)
}

func emailOn(c *config.Config) {
	c.Lookup = config.MapLookup(map[string]string{"WARDEND_EMAIL_2FA_ENABLED": "true"})
}

func pw(c *testutil.Client) map[string]any {
	return map[string]any{"masterPasswordHash": c.PasswordHash()}
}

// enableTOTP sets up the authenticator for c and returns the key.
func enableTOTP(t *testing.T, srv *testutil.Server, c *testutil.Client) string {
	t.Helper()
	var got struct {
		Authenticator struct {
			Enabled bool
			Key     string
		}
		UserVerificationToken string
		Object                string
	}
	c.MustPostJSON("/api/two-factor/get-authenticator", pw(c), &got)
	if got.Authenticator.Enabled || len(got.Authenticator.Key) != 32 || got.Object != "twoFactorAuthenticator" {
		t.Fatalf("get-authenticator: %+v", got)
	}
	key := got.Authenticator.Key
	body := map[string]any{"key": key, "token": totpCode(t, key, srv.Clock.Now()), "userVerificationToken": got.UserVerificationToken}
	var res map[string]any
	c.MustPutJSON("/api/two-factor/authenticator", body, &res)
	if res["object"] != "twoFactorAuthenticatorUpdate" {
		t.Fatalf("activate: %v", res)
	}
	return key
}

func loginWith(c *testutil.Client, extra url.Values) (status int, body map[string]any) {
	f := c.LoginForm()
	for k, v := range extra {
		f[k] = v
	}
	st, out := c.Token(f)
	if st == http.StatusOK {
		c.AccessToken, _ = out["access_token"].(string)
	}
	return st, out
}

func twoFA(provider int, token string) url.Values {
	return url.Values{"twoFactorProvider": {fmt.Sprint(provider)}, "twoFactorToken": {token}}
}

func TestTOTPLoginFlow(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	key := enableTOTP(t, srv, alice)

	var prof map[string]any
	alice.MustGetJSON("/api/accounts/profile", &prof)
	if prof["twoFactorEnabled"] != true {
		t.Fatalf("profile twoFactorEnabled = %v", prof["twoFactorEnabled"])
	}
	var list struct{ Data []map[string]any }
	alice.MustGetJSON("/api/two-factor", &list)
	if len(list.Data) != 1 || list.Data[0]["type"] != float64(0) || list.Data[0]["object"] != "twoFactorProvider" {
		t.Fatalf("providers: %v", list.Data)
	}

	// Password only: 2FA required, with the body shape clients parse.
	st, out := alice.Login()
	if st != http.StatusBadRequest || out["error_description"] != "Two factor required." ||
		fmt.Sprint(out["TwoFactorProviders"]) != "[0]" {
		t.Fatalf("2FA required: %d %v", st, out)
	}
	p2, ok := out["TwoFactorProviders2"].(map[string]any)
	if !ok || len(p2) != 1 {
		t.Fatalf("TwoFactorProviders2: %v", out["TwoFactorProviders2"])
	}
	if v, ok := p2["0"]; !ok || v != nil {
		t.Fatalf("provider 0 data: %v", p2)
	}
	if _, ok := out["MasterPasswordPolicy"]; !ok {
		t.Fatal("MasterPasswordPolicy missing")
	}

	srv.Clock.Advance(30 * time.Second) // the activation code's step is used
	if st, out := loginWith(alice, twoFA(0, "000000")); st != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("wrong code: %d %v", st, out)
	}
	code := totpCode(t, key, srv.Clock.Now())
	if st, out := loginWith(alice, twoFA(0, code)); st != http.StatusOK || out["access_token"] == nil {
		t.Fatalf("login with code: %d %v", st, out)
	}
	if out := alice.GetJSON("/api/two-factor", nil); out != http.StatusOK {
		t.Fatalf("token unusable: %d", out)
	}

	// Replay of the same code (same time step) is rejected.
	if st, _ := loginWith(alice, twoFA(0, code)); st != http.StatusBadRequest {
		t.Fatalf("replayed code accepted: %d", st)
	}
	// An older step within the window is rejected too.
	srv.Clock.Advance(30 * time.Second)
	if st, _ := loginWith(alice, twoFA(0, totpCode(t, key, srv.Clock.Now().Add(-30*time.Second)))); st != http.StatusBadRequest {
		t.Fatalf("older step accepted: %d", st)
	}
	if st, _ := loginWith(alice, twoFA(0, totpCode(t, key, srv.Clock.Now()))); st != http.StatusOK {
		t.Fatalf("next step refused: %d", st)
	}
}

func TestRememberToken(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	key := enableTOTP(t, srv, alice)
	srv.Clock.Advance(30 * time.Second)

	extra := twoFA(0, totpCode(t, key, srv.Clock.Now()))
	extra.Set("twoFactorRemember", "1")
	st, out := loginWith(alice, extra)
	remember, _ := out["TwoFactorToken"].(string)
	if st != http.StatusOK || remember == "" {
		t.Fatalf("login with remember: %d %v", st, out)
	}
	if st, out := loginWith(alice, twoFA(5, remember)); st != http.StatusOK {
		t.Fatalf("remember token refused: %d %v", st, out)
	}
	// A wrong remember token asks for 2FA again and forgets the stored one.
	if st, out := loginWith(alice, twoFA(5, remember+"x")); st != http.StatusBadRequest || out["TwoFactorProviders"] == nil {
		t.Fatalf("bad remember token: %d %v", st, out)
	}
	if st, _ := loginWith(alice, twoFA(5, remember)); st != http.StatusBadRequest {
		t.Fatalf("remember token still valid after reset: %d", st)
	}

	// Another device cannot use the token.
	srv.Clock.Advance(30 * time.Second)
	extra = twoFA(0, totpCode(t, key, srv.Clock.Now()))
	extra.Set("twoFactorRemember", "1")
	_, out = loginWith(alice, extra)
	remember, _ = out["TwoFactorToken"].(string)
	other := *alice
	other.DeviceID = "11111111-2222-3333-4444-555555555555"
	if st, _ := loginWith(&other, twoFA(5, remember)); st != http.StatusBadRequest {
		t.Fatalf("remember token accepted on another device: %d", st)
	}
	// Expired after the remember lifetime.
	srv.Clock.Advance(srv.Config.TwoFactorRememberLifetime + time.Minute)
	if st, _ := loginWith(alice, twoFA(5, remember)); st != http.StatusBadRequest {
		t.Fatalf("expired remember token accepted: %d", st)
	}
}

func TestWrongCodeRateLimit(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.TwoFactorRateLimit = config.RateLimit{PerMinute: 1, Burst: 3} })
	alice := srv.NewUser("alice@example.com")
	key := enableTOTP(t, srv, alice)
	srv.Clock.Advance(30 * time.Second)
	for i := range 3 {
		if st, _ := loginWith(alice, twoFA(0, "000000")); st != http.StatusBadRequest {
			t.Fatalf("attempt %d: %d", i, st)
		}
	}
	if st, _ := loginWith(alice, twoFA(0, totpCode(t, key, srv.Clock.Now()))); st != http.StatusTooManyRequests {
		t.Fatalf("after limit: %d", st)
	}
	// The prompt itself (no token) still works.
	if st, out := alice.Login(); st != http.StatusBadRequest || out["TwoFactorProviders"] == nil {
		t.Fatalf("prompt: %d %v", st, out)
	}
}

func TestRecoveryCode(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	enableTOTP(t, srv, alice)

	var rec struct{ Code, Object string }
	alice.MustPostJSON("/api/two-factor/get-recover", pw(alice), &rec)
	if len(rec.Code) != 32 || rec.Object != "twoFactorRecover" {
		t.Fatalf("get-recover: %+v", rec)
	}
	if st := alice.PostJSON("/api/two-factor/get-recover", map[string]any{"masterPasswordHash": "wrong"}, nil); st != http.StatusBadRequest {
		t.Fatalf("get-recover with wrong password: %d", st)
	}
	// Viewing again issues a new code; the old one stops working.
	old := rec.Code
	alice.MustPostJSON("/api/two-factor/get-recover", pw(alice), &rec)
	if rec.Code == old {
		t.Fatal("code not rotated")
	}
	if st, _ := loginWith(alice, twoFA(8, old)); st != http.StatusBadRequest {
		t.Fatalf("old recovery code accepted: %d", st)
	}

	// Recovery at login, with spaces and lower case like users type it.
	typed := strings.ToLower(rec.Code[:16] + " " + rec.Code[16:])
	if st, out := loginWith(alice, twoFA(8, typed)); st != http.StatusOK {
		t.Fatalf("recovery login: %d %v", st, out)
	}
	if _, ok := srv.Mailer.Last("RecoverTwoFactor", alice.Email); !ok {
		t.Fatal("no recovered mail")
	}
	var list struct{ Data []any }
	alice.MustGetJSON("/api/two-factor", &list)
	if len(list.Data) != 0 {
		t.Fatalf("providers left: %v", list.Data)
	}
	// Single use: set up 2FA again; the used code does not work any more.
	enableTOTP(t, srv, alice)
	if st, _ := loginWith(alice, twoFA(8, rec.Code)); st != http.StatusBadRequest {
		t.Fatalf("recovery code reused: %d", st)
	}
}

func TestRecoverEndpoint(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	enableTOTP(t, srv, alice)
	var rec struct{ Code string }
	alice.MustPostJSON("/api/two-factor/get-recover", pw(alice), &rec)

	anon := srv.NewClient("nobody@example.com")
	body := func(email, hash, code string) map[string]any {
		return map[string]any{"email": email, "masterPasswordHash": hash, "recoveryCode": code}
	}
	// Unknown account, wrong password and wrong code all look the same.
	_, m1 := anon.ErrorMessage("POST", "/api/two-factor/recover", body("nobody@example.com", anon.PasswordHash(), rec.Code))
	_, m2 := anon.ErrorMessage("POST", "/api/two-factor/recover", body(alice.Email, "wrong", rec.Code))
	st, m3 := anon.ErrorMessage("POST", "/api/two-factor/recover", body(alice.Email, alice.PasswordHash(), "AAAA"))
	if st != http.StatusBadRequest || m1 != m2 || m2 != m3 || m1 == "" {
		t.Fatalf("messages differ: %q %q %q", m1, m2, m3)
	}
	if st := anon.PostJSON("/api/two-factor/recover", body(alice.Email, alice.PasswordHash(), rec.Code), nil); st != http.StatusOK {
		t.Fatalf("recover: %d", st)
	}
	if st := anon.PostJSON("/api/two-factor/recover", body(alice.Email, alice.PasswordHash(), rec.Code), nil); st != http.StatusBadRequest {
		t.Fatalf("recover reused: %d", st)
	}
	if st, _ := alice.Login(); st != http.StatusOK {
		t.Fatalf("login after recover: %d", st)
	}
}

func TestRecoverRateLimited(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.TwoFactorRateLimit = config.RateLimit{PerMinute: 1, Burst: 2} })
	anon := srv.NewClient("x@example.com")
	var last int
	for range 4 {
		last = anon.PostJSON("/api/two-factor/recover", map[string]any{"email": "x@example.com", "masterPasswordHash": "a", "recoveryCode": "b"}, nil)
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("not rate limited: %d", last)
	}
}

func TestDisableAndCrossUser(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	key := enableTOTP(t, srv, alice)

	// Bob cannot use Alice's verification token or disable her provider.
	var got struct{ UserVerificationToken string }
	alice.MustPostJSON("/api/two-factor/get-authenticator", pw(alice), &got)
	if st := bob.Delete("/api/two-factor/authenticator", map[string]any{"key": key, "userVerificationToken": got.UserVerificationToken}); st != http.StatusBadRequest {
		t.Fatalf("bob used alice's token: %d", st)
	}
	if st := bob.PutJSON("/api/two-factor/disable", map[string]any{"masterPasswordHash": bob.PasswordHash(), "type": 0}, nil); st != http.StatusOK {
		t.Fatalf("bob disable own: %d", st)
	}
	if st, _ := alice.Login(); st != http.StatusBadRequest {
		t.Fatalf("alice's 2FA was disabled by bob: %d", st)
	}
	var bobGot struct{ Authenticator struct{ Enabled bool } }
	bob.MustPostJSON("/api/two-factor/get-authenticator", pw(bob), &bobGot)
	if bobGot.Authenticator.Enabled {
		t.Fatal("bob sees an authenticator")
	}

	// Alice disables with her token.
	if st := alice.Delete("/api/two-factor/authenticator", map[string]any{"key": key, "userVerificationToken": got.UserVerificationToken}); st/100 != 2 {
		t.Fatalf("disable: %d", st)
	}
	if st, _ := alice.Login(); st != http.StatusOK {
		t.Fatalf("login after disable: %d", st)
	}
	// Legacy disable with a wrong password is refused.
	if st := alice.PutJSON("/api/two-factor/disable", map[string]any{"masterPasswordHash": "x", "type": 0}, nil); st != http.StatusBadRequest {
		t.Fatalf("disable wrong password: %d", st)
	}
}

func TestActivateRequiresIssuedKey(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	var got struct{ UserVerificationToken string }
	alice.MustPostJSON("/api/two-factor/get-authenticator", pw(alice), &got)
	own := base32.StdEncoding.EncodeToString(make([]byte, 20))
	body := map[string]any{"key": own, "token": totpCode(t, own, srv.Clock.Now()), "userVerificationToken": got.UserVerificationToken}
	if st := alice.PutJSON("/api/two-factor/authenticator", body, nil); st != http.StatusBadRequest {
		t.Fatalf("self-chosen key accepted: %d", st)
	}
	// The verification token expires.
	srv.Clock.Advance(11 * time.Minute)
	var g2 struct {
		Authenticator         struct{ Key string }
		UserVerificationToken string
	}
	alice.MustPostJSON("/api/two-factor/get-authenticator", pw(alice), &g2)
	srv.Clock.Advance(11 * time.Minute)
	body = map[string]any{"key": g2.Authenticator.Key, "token": totpCode(t, g2.Authenticator.Key, srv.Clock.Now()), "userVerificationToken": g2.UserVerificationToken}
	if st := alice.PutJSON("/api/two-factor/authenticator", body, nil); st != http.StatusBadRequest {
		t.Fatalf("expired verification token accepted: %d", st)
	}
}

func enableEmail(t *testing.T, srv *testutil.Server, c *testutil.Client) {
	t.Helper()
	var got struct {
		Email                 struct{ Enabled bool }
		UserVerificationToken string
	}
	c.MustPostJSON("/api/two-factor/get-email", pw(c), &got)
	c.MustPostJSON("/api/two-factor/send-email", map[string]any{"email": c.Email, "userVerificationToken": got.UserVerificationToken}, nil)
	m, ok := srv.Mailer.Last("TwoFactorEmail", c.Email)
	if !ok {
		t.Fatal("no setup mail")
	}
	if st := c.PutJSON("/api/two-factor/email", map[string]any{"email": c.Email, "token": "000000x", "userVerificationToken": got.UserVerificationToken}, nil); st != http.StatusBadRequest {
		t.Fatalf("wrong setup code: %d", st)
	}
	var res map[string]any
	c.MustPutJSON("/api/two-factor/email", map[string]any{"email": c.Email, "token": m.Args["token"], "userVerificationToken": got.UserVerificationToken}, &res)
	if res["object"] != "twoFactorEmailUpdate" {
		t.Fatalf("activate email: %v", res)
	}
}

func sendLoginMail(t *testing.T, srv *testutil.Server, c *testutil.Client) string {
	t.Helper()
	srv.Mailer.Reset()
	c.MustPostJSON("/api/two-factor/send-email-login", map[string]any{"email": c.Email, "masterPasswordHash": c.PasswordHash(), "deviceIdentifier": c.DeviceID}, nil)
	m, ok := srv.Mailer.Last("TwoFactorEmail", c.Email)
	if !ok {
		t.Fatal("no login mail")
	}
	return m.Args["token"].(string)
}

func TestEmail2FA(t *testing.T) {
	srv := testutil.NewServer(t, emailOn)
	alice := srv.NewUser("alice@example.com")
	enableEmail(t, srv, alice)

	st, out := alice.Login()
	p2, _ := out["TwoFactorProviders2"].(map[string]any)
	if st != http.StatusBadRequest || fmt.Sprint(p2["1"]) != "map[Email:al***@example.com]" {
		t.Fatalf("prompt: %d %v", st, out)
	}

	// Expired code.
	code := sendLoginMail(t, srv, alice)
	srv.Clock.Advance(11 * time.Minute)
	if st, _ := loginWith(alice, twoFA(1, code)); st != http.StatusBadRequest {
		t.Fatalf("expired code accepted: %d", st)
	}
	// Attempt limit: after 3 wrong tries the code is gone.
	srv.Clock.Advance(time.Minute)
	code = sendLoginMail(t, srv, alice)
	for range 3 {
		loginWith(alice, twoFA(1, "0"))
	}
	if st, _ := loginWith(alice, twoFA(1, code)); st != http.StatusBadRequest {
		t.Fatalf("code valid after attempt limit: %d", st)
	}
	// Those were 5 failures, the persistent lockout threshold (tested in
	// TestTwoFactorLockout); start over.
	if err := srv.Deps.Store.ResetTwoFactorFailures(t.Context(), alice.UserID); err != nil {
		t.Fatal(err)
	}
	// A good code works once.
	code = sendLoginMail(t, srv, alice)
	if st, out := loginWith(alice, twoFA(1, code)); st != http.StatusOK {
		t.Fatalf("login with email code: %d %v", st, out)
	}
	if st, _ := loginWith(alice, twoFA(1, code)); st != http.StatusBadRequest {
		t.Fatalf("email code reused: %d", st)
	}
}

func TestSendEmailLoginDoesNotRevealAccounts(t *testing.T) {
	srv := testutil.NewServer(t, emailOn)
	alice := srv.NewUser("alice@example.com")
	enableEmail(t, srv, alice)
	srv.Mailer.Reset()
	anon := srv.NewClient("ghost@example.com")
	st1, m1 := anon.ErrorMessage("POST", "/api/two-factor/send-email-login", map[string]any{"email": "ghost@example.com", "masterPasswordHash": anon.PasswordHash()})
	st2, m2 := anon.ErrorMessage("POST", "/api/two-factor/send-email-login", map[string]any{"email": alice.Email, "masterPasswordHash": "wrong"})
	st3, m3 := anon.ErrorMessage("POST", "/api/two-factor/send-email-login", map[string]any{"email": alice.Email})
	if st1 != st2 || st2 != st3 || m1 != m2 || m2 != m3 || st1 != http.StatusBadRequest {
		t.Fatalf("responses differ: %d %q / %d %q / %d %q", st1, m1, st2, m2, st3, m3)
	}
	if len(srv.Mailer.Sent()) != 0 {
		t.Fatal("mail sent without valid password")
	}
}

func TestEmailDisabledByDefault(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	var got struct{ UserVerificationToken string }
	alice.MustPostJSON("/api/two-factor/get-email", pw(alice), &got)
	if st := alice.PostJSON("/api/two-factor/send-email", map[string]any{"email": alice.Email, "userVerificationToken": got.UserVerificationToken}, nil); st != http.StatusBadRequest {
		t.Fatalf("send-email without mail: %d", st)
	}
}

func TestProtectedActionOTP(t *testing.T) {
	srv := testutil.NewServer(t, emailOn)
	alice := srv.NewUser("alice@example.com")
	dropMasterPassword(t, srv, alice)
	bob := srv.NewUser("bob@example.com")
	if st := alice.PostJSON("/api/accounts/request-otp", nil, nil); st/100 != 2 {
		t.Fatalf("request-otp: %d", st)
	}
	m, _ := srv.Mailer.Last("ProtectedActionToken", alice.Email)
	otp := m.Args["token"].(string)
	// Too soon for another code.
	if st := alice.PostJSON("/api/accounts/request-otp", nil, nil); st != http.StatusBadRequest {
		t.Fatalf("second request-otp: %d", st)
	}
	// Bob cannot use Alice's code.
	if st := bob.PostJSON("/api/accounts/verify-otp", map[string]any{"otp": otp}, nil); st != http.StatusBadRequest {
		t.Fatalf("bob used alice's otp: %d", st)
	}
	// verify-otp checks without using the code up (upstream behaviour).
	if st := alice.PostJSON("/api/accounts/verify-otp", map[string]any{"otp": otp}, nil); st/100 != 2 {
		t.Fatalf("verify-otp: %d", st)
	}
	// The OTP works as the secret of a setup call, once.
	var got map[string]any
	alice.MustPostJSON("/api/two-factor/get-authenticator", map[string]any{"otp": otp}, &got)
	if st := alice.PostJSON("/api/accounts/verify-otp", map[string]any{"otp": otp}, nil); st != http.StatusBadRequest {
		t.Fatalf("otp reused: %d", st)
	}
}

func TestIncompleteTwoFactorMail(t *testing.T) {
	srv := testutil.NewServer(t, emailOn)
	alice := srv.NewUser("alice@example.com")
	key := enableTOTP(t, srv, alice)
	srv.Mailer.Reset()
	alice.Login() // password right, 2FA never completed
	ctx := context.Background()
	if err := twofactor.NotifyIncompleteLogins(ctx, srv.Deps); err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.Mailer.Last("IncompleteTwoFactorLogin", alice.Email); ok {
		t.Fatal("mailed before the time limit")
	}
	srv.Clock.Advance(4 * time.Minute)
	if err := twofactor.NotifyIncompleteLogins(ctx, srv.Deps); err != nil {
		t.Fatal(err)
	}
	if _, ok := srv.Mailer.Last("IncompleteTwoFactorLogin", alice.Email); !ok {
		t.Fatal("no incomplete-login mail")
	}
	// A completed login leaves nothing to report.
	srv.Mailer.Reset()
	alice.Login()
	if st, _ := loginWith(alice, twoFA(0, totpCode(t, key, srv.Clock.Now()))); st != http.StatusOK {
		t.Fatalf("login: %d", st)
	}
	srv.Clock.Advance(4 * time.Minute)
	twofactor.NotifyIncompleteLogins(ctx, srv.Deps)
	if _, ok := srv.Mailer.Last("IncompleteTwoFactorLogin", alice.Email); ok {
		t.Fatal("mail for completed login")
	}
}

func TestDeviceVerificationSettings(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	var got map[string]any
	alice.MustGetJSON("/api/two-factor/get-device-verification-settings", &got)
	if got["object"] != "deviceVerificationSettings" {
		t.Fatalf("%v", got)
	}
	anon := srv.NewClient("x@example.com")
	if st := anon.GetJSON("/api/two-factor", nil); st != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list: %d", st)
	}
}

// The protected-action OTP is accepted by the accounts module's
// PasswordOrOtp checks through app.Hooks.ProtectedAction, so a user without
// a master password can still rotate the API key or deauthorize sessions.
func TestProtectedActionOTPInAccounts(t *testing.T) {
	srv := testutil.NewServer(t, emailOn)
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	dropMasterPassword(t, srv, alice)
	otp := func(c *testutil.Client) string {
		t.Helper()
		srv.Clock.Advance(time.Minute) // past the resend delay
		if st := c.PostJSON("/api/accounts/request-otp", nil, nil); st/100 != 2 {
			t.Fatalf("request-otp: %d", st)
		}
		m, _ := srv.Mailer.Last("ProtectedActionToken", c.Email)
		return m.Args["token"].(string)
	}
	if st := alice.PostJSON("/api/accounts/api-key", map[string]any{"masterPasswordHash": alice.PasswordHash()}, nil); st != http.StatusBadRequest {
		t.Fatalf("password of a passwordless account: %d", st)
	}
	if st := alice.PostJSON("/api/accounts/api-key", map[string]any{}, nil); st != http.StatusBadRequest {
		t.Fatalf("no secret: %d", st)
	}
	code := otp(alice)
	if st := bob.PostJSON("/api/accounts/api-key", map[string]any{"otp": code}, nil); st != http.StatusBadRequest {
		t.Fatalf("bob used alice's otp: %d", st)
	}
	wrong := "000000"
	if code == wrong {
		wrong = "111111"
	}
	if st := alice.PostJSON("/api/accounts/api-key", map[string]any{"otp": wrong}, nil); st != http.StatusBadRequest {
		t.Fatalf("wrong otp: %d", st)
	}
	var key map[string]any
	if st := alice.PostJSON("/api/accounts/api-key", map[string]any{"otp": code}, &key); st != http.StatusOK || key["apiKey"] == nil {
		t.Fatalf("api-key with otp: %d %v", st, key)
	}
	if st := alice.PostJSON("/api/accounts/api-key", map[string]any{"otp": code}, nil); st != http.StatusBadRequest {
		t.Fatalf("otp reused: %d", st)
	}
	before := srv.LogoutPushes(alice.UserID)
	if st := alice.PostJSON("/api/accounts/security-stamp", map[string]any{"otp": otp(alice)}, nil); st/100 != 2 {
		t.Fatalf("security-stamp with otp: %d", st)
	}
	srv.RequireLogoutPush(t, alice.UserID, before)
}
