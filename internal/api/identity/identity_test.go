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
	"github.com/JanWelker/wardend/internal/testutil"
)

func TestRegisterPreloginLoginRefreshProfile(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewClient("Alice@Example.com")
	c.MustRegister()

	var pre map[string]any
	c.MustPostJSON("/identity/accounts/prelogin", map[string]any{"email": "alice@example.com"}, &pre)
	if pre["kdf"].(float64) != 0 || int(pre["kdfIterations"].(float64)) != testutil.ClientKDFIter {
		t.Fatalf("prelogin = %v", pre)
	}

	out := c.MustLogin()
	for _, k := range []string{"access_token", "refresh_token", "Key", "PrivateKey", "Kdf", "KdfIterations",
		"MasterPasswordPolicy", "UserDecryptionOptions", "AccountKeys", "scope", "unofficialServer", "ResetMasterPassword"} {
		if _, ok := out[k]; !ok {
			t.Errorf("login response missing %s", k)
		}
	}
	if out["token_type"] != "Bearer" || out["scope"] != "api offline_access" {
		t.Errorf("token_type/scope = %v/%v", out["token_type"], out["scope"])
	}
	udo := out["UserDecryptionOptions"].(map[string]any)
	if udo["hasMasterPassword"] != true {
		t.Errorf("UserDecryptionOptions = %v", udo)
	}

	var p map[string]any
	c.MustGetJSON("/api/accounts/profile", &p)
	if p["email"] != "alice@example.com" || p["object"] != "profile" || p["key"] != c.ProtectedKey {
		t.Fatalf("profile = %v", p)
	}
	if orgs, ok := p["organizations"].([]any); !ok || len(orgs) != 0 {
		t.Errorf("organizations = %v", p["organizations"])
	}

	oldAccess, oldRefresh := c.AccessToken, c.RefreshToken
	srv.Clock.Advance(time.Second)
	if st, out := c.Refresh(); st != http.StatusOK {
		t.Fatalf("refresh: %d %v", st, out)
	}
	if c.AccessToken == oldAccess || c.RefreshToken == oldRefresh {
		t.Fatal("refresh did not rotate tokens")
	}
	c.MustGetJSON("/api/accounts/profile", nil)

	// The previous generation is accepted shortly after the rotation
	// (concurrent refresh) and gets the same successor; after the grace
	// window it is reuse and ends the chain.
	newest := c.RefreshToken
	c.RefreshToken = oldRefresh
	if st, _ := c.Refresh(); st != http.StatusOK || c.RefreshToken != newest {
		t.Fatalf("previous generation in the grace window: %d, same successor %v", st, c.RefreshToken == newest)
	}
	srv.Clock.Advance(2 * time.Minute)
	c.RefreshToken = oldRefresh
	if st, out := c.Refresh(); st != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("stale refresh token accepted: %d %v", st, out)
	}
	c.RefreshToken = newest
	if st, _ := c.Refresh(); st != http.StatusBadRequest {
		t.Fatalf("chain survived reuse: %d", st)
	}
}

func TestWrongPasswordAndUnknownUserIndistinguishable(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewClient("bob@example.com")
	c.MustRegister()

	wrong := c.LoginForm()
	wrong.Set("password", testutil.MasterPasswordHash(c.MasterKey, "nope"))
	st1, body1 := c.Token(wrong)

	ghost := srv.NewClient("ghost@example.com")
	st2, body2 := ghost.Token(ghost.LoginForm())

	if st1 != http.StatusBadRequest || st2 != http.StatusBadRequest {
		t.Fatalf("statuses %d %d", st1, st2)
	}
	if testutil.ErrorText(body1) != testutil.ErrorText(body2) || body1["error"] != body2["error"] {
		t.Fatalf("bodies differ: %v vs %v", body1, body2)
	}

	// Prelogin answers for unknown emails too, deterministically.
	var a, b map[string]any
	c.MustPostJSON("/api/accounts/prelogin", map[string]any{"email": "nobody@example.com"}, &a)
	c.MustPostJSON("/api/accounts/prelogin", map[string]any{"email": "NOBODY@example.com"}, &b)
	if a["kdf"] != b["kdf"] || a["kdfIterations"] != b["kdfIterations"] || a["salt"] != nil {
		t.Fatalf("unknown prelogin not stable: %v %v", a, b)
	}
}

func TestDisabledUserCannotLoginOrUseToken(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("carol@example.com")
	ctx := t.Context()
	u, err := srv.Deps.Store.GetUserByEmail(ctx, c.Email)
	if err != nil {
		t.Fatal(err)
	}
	u.Enabled = false
	if err := srv.Deps.Store.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if st := c.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Fatalf("disabled user's token still works: %d", st)
	}
	if st, _ := c.Login(); st != http.StatusBadRequest {
		t.Fatalf("disabled user logged in: %d", st)
	}
	if st, _ := c.Refresh(); st != http.StatusBadRequest {
		t.Fatalf("disabled user refreshed: %d", st)
	}
}

func TestAccessTokenExpires(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("dave@example.com")
	srv.Clock.Advance(srv.Config.AccessTokenLifetime + time.Second)
	if st := c.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Fatalf("expired token accepted: %d", st)
	}
	if st, _ := c.Refresh(); st != http.StatusOK {
		t.Fatalf("refresh after access expiry: %d", st)
	}
	c.MustGetJSON("/api/accounts/profile", nil)
	srv.Clock.Advance(srv.Config.RefreshTokenLifetime + time.Hour)
	if st, _ := c.Refresh(); st != http.StatusBadRequest {
		t.Fatalf("expired refresh token accepted: %d", st)
	}
}

func TestLoginValidation(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewClient("erin@example.com")
	c.MustRegister()
	cases := []struct {
		name   string
		mutate func(url.Values)
		status int
	}{
		{"missing password", func(v url.Values) { v.Del("password") }, http.StatusBadRequest},
		{"bad scope", func(v url.Values) { v.Set("scope", "api") }, http.StatusBadRequest},
		{"bad device id", func(v url.Values) { v.Set("deviceIdentifier", "../../x") }, http.StatusBadRequest},
		{"unknown grant", func(v url.Values) { v.Set("grant_type", "implicit") }, http.StatusBadRequest},
		{"ok with snake case", func(v url.Values) {
			v.Set("device_identifier", v.Get("deviceIdentifier"))
			v.Del("deviceIdentifier")
		}, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := c.LoginForm()
			tc.mutate(f)
			if st, out := c.Token(f); st != tc.status {
				t.Fatalf("status %d, want %d: %v", st, tc.status, out)
			}
		})
	}
}

func TestLoginRateLimit(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) {
		c.LoginRateLimit = config.RateLimit{PerMinute: 1, Burst: 3}
		c.LoginAccountRateLimit = config.RateLimit{PerMinute: 1, Burst: 9}
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	})
	c := srv.NewClient("frank@example.com")
	c.MustRegister()
	c.ExtraHeaders.Set("X-Forwarded-For", "198.51.100.1")
	bad := c.LoginForm()
	bad.Set("password", "x")
	for i := 0; i < 3; i++ {
		if st, _ := c.Token(bad); st != http.StatusBadRequest {
			t.Fatalf("attempt %d: %d", i, st)
		}
	}
	// The IP is out of budget, even with the right password.
	if st, _ := c.Token(c.LoginForm()); st != http.StatusTooManyRequests {
		t.Fatalf("not rate limited: %d", st)
	}
	// One attacker IP cannot lock the victim out: the victim on another IP
	// still logs in.
	victim := *c
	victim.ExtraHeaders = http.Header{"X-Forwarded-For": {"203.0.113.7"}}
	if st, _ := victim.Token(victim.LoginForm()); st != http.StatusOK {
		t.Fatalf("victim locked out by one IP: %d", st)
	}
	// Failures from many IPs do exhaust the per-account backstop
	// (LoginAccountRateLimit) for devices the account does not know.
	c.DeviceID = "attacker-device"
	bad = c.LoginForm()
	bad.Set("password", "x")
	for i := 0; i < 6; i++ {
		c.ExtraHeaders.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", 10+i))
		c.Token(bad)
	}
	c.ExtraHeaders.Set("X-Forwarded-For", "198.51.100.99")
	if st, _ := c.Token(bad); st != http.StatusTooManyRequests {
		t.Fatalf("distributed guessing not limited: %d", st)
	}
	srv.Clock.Advance(10 * time.Minute)
	if st, _ := c.Token(c.LoginForm()); st != http.StatusOK {
		t.Fatalf("after refill: %d", st)
	}
}

// Successful logins never charge the account budget.
func TestSuccessfulLoginsNotChargedPerAccount(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) {
		c.LoginRateLimit = config.RateLimit{PerMinute: 1, Burst: 2}
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	})
	c := srv.NewClient("henry@example.com")
	c.MustRegister()
	for i := 0; i < 10; i++ {
		c.ExtraHeaders.Set("X-Forwarded-For", fmt.Sprintf("192.0.2.%d", i+1))
		if st, _ := c.Token(c.LoginForm()); st != http.StatusOK {
			t.Fatalf("login %d: %d", i, st)
		}
	}
}

// The auth-request path must not tell existing accounts apart.
func TestAuthRequestLoginNoEnumeration(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewClient("ivan@example.com")
	c.MustRegister()
	msg := func(email string) string {
		f := c.LoginForm()
		f.Set("username", email)
		f.Set("auth_request", "00000000-0000-4000-8000-000000000000")
		f.Set("password", "code")
		st, out := c.Token(f)
		if st != http.StatusBadRequest {
			t.Fatalf("%s: %d", email, st)
		}
		return fmt.Sprint(out["error"], out["error_description"])
	}
	if a, b := msg(c.Email), msg("nobody@example.com"); a != b {
		t.Fatalf("responses differ: %q vs %q", a, b)
	}
}

func TestRegistrationClosed(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.SignupsAllowed = false })
	c := srv.NewClient("gina@example.com")
	if st, _ := c.Register(); st != http.StatusBadRequest {
		t.Fatalf("closed signup allowed: %d", st)
	}
	// An invitation opens it for that email.
	if err := srv.Deps.Store.AddInvitation(t.Context(), "gina@example.com"); err != nil {
		t.Fatal(err)
	}
	c.MustRegister()
	c.MustLogin()
	// The invitation was consumed.
	if ok, _ := srv.Deps.Store.HasInvitation(t.Context(), "gina@example.com"); ok {
		t.Fatal("invitation not consumed")
	}
}

func TestRegisterTwiceRejected(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewClient("hank@example.com")
	c.MustRegister()
	// A different key set for the same email must not overwrite the account.
	evil := srv.NewClient("hank@example.com")
	if st, _ := evil.Register(); st != http.StatusBadRequest {
		t.Fatalf("second registration: %d", st)
	}
	c.MustLogin()
}

func TestRegisterTokenMustMatchEmail(t *testing.T) {
	srv := testutil.NewServer(t)
	a := srv.NewClient("ivy@example.com")
	var tok string
	a.MustPostJSON("/identity/accounts/register/send-verification-email", map[string]any{"email": a.Email}, &tok)
	b := srv.NewClient("mallory@example.com")
	if st := b.PostJSON("/identity/accounts/register/finish", b.RegisterBody(tok), nil); st != http.StatusBadRequest {
		t.Fatalf("token for another email accepted: %d", st)
	}
	// Tokens expire.
	srv.Clock.Advance(time.Hour)
	if st := a.PostJSON("/identity/accounts/register/finish", a.RegisterBody(tok), nil); st != http.StatusBadRequest {
		t.Fatalf("expired token accepted: %d", st)
	}
}

func TestRegisterRejectsWeakKDF(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewClient("jack@example.com")
	var tok string
	c.MustPostJSON("/identity/accounts/register/send-verification-email", map[string]any{"email": c.Email}, &tok)
	body := c.RegisterBody(tok)
	weak := map[string]any{"kdfType": 0, "iterations": 1000}
	body["masterPasswordAuthentication"].(map[string]any)["kdf"] = weak
	body["masterPasswordUnlock"].(map[string]any)["kdf"] = weak
	if st := c.PostJSON("/identity/accounts/register/finish", body, nil); st != http.StatusBadRequest {
		t.Fatalf("weak KDF accepted: %d", st)
	}
	// Mismatched salt is a format error.
	body = c.RegisterBody(tok)
	body["masterPasswordUnlock"].(map[string]any)["salt"] = "other@example.com"
	if st := c.PostJSON("/identity/accounts/register/finish", body, nil); st != http.StatusUnprocessableEntity {
		t.Fatalf("salt mismatch: %d", st)
	}
}

func TestLegacyRegister(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewClient("kate@example.com")
	body := map[string]any{
		"email": c.Email, "masterPasswordHash": c.PasswordHash(), "key": c.ProtectedKey,
		"kdf": 0, "kdfIterations": c.KDFIter,
		"keys": map[string]any{"publicKey": c.PublicKey, "encryptedPrivateKey": c.EncPrivateKey},
	}
	c.MustPostJSON("/identity/accounts/register", body, nil)
	c.MustLogin()
}

func TestAPIKeyLogin(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("leo@example.com")
	var k map[string]any
	c.MustPostJSON("/api/accounts/api-key", map[string]any{"masterPasswordHash": c.PasswordHash()}, &k)
	secret := k["apiKey"].(string)
	form := url.Values{
		"grant_type": {"client_credentials"}, "scope": {"api"}, "client_id": {"user." + c.UserID},
		"client_secret": {secret}, "deviceIdentifier": {c.DeviceID}, "deviceName": {"cli"}, "deviceType": {"25"},
	}
	st, out := c.Token(form)
	if st != http.StatusOK || out["access_token"] == nil || out["refresh_token"] != nil || out["scope"] != "api" {
		t.Fatalf("api key login: %d %v", st, out)
	}
	// The stored key is a hash, not the secret.
	u, _ := srv.Deps.Store.GetUser(t.Context(), c.UserID)
	if u.APIKey == nil || *u.APIKey == secret {
		t.Fatal("API key stored in clear")
	}
	form.Set("client_secret", secret+"x")
	if st, _ := c.Token(form); st != http.StatusBadRequest {
		t.Fatalf("wrong secret: %d", st)
	}
	form.Set("client_id", "user.00000000-0000-4000-8000-000000000000")
	form.Set("client_secret", secret)
	if st, _ := c.Token(form); st != http.StatusBadRequest {
		t.Fatalf("other user id: %d", st)
	}
}

func TestNewDeviceMail(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) {
		c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com"
	})
	c := srv.NewUser("mia@example.com")
	if _, ok := srv.Mailer.Last("NewDeviceLoggedIn", c.Email); !ok {
		t.Fatal("no new-device mail")
	}
	srv.Mailer.Reset()
	c.MustLogin() // same device
	if _, ok := srv.Mailer.Last("NewDeviceLoggedIn", c.Email); ok {
		t.Fatal("new-device mail for known device")
	}
	if _, ok := srv.Mailer.Last("Welcome", ""); ok {
		t.Fatal("unexpected mail after reset")
	}
}

func TestSecurityHeadersOnIdentity(t *testing.T) {
	srv := testutil.NewServer(t)
	resp, err := http.Post(srv.URL+"/identity/accounts/prelogin", "application/json", strings.NewReader(`{"email":"x@y.z"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for h, want := range map[string]string{
		"X-Content-Type-Options": "nosniff",
		"Cache-Control":          "no-cache, no-store, max-age=0",
		"Referrer-Policy":        "same-origin",
		"X-Frame-Options":        "SAMEORIGIN",
	} {
		if got := resp.Header.Get(h); got != want {
			t.Errorf("%s = %q, want %q", h, got, want)
		}
	}
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("CSP = %q", resp.Header.Get("Content-Security-Policy"))
	}
}
