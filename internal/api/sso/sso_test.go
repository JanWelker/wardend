package sso_test

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/testutil"
	"github.com/JanWelker/wardend/internal/testutil/fakeoidc"
)

const msgFailed = "Single sign-on failed. Contact your administrator."

func user(sub, email string) fakeoidc.User {
	return fakeoidc.User{Subject: sub, Email: email, EmailVerified: fakeoidc.True, Name: "Name " + sub}
}

func newSSO(t *testing.T, opts ...func(*config.Config)) *testutil.SSO {
	t.Helper()
	return testutil.NewSSOServer(t, opts...)
}

func mustRe(s string) *regexp.Regexp { return regexp.MustCompile(`^(?:` + s + `)$`) }

func errDesc(out map[string]any) string { s, _ := out["error_description"].(string); return s }

func decryption(t *testing.T, out map[string]any) map[string]any {
	t.Helper()
	d, ok := out["UserDecryptionOptions"].(map[string]any)
	if !ok {
		t.Fatalf("no UserDecryptionOptions: %v", out)
	}
	return d
}

// ssoFails runs a whole login and expects the token request to be refused
// with the generic message.
func ssoFails(t *testing.T, c *testutil.Client) {
	t.Helper()
	l := c.SSOAuthorize("web")
	if l.Code == "" {
		t.Fatalf("no code: %d %s", l.Final.StatusCode, l.Final.Header.Get("Location"))
	}
	st, out := c.SSOToken(c.SSOTokenForm(l))
	if st != http.StatusBadRequest || out["error"] != "invalid_grant" || errDesc(out) != msgFailed {
		t.Fatalf("want refused login, got %d %v", st, out)
	}
}

// providerFails runs a login the provider side of which fails (refusal,
// bad ID token, ...): the client is sent back with an error and its state,
// no code, and nothing is stored.
func providerFails(t *testing.T, c *testutil.Client) {
	t.Helper()
	_ = ssoAuthRows(t, c.Srv) // earlier logins of the test
	l := c.SSOAuthorize("web")
	if l.Code != "" || l.Error != "access_denied" || l.ReturnedState != l.State {
		t.Fatalf("want an error redirect, got %d %s", l.Final.StatusCode, l.Final.Header.Get("Location"))
	}
	if n := ssoAuthRows(t, c.Srv); n != 0 {
		t.Fatalf("%d sso_auth rows after a failed login", n)
	}
}

// ssoAuthRows counts (and removes) the rows of sso_auth.
func ssoAuthRows(t *testing.T, srv *testutil.Server) int64 {
	t.Helper()
	n, err := srv.Deps.Store.PurgeSSOAuth(t.Context(), srv.Clock.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestNewUserThenReturningUser(t *testing.T) {
	s := newSSO(t)
	s.Provider.SetUser(user("sub-1", "Alice@Example.com"))
	alice := s.NewClient("alice@example.com")
	out := alice.MustSSOLogin()
	// A new account has no keys: the client must not take the
	// trusted-device path, so Key/PrivateKey/AccountKeys are left out.
	for _, k := range []string{"Key", "PrivateKey", "AccountKeys"} {
		if _, ok := out[k]; ok {
			t.Errorf("%s sent for a keyless account", k)
		}
	}
	if decryption(t, out)["hasMasterPassword"] != false {
		t.Fatalf("hasMasterPassword: %v", out)
	}
	var prof struct{ Email, Name string }
	alice.MustGetJSON("/api/accounts/profile", &prof)
	if prof.Email != "alice@example.com" || prof.Name != "Name sub-1" {
		t.Fatalf("profile %+v", prof)
	}
	alice.MustSetSSOPassword()
	// The session goes on after set-password (the stamp is unchanged).
	if st, _ := alice.Refresh(); st != http.StatusOK {
		t.Fatalf("refresh after set-password: %d", st)
	}
	// set-password only once.
	if st := alice.PostJSON("/api/accounts/set-password", alice.SetSSOPasswordBody(), nil); st != http.StatusBadRequest {
		t.Fatalf("second set-password: %d", st)
	}
	out = alice.MustSSOLogin()
	if decryption(t, out)["hasMasterPassword"] != true || out["Key"] != alice.ProtectedKey {
		t.Fatalf("returning login: %v", out)
	}
	if s.Provider.TokenCalls.Load() < 2 {
		t.Fatalf("token calls %d", s.Provider.TokenCalls.Load())
	}
}

func TestAllClientsAndRedirects(t *testing.T) {
	s := newSSO(t)
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	c := s.NewClient("alice@example.com")
	for _, id := range []string{"web", "browser", "desktop", "mobile", "cli"} {
		l := c.SSOAuthorize(id)
		if l.Code == "" || l.ReturnedState != l.State {
			t.Fatalf("%s: code %q state %q", id, l.Code, l.ReturnedState)
		}
		if st, out := c.SSOToken(c.SSOTokenForm(l)); st != http.StatusOK {
			t.Fatalf("%s: %d %v", id, st, out)
		}
	}
	// The desktop and CLI loopback ports.
	l := c.NewSSOLogin("desktop")
	l.RedirectURI = "http://localhost:8070"
	if c.Browse(l, c.AuthorizeURL(l)).Code == "" {
		t.Fatal("desktop loopback refused")
	}
}

func TestAuthorizeRefusals(t *testing.T) {
	s := newSSO(t)
	c := s.NewClient("alice@example.com")
	cases := []struct {
		name string
		edit func(q url.Values)
	}{
		{"open redirect", func(q url.Values) { q.Set("redirect_uri", "https://evil.example.com/sso-connector.html") }},
		{"web with custom scheme", func(q url.Values) { q.Set("redirect_uri", "bitwarden://sso-callback") }},
		{"cli on another port", func(q url.Values) { q.Set("client_id", "cli"); q.Set("redirect_uri", "http://localhost:9999") }},
		{"cli on another host", func(q url.Values) {
			q.Set("client_id", "cli")
			q.Set("redirect_uri", "http://localhost.evil.example.com:8065")
		}},
		{"unknown client", func(q url.Values) { q.Set("client_id", "connector") }},
		{"no pkce", func(q url.Values) { q.Del("code_challenge") }},
		{"plain pkce", func(q url.Values) { q.Set("code_challenge_method", "plain") }},
		{"no state", func(q url.Values) { q.Del("state") }},
		{"token response", func(q url.Values) { q.Set("response_type", "token") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := c.NewSSOLogin("web")
			u, _ := url.Parse(c.AuthorizeURL(l))
			q := u.Query()
			tc.edit(q)
			u.RawQuery = q.Encode()
			c.Browse(l, u.String())
			if l.Final.StatusCode != http.StatusBadRequest || l.Code != "" {
				t.Fatalf("status %d, code %q", l.Final.StatusCode, l.Code)
			}
		})
	}
}

// browseToProvider runs authorize and the provider, and stops at wardend's
// callback; it returns the callback URL.
func browseToProvider(t *testing.T, c *testutil.Client, l *testutil.SSOLogin) string {
	t.Helper()
	cb := strings.TrimRight(c.Srv.Config.Domain, "/") + "/identity/connect/oidc-signin"
	start := c.AuthorizeURL(l)
	saved := l.RedirectURI
	l.RedirectURI = cb // stop there
	c.Browse(l, start)
	l.RedirectURI = saved
	l.Code, l.ReturnedState = "", "" // the provider's, not wardend's
	loc := l.Final.Header.Get("Location")
	if !strings.HasPrefix(loc, cb) {
		t.Fatalf("did not reach the callback: %d %s", l.Final.StatusCode, loc)
	}
	return loc
}

func TestCallbackStateAndBinding(t *testing.T) {
	s := newSSO(t)
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	c := s.NewClient("alice@example.com")

	t.Run("happy and replay", func(t *testing.T) {
		l := c.NewSSOLogin("web")
		cb := browseToProvider(t, c, l)
		c.Browse(l, cb)
		if l.Code == "" {
			t.Fatalf("callback: %d", l.Final.StatusCode)
		}
		// Same callback again (replayed provider code and state).
		l2 := *l
		l2.Code = ""
		c.Browse(&l2, cb)
		if l2.Code != "" || l2.Final.StatusCode != http.StatusBadRequest {
			t.Fatalf("replayed callback: %d", l2.Final.StatusCode)
		}
	})
	t.Run("wrong state", func(t *testing.T) {
		l := c.NewSSOLogin("web")
		cb, _ := url.Parse(browseToProvider(t, c, l))
		q := cb.Query()
		q.Set("state", q.Get("state")+"x")
		cb.RawQuery = q.Encode()
		c.Browse(l, cb.String())
		if l.Code != "" || l.Final.StatusCode != http.StatusBadRequest {
			t.Fatalf("wrong state: %d", l.Final.StatusCode)
		}
	})
	t.Run("login CSRF: another browser", func(t *testing.T) {
		victim := s.NewClient("victim@example.com")
		l := c.NewSSOLogin("web")
		cb := browseToProvider(t, c, l)
		lv := victim.NewSSOLogin("web") // fresh cookie jar
		victim.Browse(lv, cb)
		if lv.Code != "" || lv.Final.StatusCode != http.StatusBadRequest {
			t.Fatalf("callback in another browser: %d", lv.Final.StatusCode)
		}
	})
	t.Run("expired", func(t *testing.T) {
		l := c.NewSSOLogin("web")
		cb := browseToProvider(t, c, l)
		s.Clock.Advance(11 * time.Minute)
		c.Browse(l, cb)
		if l.Code != "" {
			t.Fatal("expired login completed")
		}
	})
}

func TestCodeRedemption(t *testing.T) {
	s := newSSO(t)
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	alice := s.NewClient("alice@example.com")
	bob := s.NewClient("bob@example.com")

	t.Run("replayed code", func(t *testing.T) {
		l := alice.SSOAuthorize("web")
		if st, _ := alice.SSOToken(alice.SSOTokenForm(l)); st != http.StatusOK {
			t.Fatal(st)
		}
		if st, out := alice.SSOToken(alice.SSOTokenForm(l)); st != http.StatusBadRequest || out["error"] != "invalid_grant" {
			t.Fatalf("replay: %d %v", st, out)
		}
	})
	// A second presentation of a redeemed code with its verifier ends the
	// session the first one opened, on that device only; one without the
	// verifier ends nothing.
	t.Run("replayed code ends the session it opened", func(t *testing.T) {
		laptop := *alice
		laptop.DeviceID, laptop.ExtraHeaders = crypto.NewUUID(), http.Header{}
		laptop.MustSSOLogin()
		l := alice.SSOAuthorize("web")
		if st, _ := alice.SSOToken(alice.SSOTokenForm(l)); st != http.StatusOK {
			t.Fatal(st)
		}
		f := bob.SSOTokenForm(l)
		f.Set("code_verifier", strings.Repeat("a", 43))
		if st, _ := bob.SSOToken(f); st != http.StatusBadRequest {
			t.Fatalf("replay without the verifier: %d", st)
		}
		if st := alice.GetJSON("/api/accounts/profile", nil); st != http.StatusOK {
			t.Fatalf("a replay without the verifier ended the session: %d", st)
		}
		second := *alice
		second.DeviceID, second.ExtraHeaders = crypto.NewUUID(), http.Header{}
		if st, out := second.SSOToken(second.SSOTokenForm(l)); st != http.StatusBadRequest || out["error"] != "invalid_grant" {
			t.Fatalf("replay: %d %v", st, out)
		}
		if st := alice.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
			t.Fatalf("access token of the first redemption still works: %d", st)
		}
		if st, _ := alice.Refresh(); st != http.StatusBadRequest {
			t.Fatalf("refresh token of the first redemption still works: %d", st)
		}
		if st := laptop.GetJSON("/api/accounts/profile", nil); st != http.StatusOK {
			t.Fatalf("another device was logged out: %d", st)
		}
		alice.MustSSOLogin()
	})
	t.Run("intercepted code without the verifier", func(t *testing.T) {
		l := alice.SSOAuthorize("desktop")
		f := bob.SSOTokenForm(l)
		f.Set("code_verifier", strings.Repeat("a", 43))
		if st, _ := bob.SSOToken(f); st != http.StatusBadRequest {
			t.Fatalf("wrong verifier: %d", st)
		}
		f = bob.SSOTokenForm(l)
		f.Set("client_id", "mobile")
		if st, _ := bob.SSOToken(f); st != http.StatusBadRequest {
			t.Fatalf("other client: %d", st)
		}
		f = bob.SSOTokenForm(l)
		f.Set("redirect_uri", "http://localhost:8066")
		if st, _ := bob.SSOToken(f); st != http.StatusBadRequest {
			t.Fatalf("other redirect: %d", st)
		}
		// Still usable by its owner (failed attempts do not burn it).
		if st, out := alice.SSOToken(alice.SSOTokenForm(l)); st != http.StatusOK {
			t.Fatalf("owner: %d %v", st, out)
		}
	})
	t.Run("expired code", func(t *testing.T) {
		l := alice.SSOAuthorize("web")
		s.Clock.Advance(11 * time.Minute)
		if st, _ := alice.SSOToken(alice.SSOTokenForm(l)); st != http.StatusBadRequest {
			t.Fatalf("expired: %d", st)
		}
	})
	t.Run("unknown code", func(t *testing.T) {
		l := alice.NewSSOLogin("web")
		l.Code = "nope"
		if st, _ := alice.SSOToken(alice.SSOTokenForm(l)); st != http.StatusBadRequest {
			t.Fatalf("unknown: %d", st)
		}
	})
}

func TestIDTokenValidation(t *testing.T) {
	cases := []struct {
		name string
		m    fakeoidc.Mutation
		opt  func(*config.Config)
		ok   bool
	}{
		{"wrong nonce", func(_, c map[string]any) { c["nonce"] = "other" }, nil, false},
		{"no nonce", func(_, c map[string]any) { delete(c, "nonce") }, nil, false},
		{"wrong audience", func(_, c map[string]any) { c["aud"] = "other-client" }, nil, false},
		{"extra untrusted audience", func(_, c map[string]any) { c["aud"] = []string{fakeoidc.ClientID, "other"} }, nil, false},
		{"extra trusted audience", func(_, c map[string]any) { c["aud"] = []string{fakeoidc.ClientID, "api-1"} },
			func(c *config.Config) { c.SSO.AudienceTrusted = mustRe(`api-\d`) }, true},
		{"trusted audience is anchored", func(_, c map[string]any) { c["aud"] = []string{fakeoidc.ClientID, "xapi-1"} },
			func(c *config.Config) { c.SSO.AudienceTrusted = mustRe(`api-\d`) }, false},
		{"wrong azp", func(_, c map[string]any) { c["azp"] = "other" }, nil, false},
		{"wrong issuer", func(_, c map[string]any) { c["iss"] = "https://evil.example.com/" }, nil, false},
		{"issuer without the trailing slash", func(_, c map[string]any) { c["iss"] = strings.TrimSuffix(c["iss"].(string), "/") }, nil, false},
		{"expired", func(_, c map[string]any) { c["exp"] = time.Now().Add(-2 * time.Minute).Unix() }, nil, false},
		{"no exp", func(_, c map[string]any) { delete(c, "exp") }, nil, false},
		{"issued in the future", func(_, c map[string]any) { c["iat"] = time.Now().Add(5 * time.Minute).Unix() }, nil, false},
		{"issued long ago", func(_, c map[string]any) { c["iat"] = time.Now().Add(-time.Hour).Unix() }, nil, false},
		{"no sub", func(_, c map[string]any) { delete(c, "sub") }, nil, false},
		{"alg none", func(h, _ map[string]any) { h["alg"] = "none" }, nil, false},
		{"HS256 with the client secret", func(h, _ map[string]any) { h["alg"] = "HS256" }, nil, false},
		{"unknown kid", func(h, _ map[string]any) { h["kid"] = "unknown" }, nil, false},
		{"untouched", nil, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var opts []func(*config.Config)
			if tc.opt != nil {
				opts = append(opts, tc.opt)
			}
			s := newSSO(t, opts...)
			s.Clock.Set(time.Now())
			s.Provider.SetUser(user("sub-1", "alice@example.com"))
			s.Provider.Mutate(tc.m)
			c := s.NewClient("alice@example.com")
			if !tc.ok {
				providerFails(t, c)
				return
			}
			c.MustSSOLogin()
		})
	}
}

func TestHMACIDTokensOnlyWhenConfigured(t *testing.T) {
	s := newSSO(t, func(c *config.Config) { c.SSO.HMACIDTokens = true })
	s.Provider.SetAnnounceHMAC(true)
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	s.Provider.Mutate(func(h, _ map[string]any) { h["alg"] = "HS256"; delete(h, "kid") })
	s.NewClient("alice@example.com").MustSSOLogin()
}

func TestKeyRotation(t *testing.T) {
	s := newSSO(t)
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	c := s.NewClient("alice@example.com")
	c.MustSSOLogin()
	fetches := s.Provider.JWKSFetches.Load()
	// A new EC key, the old one dropped: the unknown kid makes wardend
	// fetch the keys again.
	s.Provider.RotateKey(true, true)
	s.Clock.Advance(time.Minute)
	c.MustSSOLogin()
	if got := s.Provider.JWKSFetches.Load(); got != fetches+1 {
		t.Fatalf("jwks fetches %d, want %d", got, fetches+1)
	}
	// Unknown kids do not make wardend fetch the keys on every login.
	s.Provider.Mutate(func(h, _ map[string]any) { h["kid"] = "nope" })
	providerFails(t, c)
	providerFails(t, c)
	if got := s.Provider.JWKSFetches.Load(); got > fetches+2 {
		t.Fatalf("jwks fetched %d times for unknown kids", got-fetches-1)
	}
}

func TestProviderErrors(t *testing.T) {
	t.Run("authorization refused", func(t *testing.T) {
		s := newSSO(t)
		s.Provider.SetAuthError("access_denied")
		providerFails(t, s.NewClient("alice@example.com"))
	})
	t.Run("wrong iss parameter", func(t *testing.T) {
		s := newSSO(t)
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		s.Provider.SetISSParameter(true, true)
		providerFails(t, s.NewClient("alice@example.com"))
	})
	t.Run("right iss parameter", func(t *testing.T) {
		s := newSSO(t)
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		s.Provider.SetISSParameter(true, false)
		s.NewClient("alice@example.com").MustSSOLogin()
	})
	// The provider's endpoints must be on the issuer's host and port unless
	// the operator listed their host: localhost and 127.0.0.1 are the same
	// server here, but different hosts to the check.
	otherHost := func(s *testutil.SSO) (base, hostPort string) {
		u, _ := url.Parse(s.Provider.Issuer())
		hostPort = "localhost:" + u.Port()
		u.Host = hostPort
		return u.String(), hostPort
	}
	t.Run("endpoints on another host", func(t *testing.T) {
		s := newSSO(t)
		base, _ := otherHost(s)
		s.Provider.SetEndpointBase(base)
		l := s.NewClient("a@example.com").SSOAuthorize("web")
		if l.Final.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status %d", l.Final.StatusCode)
		}
	})
	t.Run("endpoints on another port", func(t *testing.T) {
		s := newSSO(t)
		u, _ := url.Parse(s.Provider.Issuer())
		u.Host = u.Hostname() + ":1"
		s.Provider.SetEndpointBase(u.String())
		l := s.NewClient("a@example.com").SSOAuthorize("web")
		if l.Final.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status %d", l.Final.StatusCode)
		}
	})
	t.Run("endpoints on a listed host", func(t *testing.T) {
		s := newSSO(t)
		base, hostPort := otherHost(s)
		// The provider's port is known only now; the module reads the
		// setting at the first discovery.
		s.Config.SSO.EndpointHosts = []string{"login.example.com:443", hostPort}
		s.Provider.SetEndpointBase(base)
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		s.NewClient("alice@example.com").MustSSOLogin()
	})
	t.Run("discovery announces another issuer", func(t *testing.T) {
		s := newSSO(t)
		s.Provider.SetDiscoveryIssuer("https://evil.example.com/")
		l := s.NewClient("a@example.com").SSOAuthorize("web")
		if l.Final.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("status %d", l.Final.StatusCode)
		}
	})
	t.Run("client_secret_post", func(t *testing.T) {
		s := newSSO(t)
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		s.Provider.SetAuthPost(true)
		s.NewClient("alice@example.com").MustSSOLogin()
	})
	t.Run("email only in userinfo", func(t *testing.T) {
		s := newSSO(t)
		u := user("sub-1", "alice@example.com")
		u.EmailOnlyInUserinfo = true
		s.Provider.SetUser(u)
		s.NewClient("alice@example.com").MustSSOLogin()
	})
	t.Run("provider down", func(t *testing.T) {
		s := newSSO(t)
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		c := s.NewClient("alice@example.com")
		c.MustSSOLogin()
		s.Provider.SetDown(true)
		s.Clock.Advance(time.Minute)
		// Refresh keeps the session: 503, then works again.
		if st, _ := c.Refresh(); st != http.StatusServiceUnavailable {
			t.Fatalf("refresh with provider down: %d", st)
		}
		if l := c.SSOAuthorize("web"); l.Code != "" {
			t.Fatal("login with the provider down")
		}
		s.Provider.SetDown(false)
		if st, out := c.Refresh(); st != http.StatusOK {
			t.Fatalf("refresh after recovery: %d %v", st, out)
		}
	})
}

func TestEmailLinking(t *testing.T) {
	t.Run("match off: existing account is not taken over", func(t *testing.T) {
		s := newSSO(t)
		alice := s.NewUser("alice@example.com")
		s.Provider.SetUser(user("attacker-sub", "alice@example.com"))
		attacker := s.NewClient("alice@example.com")
		ssoFails(t, attacker)
		alice.MustLogin() // the password account still works
	})
	t.Run("match on: verified email links", func(t *testing.T) {
		s := newSSO(t, func(c *config.Config) { c.SSO.SignupsMatchEmail = true })
		alice := s.NewUser("alice@example.com")
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		out := alice.MustSSOLogin()
		if out["Key"] != alice.ProtectedKey {
			t.Fatalf("linked login: %v", out)
		}
		// A second identity with the same email cannot link too.
		s.Provider.SetUser(user("sub-2", "alice@example.com"))
		ssoFails(t, s.NewClient("alice@example.com"))
		// The first identity keeps working.
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		alice.MustSSOLogin()
	})
	t.Run("match on: email_verified false", func(t *testing.T) {
		s := newSSO(t, func(c *config.Config) { c.SSO.SignupsMatchEmail = true })
		s.NewUser("alice@example.com")
		u := user("sub-1", "alice@example.com")
		u.EmailVerified = fakeoidc.False
		s.Provider.SetUser(u)
		ssoFails(t, s.NewClient("alice@example.com"))
	})
	t.Run("match on: email_verified missing", func(t *testing.T) {
		s := newSSO(t, func(c *config.Config) { c.SSO.SignupsMatchEmail = true })
		s.NewUser("alice@example.com")
		u := user("sub-1", "alice@example.com")
		u.EmailVerified = nil
		s.Provider.SetUser(u)
		ssoFails(t, s.NewClient("alice@example.com"))
	})
	t.Run("match on: email_verified missing but allowed", func(t *testing.T) {
		s := newSSO(t, func(c *config.Config) {
			c.SSO.SignupsMatchEmail, c.SSO.AllowUnknownEmailVerification = true, true
		})
		s.NewUser("alice@example.com")
		u := user("sub-1", "alice@example.com")
		u.EmailVerified = nil
		s.Provider.SetUser(u)
		s.NewClient("alice@example.com").MustSSOLogin()
	})
	t.Run("new account needs a verified email", func(t *testing.T) {
		s := newSSO(t)
		u := user("sub-1", "alice@example.com")
		u.EmailVerified = fakeoidc.False
		s.Provider.SetUser(u)
		ssoFails(t, s.NewClient("alice@example.com"))
	})
	t.Run("provider email change keeps the account", func(t *testing.T) {
		s := newSSO(t)
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		alice := s.NewClient("alice@example.com")
		alice.MustSSOLogin()
		id := alice.UserID
		s.Provider.SetUser(user("sub-1", "alice.new@example.com"))
		alice.MustSSOLogin()
		var prof struct{ ID, Email string }
		alice.MustGetJSON("/api/accounts/profile", &prof)
		if prof.ID != id || prof.Email != "alice@example.com" {
			t.Fatalf("after provider email change: %+v", prof)
		}
	})
}

func TestSignups(t *testing.T) {
	t.Run("closed", func(t *testing.T) {
		s := newSSO(t, func(c *config.Config) { c.SSO.SignupsAllowed = false })
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		ssoFails(t, s.NewClient("alice@example.com"))
	})
	t.Run("closed but domain allowed", func(t *testing.T) {
		s := newSSO(t, func(c *config.Config) {
			c.SSO.SignupsAllowed, c.SignupsDomainsAllowed = false, []string{"example.com"}
		})
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		s.NewClient("alice@example.com").MustSSOLogin()
		s.Provider.SetUser(user("sub-2", "bob@example.org"))
		ssoFails(t, s.NewClient("bob@example.org"))
	})
}

// An unlinked account without keys is not a free placeholder: another
// identity with the same address does not take it over (match by email
// off), while its former identity may link again.
func TestUnlinkedKeylessAccountNotClaimable(t *testing.T) {
	s := newSSO(t)
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	alice := s.NewClient("alice@example.com")
	alice.MustSSOLogin() // a new account, no keys yet
	id := alice.UserID
	if ok, err := s.Deps.Store.UnlinkSSOIdentity(context.Background(), id, s.Clock.Now()); err != nil || !ok {
		t.Fatal(ok, err)
	}
	s.Provider.SetUser(user("sub-2", "alice@example.com"))
	ssoFails(t, s.NewClient("alice@example.com"))
	if _, err := s.Deps.Store.GetSSOIdentity(context.Background(), s.Provider.Issuer(), "sub-2"); err == nil {
		t.Fatal("another subject was linked to the unlinked account")
	}
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	again := s.NewClient("alice@example.com")
	again.MustSSOLogin()
	if again.UserID != id {
		t.Fatalf("former identity got account %s, want %s", again.UserID, id)
	}
}

// The address and email_verified come from one document: the ID token's
// verification never vouches for userinfo's address, nor the other way.
func TestEmailAndVerificationFromOneDocument(t *testing.T) {
	t.Run("email in the id token, verified only in userinfo", func(t *testing.T) {
		s := newSSO(t)
		s.Provider.SetUser(user("sub-1", "alice@example.com")) // userinfo says verified
		s.Provider.Mutate(func(_, c map[string]any) { delete(c, "email_verified") })
		ssoFails(t, s.NewClient("alice@example.com"))
	})
	t.Run("email only in userinfo, verified only in the id token", func(t *testing.T) {
		s := newSSO(t)
		u := user("sub-1", "alice@example.com")
		u.EmailOnlyInUserinfo, u.EmailVerified = true, nil
		s.Provider.SetUser(u)
		s.Provider.Mutate(func(_, c map[string]any) { c["email_verified"] = true })
		ssoFails(t, s.NewClient("alice@example.com"))
	})
	t.Run("userinfo cannot replace the id token's address", func(t *testing.T) {
		s := newSSO(t)
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		s.Provider.MutateUserinfo(func(c map[string]any) { c["email"] = "mallory@example.com" })
		c := s.NewClient("alice@example.com")
		c.MustSSOLogin()
		var prof struct{ Email string }
		c.MustGetJSON("/api/accounts/profile", &prof)
		if prof.Email != "alice@example.com" {
			t.Fatalf("account email %q", prof.Email)
		}
	})
	t.Run("both in userinfo", func(t *testing.T) {
		s := newSSO(t)
		u := user("sub-1", "alice@example.com")
		u.EmailOnlyInUserinfo = true
		s.Provider.SetUser(u)
		s.NewClient("alice@example.com").MustSSOLogin()
	})
}

func TestSSOOnlyRefusesBypasses(t *testing.T) {
	s := newSSO(t, func(c *config.Config) { c.SSO.Only = true })
	pw := s.NewClient("old@example.com")
	if st, out := pw.Login(); st != http.StatusBadRequest || errDesc(out) == "" {
		t.Fatalf("password grant: %d %v", st, out)
	}
	// Registration is closed.
	if st := pw.PostJSON("/identity/accounts/register/send-verification-email",
		map[string]any{"email": "new@example.com", "name": "n"}, nil); st != http.StatusBadRequest {
		t.Fatalf("send-verification-email: %d", st)
	}
	if st := pw.PostJSON("/identity/accounts/register/finish", pw.RegisterBody("x"), nil); st != http.StatusBadRequest {
		t.Fatalf("register/finish: %d", st)
	}
	// Passkey login.
	if st := pw.GetJSON("/identity/accounts/webauthn/assertion-options", nil); st/100 == 2 {
		t.Fatalf("passkey assertion options: %d", st)
	}
	f := pw.LoginForm()
	f.Set("grant_type", "webauthn")
	if st, _ := pw.Token(f); st != http.StatusBadRequest {
		t.Fatalf("webauthn grant: %d", st)
	}
	// SSO itself works.
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	alice := s.NewClient("alice@example.com")
	alice.MustSSOLogin()
	alice.MustSetSSOPassword()
	// The password set through SSO does not open a password login.
	if st, _ := alice.Login(); st != http.StatusBadRequest {
		t.Fatalf("password login of an SSO account: %d", st)
	}
	// Nor does its personal API key: a long-lived credential the provider
	// never sees would outlive a revocation there and an unlink.
	var k struct{ APIKey string }
	alice.MustPostJSON("/api/accounts/api-key", map[string]any{"masterPasswordHash": alice.PasswordHash()}, &k)
	if st, out := alice.Token(url.Values{"grant_type": {"client_credentials"}, "scope": {"api"},
		"client_id": {"user." + alice.UserID}, "client_secret": {k.APIKey}, "deviceType": {"8"},
		"deviceIdentifier": {alice.DeviceID}, "deviceName": {"cli"}}); st != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("api key login under SSO-only: %d %v", st, out)
	}
	// Nor can the account create a passkey.
	if st := alice.PostJSON("/api/webauthn/attestation-options", map[string]any{"masterPasswordHash": alice.PasswordHash()}, nil); st/100 == 2 {
		t.Fatalf("passkey attestation options: %d", st)
	}
	var cfg struct {
		Settings struct{ DisableUserRegistration bool }
	}
	alice.MustGetJSON("/api/config", &cfg)
	if !cfg.Settings.DisableUserRegistration {
		t.Fatalf("config: %+v", cfg)
	}
}

func TestSSOOnlySwitchEndsPasswordSessions(t *testing.T) {
	s := newSSO(t)
	alice := s.NewUser("alice@example.com")
	s.Config.SSO.Only = true
	if st, _ := alice.Refresh(); st != http.StatusBadRequest {
		t.Fatalf("refresh of a password session under SSO-only: %d", st)
	}
}

// F5: under SSO-only with match by email off, an account that was never
// linked cannot log in at all; with match by email on it links on its
// first SSO login and keeps its vault. The docs and the startup warning
// say so.
func TestSSOOnlyLegacyAccountNeedsMatchByEmail(t *testing.T) {
	for _, match := range []bool{false, true} {
		s := newSSO(t, func(c *config.Config) { c.SSO.Only = true; c.SSO.SignupsMatchEmail = match })
		s.Provider.SetUser(user("sub-1", "legacy@example.com"))
		s.Config.SSO.Only = false
		legacy := s.NewUser("legacy@example.com") // registered with a password before the switch
		s.Config.SSO.Only = true
		if st, _ := legacy.Login(); st != http.StatusBadRequest {
			t.Fatalf("match %v: password login under SSO-only: %d", match, st)
		}
		l := legacy.SSOAuthorize("web")
		st, out := legacy.SSOToken(legacy.SSOTokenForm(l))
		if !match {
			if st != http.StatusBadRequest || errDesc(out) != msgFailed {
				t.Fatalf("match off: SSO login of an unlinked account: %d %v", st, out)
			}
			continue
		}
		if st != http.StatusOK || out["Key"] != legacy.ProtectedKey {
			t.Fatalf("match on: SSO login of an unlinked account: %d %v", st, out)
		}
	}
}

// F7: with SSO signups closed and mail off, an emergency-access invitation
// (which any user can send to any address) does not let the address sign
// up through SSO; an admin invitation does.
func TestEmergencyInvitationDoesNotOpenSSOSignups(t *testing.T) {
	s := newSSO(t, func(c *config.Config) { c.SSO.SignupsAllowed = false })
	mallory := s.NewUser("mallory@example.com")
	if st := mallory.PostJSON("/api/emergency-access/invite",
		map[string]any{"email": "victim@example.com", "type": 0, "waitTimeDays": 1}, nil); st/100 != 2 {
		t.Fatalf("emergency invite: %d", st)
	}
	// Older versions also wrote an invitation row of origin 'emergency' for
	// it; such a row left in the database does not count either.
	if _, err := s.Deps.Store.DB().Exec(`INSERT INTO invitations (email, origin) VALUES ('victim@example.com', 'emergency')`); err != nil {
		t.Fatal(err)
	}
	s.Provider.SetUser(user("sub-v", "victim@example.com"))
	victim := s.NewClient("victim@example.com")
	ssoFails(t, victim)
	// An admin invitation of the same address opens it.
	if err := s.Deps.Store.AddInvitation(context.Background(), "victim@example.com"); err != nil {
		t.Fatal(err)
	}
	victim.MustSSOLogin()
}

// N2: the provider's email must be a valid address (it may become the
// account's email and key salt); one with CR LF or no "@" is refused.
func TestProviderEmailMustBeValid(t *testing.T) {
	for _, bad := range []string{"alice@example.com\r\nBcc: x@example.com", "not-an-address", "a b@example.com"} {
		s := newSSO(t)
		s.Provider.SetUser(user("sub-1", bad))
		providerFails(t, s.NewClient("alice@example.com"))
	}
}

// F9: the purge of completed logins runs also with SSO off, so rows from
// before the switch (with sealed provider tokens) do not stay forever.
func TestSSOAuthPurgedWithSSOOff(t *testing.T) {
	srv := testutil.NewServer(t)
	for _, n := range srv.Deps.Jobs.Names() {
		if n == "sso-auth-purge" {
			return
		}
	}
	t.Fatalf("no sso-auth-purge job with SSO off: %v", srv.Deps.Jobs.Names())
}

func TestDisabledSSORefusesEverything(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewClient("alice@example.com")
	f := url.Values{"grant_type": {"authorization_code"}, "code": {"x"}, "code_verifier": {"y"}, "client_id": {"web"},
		"deviceType": {"9"}, "deviceIdentifier": {c.DeviceID}, "deviceName": {"t"}}
	if st, out := c.Token(f); st != http.StatusBadRequest {
		t.Fatalf("grant: %d %v", st, out)
	}
	for _, p := range []string{"/identity/sso/prevalidate", "/identity/connect/authorize", "/identity/connect/oidc-signin"} {
		resp, err := srv.Client().Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode/100 == 2 || resp.StatusCode/100 == 3 {
			t.Fatalf("%s: %d", p, resp.StatusCode)
		}
	}
}

func TestSessionFollowsProvider(t *testing.T) {
	t.Run("provider revokes", func(t *testing.T) {
		s := newSSO(t)
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		c := s.NewClient("alice@example.com")
		c.MustSSOLogin()
		if st, _ := c.Refresh(); st != http.StatusOK {
			t.Fatalf("refresh: %d", st)
		}
		s.Provider.RevokeRefresh()
		s.Clock.Advance(time.Minute)
		if st, _ := c.Refresh(); st != http.StatusBadRequest {
			t.Fatalf("refresh after provider logout: %d", st)
		}
	})
	t.Run("rotating refresh tokens", func(t *testing.T) {
		s := newSSO(t)
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		s.Provider.SetRotateRefresh(true)
		c := s.NewClient("alice@example.com")
		c.MustSSOLogin()
		for i := range 3 {
			s.Clock.Advance(time.Minute)
			if st, out := c.Refresh(); st != http.StatusOK {
				t.Fatalf("refresh %d: %d %v", i, st, out)
			}
		}
	})
	t.Run("no refresh token: access token until expiry", func(t *testing.T) {
		s := newSSO(t)
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		s.Provider.SetNoRefreshToken(true)
		c := s.NewClient("alice@example.com")
		c.MustSSOLogin()
		if st, _ := c.Refresh(); st != http.StatusOK {
			t.Fatalf("refresh: %d", st)
		}
		s.Clock.Advance(6 * time.Minute)
		if st, _ := c.Refresh(); st != http.StatusBadRequest {
			t.Fatalf("refresh after the provider token expired: %d", st)
		}
	})
	t.Run("auth only", func(t *testing.T) {
		s := newSSO(t, func(c *config.Config) { c.SSO.AuthOnlyNotSession = true })
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		c := s.NewClient("alice@example.com")
		c.MustSSOLogin()
		s.Provider.RevokeRefresh()
		s.Provider.SetDown(true)
		if st, _ := c.Refresh(); st != http.StatusOK {
			t.Fatalf("refresh: %d", st)
		}
	})
	t.Run("unlinked", func(t *testing.T) {
		s := newSSO(t)
		s.Provider.SetUser(user("sub-1", "alice@example.com"))
		c := s.NewClient("alice@example.com")
		c.MustSSOLogin()
		if ok, err := s.Deps.Store.UnlinkSSOIdentity(context.Background(), c.UserID, s.Clock.Now()); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if st, _ := c.Refresh(); st != http.StatusBadRequest {
			t.Fatalf("refresh after unlink: %d", st)
		}
	})
}

func TestAccountDeletionRemovesLink(t *testing.T) {
	s := newSSO(t)
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	alice := s.NewClient("alice@example.com")
	alice.MustSSOLogin()
	alice.MustSetSSOPassword()
	old := alice.UserID
	if st := alice.Delete("/api/accounts", map[string]any{"masterPasswordHash": alice.PasswordHash()}); st/100 != 2 {
		t.Fatalf("delete: %d", st)
	}
	if _, err := s.Deps.Store.GetSSOIdentity(context.Background(), s.Provider.Issuer(), "sub-1"); err == nil {
		t.Fatal("link survived the account")
	}
	// The identity's next login is a first one: a new, empty account.
	alice.MustSSOLogin()
	if alice.UserID == old {
		t.Fatal("same account id")
	}
}

func TestTwoFactorAfterSSO(t *testing.T) {
	s := newSSO(t, func(c *config.Config) { c.SSO.SignupsMatchEmail = true })
	alice := s.NewUser("alice@example.com")
	var got struct {
		Authenticator         struct{ Key string }
		UserVerificationToken string
	}
	alice.MustPostJSON("/api/two-factor/get-authenticator", map[string]any{"masterPasswordHash": alice.PasswordHash()}, &got)
	alice.MustPutJSON("/api/two-factor/authenticator", map[string]any{"key": got.Authenticator.Key,
		"token": testutil.TOTP(got.Authenticator.Key, s.Clock.Now()), "userVerificationToken": got.UserVerificationToken}, nil)

	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	l := alice.SSOAuthorize("web")
	st, out := alice.SSOToken(alice.SSOTokenForm(l))
	if st != http.StatusBadRequest || out["TwoFactorProviders2"] == nil {
		t.Fatalf("want 2FA, got %d %v", st, out)
	}
	if _, ok := out["SsoEmail2faSessionToken"].(string); !ok {
		t.Fatalf("no SsoEmail2faSessionToken: %v", out)
	}
	s.Clock.Advance(30 * time.Second)
	f := alice.SSOTokenForm(l)
	f.Set("twoFactorProvider", "0")
	f.Set("twoFactorToken", testutil.TOTP(got.Authenticator.Key, s.Clock.Now()))
	if st, out := alice.SSOToken(f); st != http.StatusOK {
		t.Fatalf("with 2FA: %d %v", st, out)
	}
}

func TestSetPasswordGuards(t *testing.T) {
	s := newSSO(t)
	pw := s.NewUser("pw@example.com")
	if st := pw.PostJSON("/api/accounts/set-password", pw.SetSSOPasswordBody(), nil); st != http.StatusBadRequest {
		t.Fatalf("password account: %d", st)
	}
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	alice := s.NewClient("alice@example.com")
	alice.MustSSOLogin()
	body := alice.SetSSOPasswordBody()
	body["masterPasswordAuthentication"].(map[string]any)["salt"] = "other@example.com"
	if st := alice.PostJSON("/api/accounts/set-password", body, nil); st/100 == 2 {
		t.Fatalf("wrong salt: %d", st)
	}
	body = alice.SetSSOPasswordBody()
	delete(body, "accountKeys")
	if st := alice.PostJSON("/api/accounts/set-password", body, nil); st/100 == 2 {
		t.Fatalf("no keys: %d", st)
	}
	// Legacy shape.
	legacy := map[string]any{
		"masterPasswordHash": alice.PasswordHash(), "key": alice.ProtectedKey,
		"keys": map[string]any{"publicKey": alice.PublicKey, "encryptedPrivateKey": alice.EncPrivateKey},
		"kdf":  0, "kdfIterations": alice.KDFIter, "orgIdentifier": "x",
	}
	if st := alice.PostJSON("/api/accounts/set-password", legacy, nil); st != http.StatusOK {
		t.Fatalf("legacy set-password: %d", st)
	}
	alice.MustSSOLogin()
}

func TestFakeOrganization(t *testing.T) {
	s := newSSO(t, func(c *config.Config) {
		c.SSO.MasterPasswordPolicy = map[string]any{"minLength": 14, "requireUpper": true}
	})
	anon := s.NewClient("x@example.com")
	var ver struct {
		Data []struct{ OrganizationIdentifier string }
	}
	if st := anon.PostJSON("/api/organizations/domain/sso/verified", map[string]any{"email": "x@example.com"}, &ver); st != http.StatusOK ||
		len(ver.Data) != 1 || ver.Data[0].OrganizationIdentifier != "00000000-01DC-01DC-01DC-000000000000" {
		t.Fatalf("sso/verified: %d %+v", st, ver)
	}
	var pre struct{ Token string }
	anon.MustGetJSON("/identity/sso/prevalidate?domainHint=x", &pre)
	if pre.Token == "" {
		t.Fatal("prevalidate: no token")
	}
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	alice := s.NewClient("alice@example.com")
	out := alice.MustSSOLogin()
	if p, _ := out["MasterPasswordPolicy"].(map[string]any); p["minLength"] != float64(14) {
		t.Fatalf("login policy: %v", out["MasterPasswordPolicy"])
	}
	base := "/api/organizations/00000000-01DC-01DC-01DC-000000000000"
	var ae struct {
		ID                   string
		ResetPasswordEnabled bool
	}
	alice.MustGetJSON(base+"/auto-enroll-status", &ae)
	if ae.ID == "" || ae.ResetPasswordEnabled {
		t.Fatalf("auto-enroll-status %+v", ae)
	}
	var pol struct{ Data map[string]any }
	alice.MustGetJSON(base+"/policies/master-password", &pol)
	if pol.Data["minLength"] != float64(14) {
		t.Fatalf("policy %+v", pol)
	}
	var key struct{ PublicKey string }
	alice.MustGetJSON(base+"/public-key", &key)
	if key.PublicKey == "" {
		t.Fatal("no org public key")
	}
}

// WARDEND_SSO_MAX_AGE and WARDEND_SSO_ACR_VALUES are sent in the
// authorization request and enforced on the ID token: a provider that leaves
// the claim out, or answers with a stale authentication or another context
// class, fails the login with the generic error.
func TestAuthContextEnforced(t *testing.T) {
	maxAge := func(d time.Duration) func(*config.Config) {
		return func(c *config.Config) { c.SSO.MaxAge, c.SSO.MaxAgeSet = d, true }
	}
	acr := func(v ...string) func(*config.Config) { return func(c *config.Config) { c.SSO.ACRValues = v } }
	authAge := func(d time.Duration) func(*fakeoidc.Provider) { return func(p *fakeoidc.Provider) { p.SetAuthTime(d) } }
	sendACR := func(v string) func(*fakeoidc.Provider) { return func(p *fakeoidc.Provider) { p.SetACR(v) } }
	cases := []struct {
		name string
		opts []func(*config.Config)
		prov []func(*fakeoidc.Provider)
		ok   bool
	}{
		{"max age: auth_time missing", []func(*config.Config){maxAge(time.Hour)}, nil, false},
		{"max age: stale", []func(*config.Config){maxAge(time.Hour)}, []func(*fakeoidc.Provider){authAge(2 * time.Hour)}, false},
		{"max age: beyond the clock leeway", []func(*config.Config){maxAge(time.Hour)}, []func(*fakeoidc.Provider){authAge(time.Hour + 2*time.Minute)}, false},
		{"max age: within the clock leeway", []func(*config.Config){maxAge(time.Hour)}, []func(*fakeoidc.Provider){authAge(time.Hour + 30*time.Second)}, true},
		{"max age: in the future", []func(*config.Config){maxAge(time.Hour)}, []func(*fakeoidc.Provider){authAge(-5 * time.Minute)}, false},
		{"max age: wrong type", []func(*config.Config){maxAge(time.Hour)},
			[]func(*fakeoidc.Provider){func(p *fakeoidc.Provider) {
				p.Mutate(func(_, c map[string]any) { c["auth_time"] = "yesterday" })
			}}, false},
		{"max age: recent", []func(*config.Config){maxAge(time.Hour)}, []func(*fakeoidc.Provider){authAge(10 * time.Minute)}, true},
		{"max age zero: fresh login", []func(*config.Config){maxAge(0)}, []func(*fakeoidc.Provider){authAge(20 * time.Second)}, true},
		{"max age zero: earlier login", []func(*config.Config){maxAge(0)}, []func(*fakeoidc.Provider){authAge(5 * time.Minute)}, false},
		{"acr: missing", []func(*config.Config){acr("mfa", "phr")}, nil, false},
		{"acr: wrong", []func(*config.Config){acr("mfa", "phr")}, []func(*fakeoidc.Provider){sendACR("pwd")}, false},
		{"acr: wrong type", []func(*config.Config){acr("mfa")},
			[]func(*fakeoidc.Provider){func(p *fakeoidc.Provider) {
				p.Mutate(func(_, c map[string]any) { c["acr"] = []string{"mfa"} })
			}}, false},
		{"acr: right", []func(*config.Config){acr("mfa", "phr")}, []func(*fakeoidc.Provider){sendACR("phr")}, true},
		{"both right", []func(*config.Config){maxAge(time.Hour), acr("mfa")}, []func(*fakeoidc.Provider){authAge(time.Minute), sendACR("mfa")}, true},
		{"both: acr wrong", []func(*config.Config){maxAge(time.Hour), acr("mfa")}, []func(*fakeoidc.Provider){authAge(time.Minute), sendACR("pwd")}, false},
		{"neither set: claims not required", nil, nil, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := newSSO(t, tc.opts...)
			s.Clock.Set(time.Now())
			s.Provider.SetUser(user("sub-1", "alice@example.com"))
			for _, f := range tc.prov {
				f(s.Provider)
			}
			c := s.NewClient("alice@example.com")
			if !tc.ok {
				providerFails(t, c)
			} else {
				c.MustSSOLogin()
			}
			// The parameters go out whether or not the provider honours them.
			q := s.Provider.LastAuthorize()
			wantMax := ""
			if s.Config.SSO.MaxAgeSet {
				wantMax = strconv.Itoa(int(s.Config.SSO.MaxAge / time.Second))
			}
			wantACR := strings.Join(s.Config.SSO.ACRValues, " ")
			if q.Get("max_age") != wantMax || q.Get("acr_values") != wantACR || q.Has("max_age") != s.Config.SSO.MaxAgeSet {
				t.Fatalf("authorization request: max_age %q acr_values %q", q.Get("max_age"), q.Get("acr_values"))
			}
		})
	}
}

// Extra parameters still pass through when the explicit settings are unset.
func TestAuthorizeExtraParamsPassThrough(t *testing.T) {
	s := newSSO(t, func(c *config.Config) {
		c.SSO.AuthorizeExtraParams = url.Values{"max_age": {"60"}, "prompt": {"login"}}
	})
	s.Provider.SetUser(user("sub-1", "alice@example.com"))
	s.NewClient("alice@example.com").MustSSOLogin()
	if q := s.Provider.LastAuthorize(); q.Get("max_age") != "60" || q.Get("prompt") != "login" {
		t.Fatalf("authorization request: %v", q)
	}
}

// A max_age or acr_values in the extra parameters is still sent, and the
// startup log says that nothing checks it.
func TestExtraParamsAuthContextWarning(t *testing.T) {
	var buf logBuf
	testutil.NewServerWith(t, testutil.Options{Log: slog.New(slog.NewTextHandler(&buf, nil))}, func(c *config.Config) {
		c.SSO = config.SSO{Enabled: true, SignupsAllowed: true, Authority: "http://127.0.0.1:9/app/",
			ClientID: fakeoidc.ClientID, ClientSecret: fakeoidc.ClientSecret, Scopes: []string{"offline_access"}, PKCE: true,
			CacheExpiration:      config.Default().SSO.CacheExpiration,
			AuthorizeExtraParams: url.Values{"max_age": {"60"}, "acr_values": {"mfa"}}}
	})
	out := buf.String()
	for _, want := range []string{"sends max_age but the ID token is not checked against it; use WARDEND_SSO_MAX_AGE",
		"sends acr_values but the ID token is not checked against it; use WARDEND_SSO_ACR_VALUES"} {
		if !strings.Contains(out, want) {
			t.Errorf("no warning %q in\n%s", want, out)
		}
	}
}

type logBuf struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *logBuf) Write(p []byte) (int, error) { l.mu.Lock(); defer l.mu.Unlock(); return l.b.Write(p) }

func (l *logBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }
