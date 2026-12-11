package testutil

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/testutil/fakeoidc"
)

// SSO is a test server with SSO enabled against a fake OIDC provider.
//
//	s := testutil.NewSSOServer(t)                 // issuer with a path and a trailing slash
//	s.Provider.SetUser(fakeoidc.User{Subject: "s1", Email: "a@example.com", EmailVerified: fakeoidc.True})
//	alice := s.NewClient("a@example.com")
//	alice.MustSSOLogin()                           // browser flow + authorization_code grant
//	alice.MustSetSSOPassword()                     // first master password of the new account
type SSO struct {
	*Server
	Provider     *fakeoidc.Provider
	ProviderHTTP *httptest.Server
}

// NewSSOServer starts a fake provider and a server configured for it (SSO
// enabled, not SSO-only, match by email off). opts adjust the config after
// the SSO defaults.
func NewSSOServer(t testing.TB, opts ...func(*config.Config)) *SSO {
	t.Helper()
	p := fakeoidc.New()
	ps := httptest.NewServer(p)
	t.Cleanup(ps.Close)
	p.SetIssuer(ps.URL + "/application/o/wardend/")
	all := append([]func(*config.Config){func(c *config.Config) {
		c.SSO = config.SSO{
			Enabled: true, SignupsAllowed: true, Authority: p.Issuer(),
			ClientID: fakeoidc.ClientID, ClientSecret: fakeoidc.ClientSecret,
			Scopes: []string{"email", "profile", "offline_access"}, PKCE: true,
			CacheExpiration: config.Default().SSO.CacheExpiration,
		}
	}}, opts...)
	srv := NewServer(t, all...)
	p.SetClock(srv.Clock.Now)
	return &SSO{Server: srv, Provider: p, ProviderHTTP: ps}
}

// SSOLogin is one login through the browser part of the flow.
type SSOLogin struct {
	ClientID, RedirectURI string
	State, Verifier       string
	Code                  string // wardend's one-time code, "" when the flow did not reach the client
	Error                 string // the error wardend sent the client back with (RFC 6749 4.1.2.1)
	ReturnedState         string
	Final                 *http.Response // the last response of the browser part (body closed)
	Jar                   http.CookieJar
}

// NewSSOLogin prepares a login as clientID with its usual redirect URI.
func (c *Client) NewSSOLogin(clientID string) *SSOLogin {
	redirect := map[string]string{
		"web": strings.TrimRight(c.Srv.Config.Domain, "/") + "/sso-connector.html", "browser": strings.TrimRight(c.Srv.Config.Domain, "/") + "/sso-connector.html",
		"desktop": "bitwarden://sso-callback", "mobile": "bitwarden://sso-callback", "cli": "http://localhost:8065",
	}[clientID]
	jar, _ := cookiejar.New(nil)
	return &SSOLogin{ClientID: clientID, RedirectURI: redirect, State: crypto.RandomAlnum(64) + "_identifier=00000000-01DC-01DC-01DC-000000000000",
		Verifier: crypto.RandomToken(32), Jar: jar}
}

// Challenge is the S256 PKCE challenge of the login's verifier.
func (l *SSOLogin) Challenge() string {
	sum := sha256.Sum256([]byte(l.Verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// AuthorizeURL is the URL the client opens.
func (c *Client) AuthorizeURL(l *SSOLogin) string {
	q := url.Values{"client_id": {l.ClientID}, "redirect_uri": {l.RedirectURI}, "response_type": {"code"},
		"scope": {"api offline_access"}, "state": {l.State}, "code_challenge": {l.Challenge()},
		"code_challenge_method": {"S256"}, "response_mode": {"query"}, "domain_hint": {"x"}, "ssoToken": {"x"}}
	return strings.TrimRight(c.Srv.Config.Domain, "/") + "/identity/connect/authorize?" + q.Encode()
}

// browser follows redirects like a browser until it reaches the client's
// redirect URI. Requests to the configured domain go to the test server.
func (c *Client) browser(l *SSOLogin) *http.Client {
	dom := c.Srv.Config.DomainURL.Host
	srvURL, _ := url.Parse(c.Srv.URL)
	base := c.Srv.Client().Transport
	return &http.Client{
		Jar: l.Jar,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Host == dom {
				r = r.Clone(r.Context())
				r.URL.Host, r.Host = srvURL.Host, srvURL.Host
			}
			return base.RoundTrip(r)
		}),
		CheckRedirect: func(r *http.Request, _ []*http.Request) error {
			if strings.HasPrefix(r.URL.String(), l.RedirectURI) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Browse runs the browser part from the authorize URL u and records where
// it ended.
func (c *Client) Browse(l *SSOLogin, u string) *SSOLogin {
	c.T.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, u, http.NoBody)
	if err != nil {
		c.T.Fatal(err)
	}
	resp, err := c.browser(l).Do(req)
	if err != nil {
		c.T.Fatalf("sso browser: %v", err)
	}
	resp.Body.Close()
	l.Final = resp
	if loc, err := resp.Location(); err == nil && strings.HasPrefix(loc.String(), l.RedirectURI) {
		l.Code, l.Error, l.ReturnedState = loc.Query().Get("code"), loc.Query().Get("error"), loc.Query().Get("state")
	}
	return l
}

// SSOAuthorize runs the browser part of a login as clientID.
func (c *Client) SSOAuthorize(clientID string) *SSOLogin {
	l := c.NewSSOLogin(clientID)
	return c.Browse(l, c.AuthorizeURL(l))
}

// SSOTokenForm is the authorization_code grant form of a login.
func (c *Client) SSOTokenForm(l *SSOLogin) url.Values {
	return url.Values{
		"grant_type": {"authorization_code"}, "code": {l.Code}, "code_verifier": {l.Verifier},
		"redirect_uri": {l.RedirectURI}, "client_id": {l.ClientID}, "scope": {"api offline_access"},
		"deviceType": {fmt.Sprint(c.DeviceType)}, "deviceIdentifier": {c.DeviceID}, "deviceName": {"test"},
	}
}

// SSOToken redeems a login's code and stores the tokens on success.
func (c *Client) SSOToken(form url.Values) (status int, out map[string]any) {
	c.T.Helper()
	st, out := c.Token(form)
	if st == http.StatusOK {
		c.AccessToken, _ = out["access_token"].(string)
		c.RefreshToken, _ = out["refresh_token"].(string)
		var p struct {
			ID string `json:"id"`
		}
		if c.GetJSON("/api/accounts/profile", &p) == http.StatusOK {
			c.UserID = p.ID
		}
	}
	return st, out
}

// SSOLoginFull runs a whole login as the web client.
func (c *Client) SSOLoginFull() (status int, out map[string]any) {
	c.T.Helper()
	l := c.SSOAuthorize("web")
	if l.Code == "" {
		c.T.Fatalf("sso: no code; browser ended with %d at %v", l.Final.StatusCode, l.Final.Header.Get("Location"))
	}
	return c.SSOToken(c.SSOTokenForm(l))
}

// MustSSOLogin logs in through SSO or fails the test.
func (c *Client) MustSSOLogin() map[string]any {
	c.T.Helper()
	st, out := c.SSOLoginFull()
	if st != http.StatusOK {
		c.T.Fatalf("sso login %s: status %d: %v", c.Email, st, out)
	}
	return out
}

// SetSSOPasswordBody is the current set-password body of this client's keys.
func (c *Client) SetSSOPasswordBody() map[string]any {
	kdf := map[string]any{"kdfType": 0, "iterations": c.KDFIter}
	return map[string]any{
		"masterPasswordAuthentication": map[string]any{"kdf": kdf, "salt": c.Email, "masterPasswordAuthenticationHash": c.PasswordHash()},
		"masterPasswordUnlock":         map[string]any{"kdf": kdf, "salt": c.Email, "masterKeyWrappedUserKey": c.ProtectedKey},
		"accountKeys":                  map[string]any{"userKeyEncryptedAccountPrivateKey": c.EncPrivateKey, "accountPublicKey": c.PublicKey},
		"masterPasswordHint":           nil,
		"orgIdentifier":                "00000000-01DC-01DC-01DC-000000000000",
	}
}

// MustSetSSOPassword sets the first master password of an SSO account.
func (c *Client) MustSetSSOPassword() {
	c.T.Helper()
	if st := c.PostJSON("/api/accounts/set-password", c.SetSSOPasswordBody(), nil); st != http.StatusOK {
		c.T.Fatalf("set-password: status %d", st)
	}
}
