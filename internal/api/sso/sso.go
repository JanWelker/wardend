// Package sso implements single sign-on through an OpenID Connect provider,
// following vaultwarden's model: the provider authenticates the user, the
// vault stays encrypted with the master password, which a new SSO user sets
// on the first login (POST /api/accounts/set-password).
//
// The flow, for every official client:
//
//  1. The client opens GET /identity/connect/authorize with its client_id,
//     redirect_uri (one of the official clients', see allowedRedirect),
//     state and PKCE challenge. wardend stores the login (sso_auth), sets a
//     browser binding cookie and redirects to the provider with its own
//     state, nonce and PKCE verifier.
//  2. The provider redirects to GET /identity/connect/oidc-signin. wardend
//     checks state and cookie, redeems the provider's code, validates the
//     ID token and redirects to the client's redirect_uri with a one-time
//     code of its own and the client's state.
//  3. The client redeems that code with its PKCE verifier on the token
//     endpoint (grant_type=authorization_code, grant.go); wardend links or
//     creates the account, runs its own two-step login and issues tokens.
//
// Deliberate differences from vaultwarden: the provider's code never leaves
// wardend (the client gets a code of wardend's own), wardend keeps its own
// PKCE pair towards the provider instead of forwarding the client's, the
// callback redeems the provider code at once, and provider tokens are stored
// sealed. See docs/differences.md.
package sso

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// FakeOrgID is the organization identifier wardend hands the clients for
// SSO, as vaultwarden: there is one instance-wide provider, not one per
// organization, but the clients need an identifier to start the flow.
const FakeOrgID = "00000000-01DC-01DC-01DC-000000000000"

const (
	// authLifetime bounds a login from authorize to the token grant.
	authLifetime  = 10 * time.Minute
	bindingCookie = "WARDEND_SSO_BINDING"
	// maxPending bounds the logins in flight (rows of sso_auth).
	maxPending = 10_000
)

type handler struct {
	d *app.Deps
	p *provider // nil when SSO is disabled
	r *refresher
}

// Register adds the SSO routes. They exist whether or not SSO is enabled and
// answer "not available" when it is not.
func Register(r *httpx.Router, d *app.Deps) error {
	h := &handler{d: d}
	c := &d.Config.SSO
	if c.Enabled {
		h.p = newProvider(c, d.Config.SSOCallbackURL(), d.Clock, d.Log)
		h.r = newRefresher(d.Clock)
		if !c.AuthOnlyNotSession && !contains(c.Scopes, "offline_access") {
			d.Log.Warn("sso: WARDEND_SSO_SCOPES has no offline_access: without a provider refresh token a session ends when the provider's access token expires (or set WARDEND_SSO_AUTH_ONLY_NOT_SESSION=true)")
		}
		d.Jobs.Every("sso-auth-purge", 5*time.Minute, func(ctx context.Context) error {
			_, err := d.Store.PurgeSSOAuth(ctx, d.Now().Add(-authLifetime))
			return err
		})
	}
	unauth := r.With(httpx.RateLimitIP(d.Limits.Unauth))
	unauth.Handle("GET /identity/sso/prevalidate", h.prevalidate)
	unauth.Handle("GET /identity/connect/authorize", h.authorize)
	unauth.Handle("GET /identity/connect/oidc-signin", h.callback)
	d.Hooks.RegisterGrant("authorization_code", h.grant)
	d.Hooks.SetSSOSessions(h)

	a := r.With(d.RequireAuth())
	a.Handle("POST /api/accounts/set-password", h.setPassword)
	const fake = "/api/organizations/" + FakeOrgID
	a.Handle("GET "+fake+"/auto-enroll-status", h.fakeAutoEnroll)
	a.Handle("GET "+fake+"/policies/master-password", h.fakeMasterPasswordPolicy)
	a.Handle("GET "+fake+"/public-key", h.fakeOrgKey)
	a.Handle("GET "+fake+"/keys", h.fakeOrgKey)
	return nil
}

func (h *handler) enabled() bool { return h.p != nil }

var errNotAvailable = httpx.BadRequest("SSO sign-in is not available")

// prevalidate answers the clients' pre-check. The token is opaque to them
// and comes back in the authorize request as ssoToken, where it is ignored
// (as vaultwarden): the authorize request carries its own proofs.
func (h *handler) prevalidate(w http.ResponseWriter, _ *http.Request) error {
	if !h.enabled() {
		return errNotAvailable
	}
	return httpx.JSON(w, map[string]any{"token": crypto.RandomToken(16)})
}

// allowedRedirect is the redirect URI allowlist of the official clients
// (bitwarden/server StaticClientStore): the web vault's connector page for
// web and browser, the custom scheme for desktop and mobile, and localhost
// ports 8065-8070 for the CLI and desktop builds without the scheme.
// Anything else is refused: no open redirect.
func (h *handler) allowedRedirect(clientID, uri string) bool {
	return allowedRedirectWithDomain(h.d.Config.Domain, clientID, uri)
}

func allowedRedirectWithDomain(domain, clientID, uri string) bool {
	localhost := false
	if p, ok := strings.CutPrefix(uri, "http://localhost:"); ok {
		n, err := strconv.Atoi(p)
		localhost = err == nil && n >= 8065 && n <= 8070 && strconv.Itoa(n) == p
	}
	switch clientID {
	case "web", "browser":
		return uri == strings.TrimRight(domain, "/")+"/sso-connector.html"
	case "desktop":
		return uri == "bitwarden://sso-callback" || localhost
	case "mobile":
		return uri == "bitwarden://sso-callback"
	case "cli":
		return localhost
	}
	return false
}

// validClientState: the clients send 64 alphanumerics plus an
// "_identifier=..." suffix (the browser extension a ":clientId=browser"
// marker); anything printable within bounds is kept and handed back.
func validClientState(s string) bool {
	if s == "" || len(s) > 512 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// validChallenge: an S256 PKCE challenge is 43 base64url characters.
func validChallenge(s string) bool {
	if len(s) != 43 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// pkceS256 is the S256 challenge of a verifier (RFC 7636 section 4.2).
func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (h *handler) authorize(w http.ResponseWriter, r *http.Request) error {
	flowHeaders(w)
	if !h.enabled() {
		return errNotAvailable
	}
	ctx := r.Context()
	d := h.d
	q := r.URL.Query()
	clientID, redirectURI := q.Get("client_id"), q.Get("redirect_uri")
	if !h.allowedRedirect(clientID, redirectURI) {
		d.Log.Info("sso authorize refused: client or redirect uri not allowed", "client", httpx.LogSafe(httpSafe(clientID)),
			"redirect_uri", httpx.LogSafe(httpSafe(redirectURI)))
		return httpx.BadRequest("Unsupported client or redirect URI.")
	}
	if rt := q.Get("response_type"); rt != "" && rt != "code" {
		return httpx.BadRequest("Unsupported response type.")
	}
	if q.Get("code_challenge_method") != "S256" || !validChallenge(q.Get("code_challenge")) {
		return httpx.BadRequest("A PKCE code challenge (S256) is required.")
	}
	state := q.Get("state")
	if !validClientState(state) {
		return httpx.BadRequest("Invalid state.")
	}
	now := d.Now()
	if n, err := d.Store.CountSSOAuthSince(ctx, now.Add(-authLifetime)); err != nil {
		return httpx.Internal(err)
	} else if n >= maxPending {
		return &httpx.Error{Status: http.StatusServiceUnavailable, Message: "Too many logins in progress, try again later."}
	}
	m, err := h.p.metadata(ctx)
	if err != nil {
		d.Log.Error("sso: identity provider unavailable", "err", err)
		return &httpx.Error{Status: http.StatusServiceUnavailable, Message: "The identity provider is not available, try again later."}
	}
	provState, nonce, verifier, binding := crypto.RandomToken(32), crypto.RandomToken(32), crypto.RandomToken(32), crypto.RandomToken(32)
	stateHash := crypto.HashToken(provState)
	a := &model.SSOAuth{
		StateHash: stateHash, BindingHash: crypto.HashToken(binding), NonceHash: crypto.HashToken(nonce),
		VerifierSealed: crypto.Seal(d.CodeKey, crypto.PurposeSSOToken, []byte(verifier), []byte("verifier|"+stateHash)),
		ClientID:       clientID, RedirectURI: redirectURI, ClientState: state, ClientChallenge: q.Get("code_challenge"),
		CreatedAt: now,
	}
	if err := d.Store.CreateSSOAuth(ctx, a); err != nil {
		return httpx.Internal(err)
	}
	u, err := url.Parse(m.AuthorizationEndpoint)
	if err != nil {
		return httpx.Internal(err)
	}
	pq := u.Query()
	for k, vs := range h.d.Config.SSO.AuthorizeExtraParams {
		for _, v := range vs {
			pq.Add(k, v)
		}
	}
	pq.Set("response_type", "code")
	pq.Set("client_id", h.d.Config.SSO.ClientID)
	pq.Set("redirect_uri", h.p.redir)
	pq.Set("scope", strings.Join(append([]string{"openid"}, h.d.Config.SSO.Scopes...), " "))
	pq.Set("state", provState)
	pq.Set("nonce", nonce)
	if h.d.Config.SSO.PKCE {
		pq.Set("code_challenge", pkceS256(verifier))
		pq.Set("code_challenge_method", "S256")
	}
	u.RawQuery = pq.Encode()
	// The cookie binds the callback to this browser (login CSRF: an
	// attacker cannot make a victim's browser finish the attacker's login).
	// Lax: the callback is a top-level navigation from the provider's site.
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure follows the configured scheme (plain-HTTP localhost setups); HttpOnly and SameSite=Lax are always set
		Name: bindingCookie, Value: binding, Path: d.Config.DomainPath + "/identity/connect/",
		MaxAge: int(authLifetime.Seconds()), HttpOnly: true, Secure: d.Config.IsHTTPS(), SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusFound)
	return nil
}

// callbackFailed is the answer when the callback cannot be tied to a login
// (unknown or reused state, missing cookie): there is no client to send the
// user back to.
// flowHeaders: the redirects of the flow carry state and codes in their
// URLs, so no Referer leaves them, no other window keeps a handle on them,
// nothing caches them, and the error page runs nothing.
func flowHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("Cache-Control", "no-store")
}

func callbackFailed(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusBadRequest)
	_, err := fmt.Fprint(w, "<!DOCTYPE html><meta charset=utf-8><title>Single sign-on failed</title>"+
		"<p>"+html.EscapeString("Single sign-on failed or expired. Start the login again from your app.")+"</p>")
	return err
}

func (h *handler) callback(w http.ResponseWriter, r *http.Request) error {
	flowHeaders(w)
	if !h.enabled() {
		return errNotAvailable
	}
	ctx := r.Context()
	d := h.d
	q := r.URL.Query()
	now := d.Now()
	a, err := d.Store.GetSSOAuthByState(ctx, crypto.HashToken(q.Get("state")), now.Add(-authLifetime))
	if errors.Is(err, store.ErrNotFound) || (err == nil && a.CallbackAt != nil) {
		d.Log.Info("sso callback refused: unknown, expired or reused state", "ip", httpx.ClientIPString(ctx))
		return callbackFailed(w)
	}
	if err != nil {
		return httpx.Internal(err)
	}
	ck, err := r.Cookie(bindingCookie)
	if err != nil || !crypto.TokenMatchesHash(ck.Value, a.BindingHash) {
		d.Log.Warn("sso callback refused: browser binding cookie missing or wrong", "ip", httpx.ClientIPString(ctx))
		return callbackFailed(w)
	}
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: as above
		Name: bindingCookie, Value: "", Path: d.Config.DomainPath + "/identity/connect/",
		MaxAge: -1, HttpOnly: true, Secure: d.Config.IsHTTPS(), SameSite: http.SameSiteLaxMode})

	res := h.redeemProviderCode(ctx, a, q)
	code := crypto.RandomToken(32)
	codeHash := crypto.HashToken(code)
	res.StateHash, res.CodeHash = a.StateHash, &codeHash
	ok, err := d.Store.CompleteSSOAuth(ctx, res, now)
	if err != nil {
		return httpx.Internal(err)
	}
	if !ok {
		return callbackFailed(w) // a concurrent callback with the same state won
	}
	// The client gets wardend's code even when the provider refused: the
	// clients read only code and state, so the failure surfaces as a refused
	// token request, with the detail in the log.
	u, err := url.Parse(a.RedirectURI)
	if err != nil {
		return httpx.Internal(err)
	}
	rq := url.Values{"code": {code}, "state": {a.ClientState}, "scope": {"api offline_access"},
		"iss": {strings.TrimRight(d.Config.Domain, "/")}}
	u.RawQuery = rq.Encode()
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusFound) //nolint:gosec // G710: the redirect URI was checked against the official clients' allowlist at authorize
	return nil
}

// redeemProviderCode exchanges the provider's code and validates the
// answer. The returned row carries the result; Failed is set on any error.
func (h *handler) redeemProviderCode(ctx context.Context, a *model.SSOAuth, q url.Values) *model.SSOAuth {
	d := h.d
	out := &model.SSOAuth{Failed: true}
	fail := func(msg string, args ...any) *model.SSOAuth {
		d.Log.Warn("sso login failed: "+msg, append(args, "ip", httpx.ClientIPString(ctx))...)
		return out
	}
	if e := q.Get("error"); e != "" {
		return fail("the provider answered with an error", "error", httpx.LogSafe(httpSafe(e)),
			"description", httpx.LogSafe(httpSafe(q.Get("error_description"))))
	}
	code := q.Get("code")
	if code == "" || len(code) > 4096 {
		return fail("no code from the provider")
	}
	m, err := h.p.metadata(ctx)
	if err != nil {
		return fail("discovery", "err", err)
	}
	// RFC 9207: an iss parameter must name our provider (mix-up defence);
	// a provider that announces it must send it.
	if iss, has := q["iss"]; has || m.ISSParameterSupported {
		if len(iss) != 1 || iss[0] != m.Issuer {
			return fail("iss parameter missing or not the configured issuer")
		}
	}
	verifier, err := crypto.Open(d.CodeKey, crypto.PurposeSSOToken, a.VerifierSealed, []byte("verifier|"+a.StateHash))
	if err != nil {
		return fail("pkce verifier unreadable")
	}
	tok, err := h.p.exchangeCode(ctx, m, code, string(verifier))
	if err != nil {
		return fail("code exchange", "err", err)
	}
	c, err := h.p.verifyIDToken(ctx, m, tok.IDToken, a.NonceHash, tok.AccessToken)
	if err != nil {
		return fail("id token", "err", err)
	}
	email, name, verified := c.Email, c.PreferredUsername, c.EmailVerified.v
	if m.UserinfoEndpoint != "" {
		info, err := h.p.userinfo(ctx, m, tok.AccessToken)
		if err != nil {
			return fail("userinfo", "err", err)
		}
		// OpenID Connect Core 5.3.2: userinfo must be about the same subject.
		if sub, _ := info["sub"].(string); sub != c.Subject {
			return fail("userinfo subject differs from the id token")
		}
		if email == "" {
			email, _ = info["email"].(string)
		}
		if verified == nil {
			verified = claimBool(info["email_verified"])
		}
		if name == "" {
			name, _ = info["preferred_username"].(string)
		}
	}
	email = store.NormalizeEmail(email)
	if email == "" || len(email) > 256 {
		return fail("neither the id token nor userinfo carries an email")
	}
	if name == "" {
		name = c.Name
	}
	name = truncateRunes(strings.TrimSpace(name), 50)
	out.Issuer, out.Subject, out.Email, out.EmailVerified = &c.Issuer, &c.Subject, &email, verified
	if name != "" {
		out.Name = &name
	}
	if !d.Config.SSO.AuthOnlyNotSession {
		aad := []byte("provider|" + a.StateHash)
		if tok.RefreshToken != "" {
			s := crypto.Seal(d.CodeKey, crypto.PurposeSSOToken, []byte(tok.RefreshToken), aad)
			out.ProviderRefreshSealed = &s
		} else {
			exp := tok.expiresIn()
			if exp <= 0 {
				return fail("the provider sent neither a refresh token nor expires_in, so the session cannot follow it (WARDEND_SSO_AUTH_ONLY_NOT_SESSION)")
			}
			at := d.Now().Add(exp)
			out.ProviderAccessExpiresAt = &at
		}
		s := crypto.Seal(d.CodeKey, crypto.PurposeSSOToken, []byte(tok.AccessToken), aad)
		out.ProviderAccessSealed = &s
	}
	out.Failed = false
	return out
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
