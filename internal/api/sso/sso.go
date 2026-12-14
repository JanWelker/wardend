// Package sso implements single sign-on through an OpenID Connect provider,
// following vaultwarden's model: the provider authenticates the user, the
// vault stays encrypted with the master password, which a new SSO user sets
// on the first login (POST /api/accounts/set-password).
//
// The flow, for every official client:
//
//  1. The client opens GET /identity/connect/authorize with its client_id,
//     redirect_uri (one of the official clients', see allowedRedirect),
//     state and PKCE challenge. wardend stores nothing: the pending login
//     (its own state, nonce and PKCE verifier towards the provider, and the
//     client's parameters) goes to the browser sealed in a cookie, and the
//     browser is redirected to the provider.
//  2. The provider redirects to GET /identity/connect/oidc-signin. wardend
//     opens the cookie, checks the state against it, redeems the provider's
//     code, validates the ID token, stores the completed login (sso_auth)
//     and redirects to the client's redirect_uri with a one-time code of its
//     own and the client's state.
//
// A row of sso_auth thus exists only for a login the provider completed:
// anonymous authorize requests cost wardend no storage, so they cannot fill
// a table or exhaust a cap that every login depends on.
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
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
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
	authLifetime = 10 * time.Minute
	// pendingCookie carries the sealed pending login from authorize to the
	// callback. One per browser: a second login started in the same browser
	// before the first returned replaces it, and the first fails cleanly.
	pendingCookie = "WARDEND_SSO_PENDING"
)

type handler struct {
	d *app.Deps
	p *provider // nil when SSO is disabled
	r *refresher
}

// pendingLogin is a login between authorize and the provider's callback. It
// lives only in the browser, sealed (AES-256-GCM under its own key), so the
// browser can neither read the nonce and verifier nor change the client's
// redirect URI; the state inside binds it to the provider's answer.
type pendingLogin struct {
	State       string `json:"s"` // wardend's state towards the provider
	Nonce       string `json:"n"`
	Verifier    string `json:"v"` // PKCE verifier towards the provider
	ClientID    string `json:"c"`
	RedirectURI string `json:"r"`
	ClientState string `json:"cs"`
	Challenge   string `json:"cc"` // the client's PKCE S256 challenge
	Created     int64  `json:"t"`  // unix seconds
}

var pendingAAD = []byte("sso pending login")

func (h *handler) sealPending(p *pendingLogin) (string, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	return crypto.Seal(h.d.CodeKey, crypto.PurposeSSOPending, b, pendingAAD), nil
}

// openPending returns the pending login of the cookie if it is wardend's,
// unexpired and belongs to the provider's state.
func (h *handler) openPending(r *http.Request, state string, now time.Time) (*pendingLogin, bool) {
	ck, err := r.Cookie(h.pendingName())
	if err != nil || len(ck.Value) > 4096 {
		return nil, false
	}
	b, err := crypto.Open(h.d.CodeKey, crypto.PurposeSSOPending, ck.Value, pendingAAD)
	if err != nil {
		return nil, false
	}
	p := &pendingLogin{}
	if json.Unmarshal(b, p) != nil || p.State == "" || !crypto.ConstantTimeEqual(p.State, state) {
		return nil, false
	}
	created := time.Unix(p.Created, 0)
	if now.Sub(created) > authLifetime || created.After(now.Add(time.Minute)) {
		return nil, false
	}
	return p, true
}

// pendingName is the cookie's name: __Secure- prefixed when the public URL is
// https, plain on an http URL where the prefix would make browsers reject the
// cookie. Not __Host-: the cookie is scoped to /identity/connect/ so that it
// is not sent with every other request, and __Host- requires Path=/.
func (h *handler) pendingName() string {
	if h.d.Config.IsHTTPS() {
		return "__Secure-" + pendingCookie
	}
	return pendingCookie
}

func (h *handler) pendingCookieOf(value string, maxAge int) *http.Cookie {
	// Lax: the callback is a top-level navigation from the provider's site.
	return &http.Cookie{ //nolint:gosec // G124: Secure follows the configured scheme (plain-HTTP localhost setups); HttpOnly and SameSite=Lax are always set
		Name: h.pendingName(), Value: value, Path: h.d.Config.DomainPath + "/identity/connect/",
		MaxAge: maxAge, HttpOnly: true, Secure: h.d.Config.IsHTTPS(), SameSite: http.SameSiteLaxMode,
	}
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
		if c.Only && !c.SignupsMatchEmail {
			d.Log.Warn("sso: WARDEND_SSO_ONLY with WARDEND_SSO_SIGNUPS_MATCH_EMAIL=false: accounts not yet linked to an SSO identity cannot log in at all (their password is refused and their first SSO login is refused); link them in the admin panel or turn match by email on until they have linked")
		}
		// Passed through as before, but nothing checks that the provider
		// honoured them; the explicit settings do.
		for k, name := range map[string]string{"max_age": "WARDEND_SSO_MAX_AGE", "acr_values": "WARDEND_SSO_ACR_VALUES"} {
			if c.AuthorizeExtraParams.Has(k) {
				d.Log.Warn("sso: WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS sends "+k+" but the ID token is not checked against it; use "+name+" instead", "param", k)
			}
		}
	}
	// Always, also with SSO off: logins completed before SSO was switched
	// off hold sealed provider tokens and must not stay forever.
	d.Jobs.Every("sso-auth-purge", 5*time.Minute, func(ctx context.Context) error {
		_, err := d.Store.PurgeSSOAuth(ctx, d.Now().Add(-authLifetime))
		return err
	})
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
	m, err := h.p.metadata(ctx)
	if err != nil {
		d.Log.Error("sso: identity provider unavailable", "err", err)
		return &httpx.Error{Status: http.StatusServiceUnavailable, Message: "The identity provider is not available, try again later."}
	}
	p := &pendingLogin{
		State: crypto.RandomToken(32), Nonce: crypto.RandomToken(32), Verifier: crypto.RandomToken(32),
		ClientID: clientID, RedirectURI: redirectURI, ClientState: state, Challenge: q.Get("code_challenge"),
		Created: d.Now().Unix(),
	}
	sealed, err := h.sealPending(p)
	if err != nil {
		return httpx.Internal(err)
	}
	provState, nonce, verifier := p.State, p.Nonce, p.Verifier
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
	if c := &h.d.Config.SSO; c.MaxAgeSet {
		pq.Set("max_age", strconv.FormatInt(int64(c.MaxAge/time.Second), 10))
	}
	if c := &h.d.Config.SSO; len(c.ACRValues) > 0 {
		pq.Set("acr_values", strings.Join(c.ACRValues, " "))
	}
	if h.d.Config.SSO.PKCE {
		pq.Set("code_challenge", pkceS256(verifier))
		pq.Set("code_challenge_method", "S256")
	}
	u.RawQuery = pq.Encode()
	// The cookie also binds the callback to this browser (login CSRF: an
	// attacker cannot make a victim's browser finish the attacker's login).
	http.SetCookie(w, h.pendingCookieOf(sealed, int(authLifetime.Seconds())))
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, u.String(), http.StatusFound)
	return nil
}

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

// callbackFailed is the answer when the callback cannot be tied to a login
// (no or expired pending cookie, wrong or reused state): there is no client
// to send the user back to.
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
	p, ok := h.openPending(r, q.Get("state"), now)
	if !ok {
		d.Log.Info("sso callback refused: pending login cookie missing, expired or not for this state", "ip", httpx.ClientIPString(ctx))
		return callbackFailed(w)
	}
	http.SetCookie(w, h.pendingCookieOf("", -1))
	if h.d.Config.IsHTTPS() { // a leftover of the unprefixed name
		c := h.pendingCookieOf("", -1) //nolint:gosec // G124: pendingCookieOf sets the attributes
		c.Name = pendingCookie
		http.SetCookie(w, c)
	}
	back, err := url.Parse(p.RedirectURI)
	if err != nil {
		return httpx.Internal(err)
	}
	stateHash := crypto.HashToken(p.State)
	a, ok := h.redeemProviderCode(ctx, p, stateHash, q)
	if !ok {
		// Nothing is stored for a failed login (a row per failure would let
		// anyone with a cookie from authorize fill the table). The client is
		// sent back with an error as RFC 6749 4.1.2.1; the detail is logged.
		back.RawQuery = url.Values{"error": {"access_denied"}, "error_description": {msgLoginFailed},
			"state": {p.ClientState}}.Encode()
		http.Redirect(w, r, back.String(), http.StatusFound) //nolint:gosec // G710: the redirect URI was checked against the official clients' allowlist at authorize and sealed since
		return nil
	}
	code := crypto.RandomToken(32)
	a.StateHash, a.CodeHash = stateHash, crypto.HashToken(code)
	a.ClientID, a.RedirectURI, a.ClientState, a.ClientChallenge = p.ClientID, p.RedirectURI, p.ClientState, p.Challenge
	a.CreatedAt = now
	if err := d.Store.CreateSSOAuth(ctx, a); err != nil {
		if errors.Is(err, store.ErrConflict) {
			// The provider state is single use: a replayed callback.
			d.Log.Warn("sso callback refused: state already used", "ip", httpx.ClientIPString(ctx))
			return callbackFailed(w)
		}
		return httpx.Internal(err)
	}
	back.RawQuery = url.Values{"code": {code}, "state": {p.ClientState}, "scope": {"api offline_access"},
		"iss": {strings.TrimRight(d.Config.Domain, "/")}}.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound) //nolint:gosec // G710: as above
	return nil
}

// redeemProviderCode exchanges the provider's code and validates the
// answer. The returned row carries the identity and the sealed provider
// tokens; false on any error (logged).
func (h *handler) redeemProviderCode(ctx context.Context, p *pendingLogin, stateHash string, q url.Values) (*model.SSOAuth, bool) {
	d := h.d
	fail := func(msg string, args ...any) (*model.SSOAuth, bool) {
		d.Log.Warn("sso login failed: "+msg, append(args, "ip", httpx.ClientIPString(ctx))...)
		return nil, false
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
	tok, err := h.p.exchangeCode(ctx, m, code, p.Verifier)
	if err != nil {
		return fail("code exchange", "err", err)
	}
	c, err := h.p.verifyIDToken(ctx, m, tok.IDToken, p.Nonce, tok.AccessToken)
	if err != nil {
		return fail("id token", "err", err)
	}
	email, name, verified := c.Email, c.PreferredUsername, c.EmailVerified
	if m.UserinfoEndpoint != "" {
		info, err := h.p.userinfo(ctx, m, tok.AccessToken)
		if err != nil {
			return fail("userinfo", "err", err)
		}
		// OpenID Connect Core 5.3.2: userinfo must be about the same subject.
		if sub, _ := info["sub"].(string); sub != c.Subject {
			return fail("userinfo subject differs from the id token")
		}
		// The address and whether it is verified come from the same
		// document: the ID token when it carries an email, else userinfo.
		// Mixing them would let one document's verification vouch for the
		// other's address.
		if email == "" {
			email, _ = info["email"].(string)
			verified = nil
			if v, has := info["email_verified"]; has {
				verified = claimBool(v)
			}
		}
		if name == "" {
			name, _ = info["preferred_username"].(string)
		}
	}
	email = store.NormalizeEmail(email)
	if email == "" {
		return fail("neither the id token nor userinfo carries an email")
	}
	// The address may become an account's email (and its key salt): the
	// same check as wherever else an address enters the system.
	if !accounts.ValidEmail(email) {
		return fail("the provider's email is not a valid address")
	}
	if name == "" {
		name = c.Name
	}
	out := &model.SSOAuth{Issuer: c.Issuer, Subject: c.Subject, Email: email, EmailVerified: verified,
		Name: truncateRunes(strings.TrimSpace(name), 50)}
	if !d.Config.SSO.AuthOnlyNotSession {
		aad := []byte("provider|" + stateHash)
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
	return out, true
}

func truncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}
