// Package fakeoidc is an OpenID Connect provider for tests: discovery, JWKS
// with key rotation, an authorization endpoint that approves at once,
// token (authorization_code with PKCE, refresh_token) and userinfo. Knobs
// break it in the ways a real provider (or an attacker in its place) could.
//
// It does not depend on package testing, so the e2e helper binary can run
// it too. All state is behind one mutex or atomic: wardend calls it from its
// own goroutines while the test changes knobs (CI runs -race).
//
//	p := fakeoidc.New()
//	ts := httptest.NewServer(p)
//	p.SetIssuer(ts.URL + "/app/")        // the issuer, with a path and trailing slash
//	p.SetUser(fakeoidc.User{Subject: "u1", Email: "a@example.com", EmailVerified: fakeoidc.True})
package fakeoidc

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// Client credentials the provider accepts.
const (
	ClientID     = "wardend"
	ClientSecret = "fake-client-secret-0123456789abcdef" //nolint:gosec // G101: a test fixture, not a credential
)

// Pointers for User.EmailVerified.
var (
	True  = ptr(true)
	False = ptr(false)
)

func ptr(b bool) *bool { return &b }

// User is the identity the authorization endpoint logs in.
type User struct {
	Subject       string
	Email         string
	EmailVerified *bool // nil: the claim is left out
	Name          string
	// EmailOnlyInUserinfo leaves email and email_verified out of the ID token.
	EmailOnlyInUserinfo bool
}

// Mutation edits an ID token before it is signed: header and claims are
// maps, so a test can set anything (alg, kid, aud, nonce, exp...).
type Mutation func(header, claims map[string]any)

type key struct {
	kid  string
	alg  string
	priv any // *rsa.PrivateKey or *ecdsa.PrivateKey
}

type grant struct {
	user        User
	nonce       string
	challenge   string
	redirectURI string
	clientID    string
	used        bool
}

// Provider is the fake. Create it with New.
type Provider struct {
	mu            sync.Mutex
	issuer        string
	discoveryIss  string // issuer in the discovery document when not ""
	endpointBase  string // base URL of the token, userinfo and JWKS endpoints when not ""
	user          User
	keys          []*key // keys[0] signs; all are published
	codes         map[string]*grant
	access        map[string]User // access token -> user
	refresh       map[string]User // refresh token -> user
	mutate        Mutation
	authError     string
	noRefresh     bool
	noExpiresIn   bool
	rotateRefresh bool
	refreshReject bool
	userinfoCode  int
	userinfoMut   func(map[string]any)
	authPost      bool
	sendISS       bool
	badISS        bool
	hmacAlgs      bool
	authAge       *time.Duration // auth_time = now - authAge; nil: claim left out
	acr           string         // "": claim left out
	lastAuthorize url.Values
	now           func() time.Time

	down          atomic.Bool
	stallDisc     atomic.Pointer[chan struct{}]
	stallJWKS     atomic.Pointer[chan struct{}]
	Discoveries   atomic.Int64
	JWKSFetches   atomic.Int64
	TokenCalls    atomic.Int64
	RefreshCalls  atomic.Int64
	UserinfoCalls atomic.Int64
}

// New returns a provider with one RSA signing key.
func New() *Provider {
	p := &Provider{codes: map[string]*grant{}, access: map[string]User{}, refresh: map[string]User{}, now: time.Now}
	p.keys = []*key{newRSAKey()}
	return p
}

func newRSAKey() *key {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return &key{kid: randomString(8), alg: "RS256", priv: k}
}

func newECKey() *key {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return &key{kid: randomString(8), alg: "ES256", priv: k}
}

func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// SetIssuer sets the issuer URL; endpoints live below it.
func (p *Provider) SetIssuer(iss string) { p.mu.Lock(); p.issuer = iss; p.mu.Unlock() }

// Issuer returns the issuer URL.
func (p *Provider) Issuer() string { p.mu.Lock(); defer p.mu.Unlock(); return p.issuer }

// SetClock sets the provider's time source (token iat/exp).
func (p *Provider) SetClock(now func() time.Time) { p.mu.Lock(); p.now = now; p.mu.Unlock() }

// SetUser sets the identity the next authorization logs in.
func (p *Provider) SetUser(u User) { p.mu.Lock(); p.user = u; p.mu.Unlock() }

// SetDiscoveryIssuer makes discovery announce another issuer.
func (p *Provider) SetDiscoveryIssuer(iss string) { p.mu.Lock(); p.discoveryIss = iss; p.mu.Unlock() }

// SetEndpointBase makes discovery announce the token, userinfo and JWKS
// endpoints below base instead of below the issuer (as Google does, with
// endpoints on other hosts). base must reach this provider.
func (p *Provider) SetEndpointBase(base string) { p.mu.Lock(); p.endpointBase = base; p.mu.Unlock() }

// Mutate sets an ID token mutation (nil clears it).
func (p *Provider) Mutate(m Mutation) { p.mu.Lock(); p.mutate = m; p.mu.Unlock() }

// SetAuthError makes the authorization endpoint answer with an OAuth error.
func (p *Provider) SetAuthError(e string) { p.mu.Lock(); p.authError = e; p.mu.Unlock() }

// SetNoRefreshToken leaves refresh_token out of token responses.
func (p *Provider) SetNoRefreshToken(v bool) { p.mu.Lock(); p.noRefresh = v; p.mu.Unlock() }

// SetNoExpiresIn leaves expires_in out of token responses.
func (p *Provider) SetNoExpiresIn(v bool) { p.mu.Lock(); p.noExpiresIn = v; p.mu.Unlock() }

// SetRotateRefresh issues a new refresh token on every refresh and refuses
// the old one afterwards.
func (p *Provider) SetRotateRefresh(v bool) { p.mu.Lock(); p.rotateRefresh = v; p.mu.Unlock() }

// RevokeRefresh makes every refresh token invalid (the provider session ended).
func (p *Provider) RevokeRefresh() { p.mu.Lock(); p.refreshReject = true; p.mu.Unlock() }

// SetUserinfoStatus makes userinfo answer with status (0: normal).
func (p *Provider) SetUserinfoStatus(code int) { p.mu.Lock(); p.userinfoCode = code; p.mu.Unlock() }

// SetAuthPost announces client_secret_post only.
func (p *Provider) SetAuthPost(v bool) { p.mu.Lock(); p.authPost = v; p.mu.Unlock() }

// SetISSParameter sends (and announces) the RFC 9207 iss parameter; bad
// sends a wrong one.
func (p *Provider) SetISSParameter(send, bad bool) {
	p.mu.Lock()
	p.sendISS, p.badISS = send, bad
	p.mu.Unlock()
}

// SetAnnounceHMAC lists HS256 among the ID token algorithms.
func (p *Provider) SetAnnounceHMAC(v bool) { p.mu.Lock(); p.hmacAlgs = v; p.mu.Unlock() }

// SetAuthTime puts auth_time into ID tokens, age before the token's iat.
func (p *Provider) SetAuthTime(age time.Duration) { p.mu.Lock(); p.authAge = &age; p.mu.Unlock() }

// ClearAuthTime leaves auth_time out of ID tokens (the default).
func (p *Provider) ClearAuthTime() { p.mu.Lock(); p.authAge = nil; p.mu.Unlock() }

// SetACR puts acr into ID tokens ("" leaves it out, the default).
func (p *Provider) SetACR(acr string) { p.mu.Lock(); p.acr = acr; p.mu.Unlock() }

// LastAuthorize returns the query of the last authorization request.
func (p *Provider) LastAuthorize() url.Values {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := url.Values{}
	for k, v := range p.lastAuthorize {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// SetDown makes every endpoint answer 503.
func (p *Provider) SetDown(v bool) { p.down.Store(v) }

// StallDiscovery makes the discovery endpoint wait until release is closed
// (nil: answer at once). A slow provider, for tests of the callers queued
// behind a fetch.
func (p *Provider) StallDiscovery(release chan struct{}) { p.stallDisc.Store(&release) }

// StallJWKS is StallDiscovery for the JWKS endpoint.
func (p *Provider) StallJWKS(release chan struct{}) { p.stallJWKS.Store(&release) }

func stall(c *atomic.Pointer[chan struct{}]) {
	if ch := c.Load(); ch != nil && *ch != nil {
		<-*ch
	}
}

// RotateKey adds a new signing key; with dropOld the old keys are no longer
// published. ec selects an ES256 key.
func (p *Provider) RotateKey(dropOld, ec bool) {
	k := newRSAKey()
	if ec {
		k = newECKey()
	}
	p.mu.Lock()
	if dropOld {
		p.keys = []*key{k}
	} else {
		p.keys = append([]*key{k}, p.keys...)
	}
	p.mu.Unlock()
}

// ServeHTTP routes the provider's endpoints below the issuer's path.
func (p *Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if p.down.Load() {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	iss, _ := url.Parse(p.Issuer())
	base := strings.TrimSuffix(iss.Path, "/")
	path, ok := strings.CutPrefix(r.URL.Path, base)
	if !ok {
		http.NotFound(w, r)
		return
	}
	switch path {
	case "/.well-known/openid-configuration":
		p.Discoveries.Add(1)
		stall(&p.stallDisc)
		p.discovery(w)
	case "/jwks":
		p.JWKSFetches.Add(1)
		stall(&p.stallJWKS)
		p.jwks(w)
	case "/authorize":
		p.authorize(w, r)
	case "/token":
		p.TokenCalls.Add(1)
		p.token(w, r)
	case "/userinfo":
		p.UserinfoCalls.Add(1)
		p.userinfo(w, r)
	default:
		http.NotFound(w, r)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *Provider) discovery(w http.ResponseWriter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	base := strings.TrimSuffix(p.issuer, "/")
	ep := base
	if p.endpointBase != "" {
		ep = strings.TrimSuffix(p.endpointBase, "/")
	}
	iss := p.issuer
	if p.discoveryIss != "" {
		iss = p.discoveryIss
	}
	methods := []string{"client_secret_basic", "client_secret_post"}
	if p.authPost {
		methods = []string{"client_secret_post"}
	}
	algs := []string{"RS256", "ES256"}
	if p.hmacAlgs {
		algs = append(algs, "HS256")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"issuer":                                         iss,
		"authorization_endpoint":                         base + "/authorize",
		"token_endpoint":                                 ep + "/token",
		"userinfo_endpoint":                              ep + "/userinfo",
		"jwks_uri":                                       ep + "/jwks",
		"response_types_supported":                       []string{"code"},
		"subject_types_supported":                        []string{"public"},
		"id_token_signing_alg_values_supported":          algs,
		"token_endpoint_auth_methods_supported":          methods,
		"code_challenge_methods_supported":               []string{"S256"},
		"authorization_response_iss_parameter_supported": p.sendISS,
	})
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func pad(b []byte, n int) []byte {
	if len(b) >= n {
		return b
	}
	return append(make([]byte, n-len(b)), b...)
}

func (p *Provider) jwks(w http.ResponseWriter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var keys []any
	for _, k := range p.keys {
		switch pk := k.priv.(type) {
		case *rsa.PrivateKey:
			keys = append(keys, map[string]any{"kty": "RSA", "use": "sig", "alg": k.alg, "kid": k.kid,
				"n": b64(pk.N.Bytes()), "e": b64(big.NewInt(int64(pk.E)).Bytes())})
		case *ecdsa.PrivateKey:
			pub, err := pk.PublicKey.Bytes() // uncompressed point
			if err != nil {
				continue
			}
			keys = append(keys, map[string]any{"kty": "EC", "use": "sig", "alg": k.alg, "kid": k.kid, "crv": "P-256",
				"x": b64(pad(pub[1:33], 32)), "y": b64(pad(pub[33:], 32))})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

// authorize approves at once and redirects back with a code.
func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.lastAuthorize = q
	redirect := q.Get("redirect_uri")
	ru, err := url.Parse(redirect)
	if err != nil || q.Get("client_id") != ClientID || q.Get("response_type") != "code" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !strings.Contains(" "+q.Get("scope")+" ", " openid ") {
		http.Error(w, "openid scope missing", http.StatusBadRequest)
		return
	}
	out := url.Values{"state": {q.Get("state")}}
	if p.sendISS {
		iss := p.issuer
		if p.badISS {
			iss = "https://evil.example.com/"
		}
		out.Set("iss", iss)
	}
	if p.authError != "" {
		out.Set("error", p.authError)
		out.Set("error_description", "refused by the fake provider")
	} else {
		code := randomString(24)
		p.codes[code] = &grant{user: p.user, nonce: q.Get("nonce"), challenge: q.Get("code_challenge"),
			redirectURI: redirect, clientID: q.Get("client_id")}
		out.Set("code", code)
	}
	ru.RawQuery = out.Encode()
	http.Redirect(w, r, ru.String(), http.StatusFound) //nolint:gosec // G710: a test provider; this redirect is what it fakes
}

func tokenError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]any{"error": code})
}

func (p *Provider) clientAuth(r *http.Request) bool {
	id, secret, ok := r.BasicAuth()
	if ok {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	return id == ClientID && secret == ClientSecret
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		tokenError(w, http.StatusBadRequest, "invalid_request")
		return
	}
	if !p.clientAuth(r) {
		tokenError(w, http.StatusUnauthorized, "invalid_client")
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		g := p.codes[r.PostForm.Get("code")]
		if g == nil || g.used || g.redirectURI != r.PostForm.Get("redirect_uri") {
			tokenError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		g.used = true
		if g.challenge != "" {
			sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
			if b64(sum[:]) != g.challenge {
				tokenError(w, http.StatusBadRequest, "invalid_grant")
				return
			}
		}
		at := randomString(24)
		idt, err := p.idToken(g, at)
		if err != nil {
			tokenError(w, http.StatusInternalServerError, "server_error")
			return
		}
		p.issueTokens(w, g.user, at, idt)
	case "refresh_token":
		p.RefreshCalls.Add(1)
		rt := r.PostForm.Get("refresh_token")
		u, ok := p.refresh[rt]
		if !ok || p.refreshReject {
			tokenError(w, http.StatusBadRequest, "invalid_grant")
			return
		}
		if p.rotateRefresh {
			delete(p.refresh, rt)
		}
		p.issueTokens(w, u, randomString(24), "")
	default:
		tokenError(w, http.StatusBadRequest, "unsupported_grant_type")
	}
}

// issueTokens writes a token response; the caller holds p.mu.
func (p *Provider) issueTokens(w http.ResponseWriter, u User, at, idToken string) {
	p.access[at] = u
	out := map[string]any{"access_token": at, "token_type": "Bearer"}
	if !p.noExpiresIn {
		out["expires_in"] = 300
	}
	if !p.noRefresh {
		rt := randomString(24)
		p.refresh[rt] = u
		out["refresh_token"] = rt
	}
	if idToken != "" {
		out["id_token"] = idToken
	}
	writeJSON(w, http.StatusOK, out)
}

// idToken signs the ID token of a grant, with at_hash of accessToken;
// the caller holds p.mu.
func (p *Provider) idToken(g *grant, accessToken string) (string, error) {
	now := p.now()
	k := p.keys[0]
	header := map[string]any{"alg": k.alg, "kid": k.kid, "typ": "JWT"}
	claims := map[string]any{
		"iss": p.issuer, "sub": g.user.Subject, "aud": ClientID, "azp": ClientID,
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(), "nonce": g.nonce,
	}
	if k.alg == "RS256" || k.alg == "ES256" {
		sum := sha256.Sum256([]byte(accessToken))
		claims["at_hash"] = b64(sum[:16])
	}
	if g.user.Name != "" {
		claims["preferred_username"] = g.user.Name
	}
	if p.authAge != nil {
		claims["auth_time"] = now.Add(-*p.authAge).Unix()
	}
	if p.acr != "" {
		claims["acr"] = p.acr
	}
	if !g.user.EmailOnlyInUserinfo {
		claims["email"] = g.user.Email
		if g.user.EmailVerified != nil {
			claims["email_verified"] = *g.user.EmailVerified
		}
	}
	if p.mutate != nil {
		p.mutate(header, claims)
	}
	alg, _ := header["alg"].(string)
	signingKey := k.priv
	var method jwt.SigningMethod
	switch alg {
	case "none":
		hb, _ := json.Marshal(header)
		cb, _ := json.Marshal(claims)
		return b64(hb) + "." + b64(cb) + ".", nil
	case "HS256":
		method, signingKey = jwt.SigningMethodHS256, []byte(ClientSecret)
	case "RS256":
		method = jwt.SigningMethodRS256
	case "ES256":
		method = jwt.SigningMethodES256
	default:
		return "", fmt.Errorf("fakeoidc: unsupported alg %q", alg)
	}
	t := jwt.NewWithClaims(method, jwt.MapClaims(claims))
	t.Header = header
	return t.SignedString(signingKey)
}

func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	at, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.userinfoCode != 0 {
		writeJSON(w, p.userinfoCode, map[string]any{"error": "invalid_token"})
		return
	}
	u, ok := p.access[at]
	if !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_token"})
		return
	}
	out := map[string]any{"sub": u.Subject, "email": u.Email}
	if u.EmailVerified != nil {
		out["email_verified"] = *u.EmailVerified
	}
	if u.Name != "" {
		out["preferred_username"] = u.Name
	}
	if p.userinfoMut != nil {
		p.userinfoMut(out)
	}
	writeJSON(w, http.StatusOK, out)
}

// MutateUserinfo edits every userinfo answer before it is sent (nil: none).
func (p *Provider) MutateUserinfo(m func(claims map[string]any)) {
	p.mu.Lock()
	p.userinfoMut = m
	p.mu.Unlock()
}

// ExpireAccessTokens makes every issued access token unknown (userinfo 401).
func (p *Provider) ExpireAccessTokens() {
	p.mu.Lock()
	p.access = map[string]User{}
	p.mu.Unlock()
}
