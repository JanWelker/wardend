package sso

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/JanWelker/wardend/internal/clock"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/httpx"
)

// Limits of the provider client.
const (
	providerTimeout = 10 * time.Second
	maxProviderBody = 1 << 20 // discovery, JWKS, token and userinfo responses
	// After a failed discovery or JWKS fetch, and between JWKS fetches forced
	// by an unknown key id, wait at least this long: a broken provider or a
	// token with a stray kid must not make wardend hammer the provider.
	minRefetch = 30 * time.Second
)

// errUnavailable marks provider failures that say nothing about the user or
// the session (network, 5xx, 429, a document that does not parse): refresh
// answers 503 for them and keeps the session.
var errUnavailable = errors.New("identity provider unavailable")

// errRejected marks a definite refusal by the provider (invalid_grant, a
// userinfo 401): the session ends.
var errRejected = errors.New("identity provider refused")

// metadata is the part of the discovery document wardend uses.
type metadata struct {
	Issuer                string   `json:"issuer"`
	AuthorizationEndpoint string   `json:"authorization_endpoint"`
	TokenEndpoint         string   `json:"token_endpoint"`
	UserinfoEndpoint      string   `json:"userinfo_endpoint"`
	JWKSURI               string   `json:"jwks_uri"`
	IDTokenAlgs           []string `json:"id_token_signing_alg_values_supported"`
	TokenAuthMethods      []string `json:"token_endpoint_auth_methods_supported"`
	ISSParameterSupported bool     `json:"authorization_response_iss_parameter_supported"`
	// derived
	authPost bool // client_secret_post instead of client_secret_basic
}

// provider talks to the configured OpenID Connect provider.
type provider struct {
	cfg   *config.SSO
	redir string // wardend's callback URL, the redirect_uri at the provider
	hc    *http.Client
	clk   clock.Clock
	log   *slog.Logger

	// mu guards the cache fields; it is never held across a request to the
	// provider. A fetch runs once at a time (metaCall, keysCall); callers
	// that arrive meanwhile get the cached value when there is one, and
	// wait for the fetch only when there is none.
	mu           sync.Mutex
	meta         *metadata
	metaAt       time.Time
	metaFailedAt time.Time
	metaCall     *fetchCall
	keys         []*jwk
	keysAt       time.Time
	keysFetchAt  time.Time // last JWKS fetch attempt
	keysCall     *fetchCall
}

// fetchCall is a fetch from the provider in progress; done is closed when
// it ended, err is then its result.
type fetchCall struct {
	done chan struct{}
	err  error
}

// wait blocks until the fetch ended or ctx is done.
func (c *fetchCall) wait(ctx context.Context) error {
	select {
	case <-c.done:
		return c.err
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", errUnavailable, ctx.Err())
	}
}

func newProvider(cfg *config.SSO, redirect string, clk clock.Clock, log *slog.Logger) *provider {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12}, // verification always on
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: providerTimeout,
		MaxIdleConns:          4,
		IdleConnTimeout:       time.Minute,
		ForceAttemptHTTP2:     true,
	}
	hc := &http.Client{
		Timeout:   providerTimeout,
		Transport: tr,
		// No redirects: every endpoint comes from the discovery document of
		// the configured issuer, and a redirect could carry the client
		// secret or a token to another host.
		CheckRedirect: httpx.RefuseRedirects,
	}
	return &provider{cfg: cfg, redir: redirect, hc: hc, clk: clk, log: log}
}

// discoveryURL: the issuer without a terminating "/", plus the well-known
// path (OpenID Connect Discovery 1.0, section 4).
func discoveryURL(issuer string) string {
	return strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
}

// metadata returns the cached discovery document, fetching it when it is
// older than the cache expiration.
func (p *provider) metadata(ctx context.Context) (*metadata, error) {
	p.mu.Lock()
	now := p.clk.Now()
	if p.meta != nil && now.Sub(p.metaAt) < p.cfg.CacheExpiration {
		defer p.mu.Unlock()
		return p.meta, nil
	}
	if c := p.metaCall; c != nil {
		// Another request is fetching: the stale document now, or wait.
		stale := p.meta
		p.mu.Unlock()
		if stale != nil {
			return stale, nil
		}
		if err := c.wait(ctx); err != nil {
			return nil, err
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.meta == nil {
			return nil, fmt.Errorf("%w: discovery failed", errUnavailable)
		}
		return p.meta, nil
	}
	if !p.metaFailedAt.IsZero() && now.Sub(p.metaFailedAt) < minRefetch {
		defer p.mu.Unlock()
		if p.meta != nil {
			return p.meta, nil // stale beats hammering a failing provider
		}
		return nil, fmt.Errorf("%w: discovery failed recently", errUnavailable)
	}
	c := &fetchCall{done: make(chan struct{})}
	p.metaCall = c
	p.mu.Unlock()

	// Not bound to this request: the result serves every caller.
	m, err := p.fetchMetadata(context.WithoutCancel(ctx))

	p.mu.Lock()
	defer p.mu.Unlock()
	p.metaCall = nil
	c.err = err // before done is closed: waiters read it after
	close(c.done)
	if err != nil {
		p.metaFailedAt = now
		if p.meta != nil {
			p.log.Warn("sso: discovery failed, using the cached document", "err", err)
			return p.meta, nil
		}
		return nil, err
	}
	if p.meta != nil && p.meta.JWKSURI != m.JWKSURI {
		p.keys = nil
	}
	p.meta, p.metaAt, p.metaFailedAt = m, now, time.Time{}
	return m, nil
}

func (p *provider) fetchMetadata(ctx context.Context) (*metadata, error) {
	var m metadata
	if err := p.getJSON(ctx, discoveryURL(p.cfg.Authority), "", &m); err != nil {
		return nil, fmt.Errorf("discovery: %w", err)
	}
	// The issuer must be identical, byte for byte, to the configured one
	// (Discovery 1.0 section 4.3): "https://idp.example.com/app/" and
	// "https://idp.example.com/app" are different issuers.
	if m.Issuer != p.cfg.Authority {
		return nil, fmt.Errorf("%w: discovery: the provider's issuer %q differs from WARDEND_SSO_AUTHORITY %q (check the trailing slash)",
			errUnavailable, m.Issuer, p.cfg.Authority)
	}
	for _, e := range []struct{ name, v string }{
		{"authorization_endpoint", m.AuthorizationEndpoint}, {"token_endpoint", m.TokenEndpoint}, {"jwks_uri", m.JWKSURI},
		{"userinfo_endpoint", m.UserinfoEndpoint},
	} {
		if e.v == "" && e.name == "userinfo_endpoint" {
			continue // optional
		}
		if !p.endpointOK(e.v) {
			return nil, fmt.Errorf("%w: discovery: missing or unusable %s", errUnavailable, e.name)
		}
		if hp := endpointHostPort(e.v); !p.hostAllowed(hp) {
			return nil, fmt.Errorf("%w: discovery: %s is on %s, not on the issuer's host; if the provider really serves it there, add that host to WARDEND_SSO_ENDPOINT_HOSTS",
				errUnavailable, e.name, hp)
		}
	}
	// client_secret_basic is the default (also when the provider lists no
	// methods); client_secret_post only when basic is not offered.
	if len(m.TokenAuthMethods) > 0 && !contains(m.TokenAuthMethods, "client_secret_basic") {
		if !contains(m.TokenAuthMethods, "client_secret_post") {
			return nil, fmt.Errorf("%w: discovery: the provider supports neither client_secret_basic nor client_secret_post", errUnavailable)
		}
		m.authPost = true
	}
	return &m, nil
}

// endpointOK accepts https URLs, and http only on a loopback host when the
// issuer itself is plain http (local development and tests).
func (p *provider) endpointOK(s string) bool {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	switch u.Scheme {
	case "https":
		return true
	case "http":
		iss, err := url.Parse(p.cfg.Authority)
		return err == nil && iss.Scheme == "http" && isLoopback(u.Hostname())
	}
	return false
}

// endpointHostPort is the lower-case "host:port" a URL connects to, with
// the scheme's default port when it names none. "" when s does not parse.
func endpointHostPort(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// hostAllowed reports whether an endpoint on hp may be used: the provider's
// endpoints live on the issuer's host and port, or on a host the operator
// listed in WARDEND_SSO_ENDPOINT_HOSTS (providers such as Google and
// Microsoft Entra serve the token, keys or userinfo endpoint from another
// host). The token request carries the client secret and the keys decide
// which ID tokens are believed, so a discovery document that points them
// anywhere else is refused rather than followed.
func (p *provider) hostAllowed(hp string) bool {
	if hp == "" {
		return false
	}
	if hp == endpointHostPort(p.cfg.Authority) {
		return true
	}
	for _, h := range p.cfg.EndpointHosts {
		if hp == h {
			return true
		}
	}
	return false
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// algs returns the ID token algorithms accepted: wardend's set, narrowed to
// what the provider announces.
func (p *provider) algs(m *metadata) []string {
	ours := append([]string{}, asymmetricAlgs...)
	if p.cfg.HMACIDTokens {
		ours = append(ours, hmacAlgs...)
	}
	if len(m.IDTokenAlgs) == 0 {
		// Discovery requires the list; RS256 is the spec's default.
		return []string{"RS256"}
	}
	var out []string
	for _, a := range ours {
		if contains(m.IDTokenAlgs, a) {
			out = append(out, a)
		}
	}
	return out
}

// key returns the provider key with id kid that fits alg. An unknown kid
// refetches the JWKS (key rotation), at most once per minRefetch.
func (p *provider) key(ctx context.Context, m *metadata, kid, alg string) (*jwk, error) {
	p.mu.Lock()
	now := p.clk.Now()
	stale := p.keys == nil || now.Sub(p.keysAt) >= p.cfg.CacheExpiration
	if !stale {
		if k := pickKey(p.keys, kid, alg); k != nil {
			p.mu.Unlock()
			return k, nil
		}
	}
	if c := p.keysCall; c != nil {
		// Another request is fetching: a cached key that fits now, or
		// wait for the fetch.
		if k := pickKey(p.keys, kid, alg); k != nil {
			p.mu.Unlock()
			return k, nil
		}
		p.mu.Unlock()
		if err := c.wait(ctx); err != nil {
			return nil, err
		}
		p.mu.Lock()
		defer p.mu.Unlock()
		if k := pickKey(p.keys, kid, alg); k != nil {
			return k, nil
		}
		return nil, errors.New("no matching provider key")
	}
	if !p.keysFetchAt.IsZero() && now.Sub(p.keysFetchAt) < minRefetch {
		defer p.mu.Unlock()
		if k := pickKey(p.keys, kid, alg); k != nil {
			return k, nil
		}
		return nil, errors.New("no matching provider key (JWKS fetched recently)")
	}
	p.keysFetchAt = now
	c := &fetchCall{done: make(chan struct{})}
	p.keysCall = c
	p.mu.Unlock()

	var raw json.RawMessage
	err := p.getJSON(context.WithoutCancel(ctx), m.JWKSURI, "", &raw)
	var keys []*jwk
	if err == nil {
		if keys, err = parseJWKS(raw); err != nil {
			err = fmt.Errorf("%w: %w", errUnavailable, err)
		}
	} else {
		err = fmt.Errorf("jwks: %w", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	p.keysCall = nil
	if err == nil {
		p.keys, p.keysAt = keys, now
	}
	c.err = err // before done is closed: waiters read it after
	close(c.done)
	if k := pickKey(p.keys, kid, alg); k != nil {
		return k, nil // on a failed fetch: a cached key that fits
	}
	if err != nil {
		return nil, err
	}
	return nil, errors.New("no matching provider key")
}

// pickKey finds the key for a token header. Without a kid, the token is
// accepted only when exactly one key fits.
func pickKey(keys []*jwk, kid, alg string) *jwk {
	var found *jwk
	for _, k := range keys {
		if !k.fits(alg) {
			continue
		}
		if kid != "" {
			if k.kid == kid {
				return k
			}
			continue
		}
		if found != nil {
			return nil
		}
		found = k
	}
	return found
}

// tokenResponse is the provider's token endpoint answer.
type tokenResponse struct {
	AccessToken  string          `json:"access_token"`
	TokenType    string          `json:"token_type"`
	RefreshToken string          `json:"refresh_token"`
	IDToken      string          `json:"id_token"`
	ExpiresIn    json.RawMessage `json:"expires_in"` // a number; some providers send a string
}

func (t *tokenResponse) expiresIn() time.Duration {
	s := strings.Trim(string(t.ExpiresIn), `"`)
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > 10*365*24*3600 {
		return 0
	}
	return time.Duration(n) * time.Second
}

// exchangeCode redeems the provider's authorization code.
func (p *provider) exchangeCode(ctx context.Context, m *metadata, code, verifier string) (*tokenResponse, error) {
	f := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {p.redir}}
	if p.cfg.PKCE {
		f.Set("code_verifier", verifier)
	}
	return p.tokenRequest(ctx, m, f)
}

// refresh uses a provider refresh token.
func (p *provider) refresh(ctx context.Context, m *metadata, refreshToken string) (*tokenResponse, error) {
	return p.tokenRequest(ctx, m, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {refreshToken}})
}

func (p *provider) tokenRequest(ctx context.Context, m *metadata, f url.Values) (*tokenResponse, error) {
	if m.authPost {
		f.Set("client_id", p.cfg.ClientID)
		f.Set("client_secret", p.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.TokenEndpoint, strings.NewReader(f.Encode()))
	if err != nil {
		return nil, fmt.Errorf("%w: token request: %w", errUnavailable, err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if !m.authPost {
		// RFC 6749 section 2.3.1: both parts form-encoded before Basic.
		req.SetBasicAuth(url.QueryEscape(p.cfg.ClientID), url.QueryEscape(p.cfg.ClientSecret))
	}
	status, body, err := p.do(req)
	if err != nil {
		return nil, fmt.Errorf("token endpoint: %w", err)
	}
	if status != http.StatusOK {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		return nil, fmt.Errorf("token endpoint: status %d, error %q: %w", status, httpSafe(e.Error), classifyTokenError(status, e.Error))
	}
	var t tokenResponse
	if err := json.Unmarshal(body, &t); err != nil || t.AccessToken == "" {
		return nil, fmt.Errorf("%w: token endpoint: malformed response", errUnavailable)
	}
	if t.TokenType != "" && !strings.EqualFold(t.TokenType, "bearer") {
		return nil, fmt.Errorf("%w: token endpoint: token_type %q", errUnavailable, httpSafe(t.TokenType))
	}
	return &t, nil
}

// classifyTokenError, as vaultwarden: an error about wardend's own
// registration or the provider's state says nothing about the user's session
// (unavailable); anything else is a refusal (invalid_grant, a revoked refresh
// token, access_denied).
func classifyTokenError(status int, code string) error {
	switch {
	case status >= 500, status == http.StatusRequestTimeout, status == http.StatusTooManyRequests:
		return errUnavailable
	}
	switch code {
	case "invalid_client", "server_error", "temporarily_unavailable":
		return errUnavailable
	case "":
		if status != http.StatusBadRequest && status != http.StatusUnauthorized && status != http.StatusForbidden {
			return errUnavailable
		}
	}
	return errRejected
}

// userinfo calls the userinfo endpoint with a provider access token.
func (p *provider) userinfo(ctx context.Context, m *metadata, accessToken string) (map[string]any, error) {
	if m.UserinfoEndpoint == "" {
		return nil, fmt.Errorf("%w: the provider has no userinfo endpoint", errUnavailable)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, m.UserinfoEndpoint, http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("%w: userinfo: %w", errUnavailable, err)
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")
	status, body, err := p.do(req)
	if err != nil {
		return nil, fmt.Errorf("userinfo: %w", err)
	}
	if status == http.StatusUnauthorized {
		return nil, fmt.Errorf("userinfo: %w", errRejected) // RFC 6750: expired or revoked token
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("%w: userinfo: status %d", errUnavailable, status)
	}
	var claims map[string]any
	if err := json.Unmarshal(body, &claims); err != nil || claims == nil {
		return nil, fmt.Errorf("%w: userinfo: not a JSON object (signed userinfo is not supported)", errUnavailable)
	}
	return claims, nil
}

func (p *provider) getJSON(ctx context.Context, u, bearer string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return fmt.Errorf("%w: %w", errUnavailable, err)
	}
	req.Header.Set("Accept", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	status, body, err := p.do(req)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("%w: status %d", errUnavailable, status)
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("%w: invalid JSON", errUnavailable)
	}
	return nil
}

// do sends req and reads at most maxProviderBody bytes of the answer.
// Transport failures, redirects and oversized or non-JSON bodies are
// errUnavailable.
func (p *provider) do(req *http.Request) (status int, body []byte, err error) {
	req.Header.Set("User-Agent", "wardend")
	resp, err := p.hc.Do(req) //nolint:gosec // G704: endpoints come from the operator-configured issuer's discovery document
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %w", errUnavailable, err)
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxProviderBody+1))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: reading response: %w", errUnavailable, err)
	}
	if len(body) > maxProviderBody {
		return 0, nil, fmt.Errorf("%w: response larger than %d bytes", errUnavailable, maxProviderBody)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return 0, nil, fmt.Errorf("%w: unexpected redirect (status %d)", errUnavailable, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusOK {
		ct, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if ct != "application/json" && !strings.HasSuffix(ct, "+json") {
			return 0, nil, fmt.Errorf("%w: content type %q", errUnavailable, httpSafe(ct))
		}
	}
	return resp.StatusCode, body, nil
}

// httpSafe trims provider-supplied text for logging.
func httpSafe(s string) string {
	if len(s) > 64 {
		s = s[:64]
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
}
