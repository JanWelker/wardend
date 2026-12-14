package config

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// SSO holds the OpenID Connect single sign-on settings (module internal/api/sso).
// The names mirror vaultwarden's SSO_* options; docs/configuration.md maps them.
type SSO struct {
	Enabled bool
	// Only refuses every login that does not go through the identity
	// provider, except the personal API key (as vaultwarden).
	Only bool
	// SignupsAllowed lets a first SSO login create an account. It is
	// independent of SignupsAllowed (as vaultwarden's SSO_SIGNUPS_ALLOWED):
	// an SSO-only instance with registration closed still provisions users
	// the provider vouches for. WARDEND_SIGNUPS_DOMAINS_ALLOWED overrides it.
	SignupsAllowed bool
	// SignupsMatchEmail links an SSO identity to an existing account with the
	// same address. Off by default (vaultwarden defaults to on).
	SignupsMatchEmail bool
	// AllowUnknownEmailVerification accepts identities whose provider sends no
	// email_verified claim. email_verified=false is always refused.
	AllowUnknownEmailVerification bool

	Authority    string // issuer URL, exactly as the provider spells it
	ClientID     string
	ClientSecret string
	// Scopes requested besides "openid".
	Scopes []string
	// AuthorizeExtraParams are added to the authorization request.
	AuthorizeExtraParams url.Values
	// MaxAge, when MaxAgeSet, is sent as max_age and bounds the age of the
	// provider authentication: the ID token must carry an auth_time no older
	// than MaxAge (plus the clock leeway). Zero asks for a fresh login.
	MaxAge    time.Duration
	MaxAgeSet bool
	// ACRValues, when not empty, are sent as acr_values, and the ID token's
	// acr claim must be one of them.
	ACRValues []string
	PKCE      bool
	// AudienceTrusted matches extra ID token audiences besides the client id
	// (anchored: the whole audience must match). nil trusts only the client id.
	AudienceTrusted *regexp.Regexp
	// MasterPasswordPolicy is the JSON object served as the master password
	// policy to SSO users outside organizations; nil when unset.
	MasterPasswordPolicy map[string]any
	// AuthOnlyNotSession: the provider only authenticates; wardend's own
	// refresh tokens decide the session lifetime. When false, a session ends
	// when the provider refuses its refresh token (or, without one, when its
	// access token expires or userinfo refuses it).
	AuthOnlyNotSession bool
	// CacheExpiration bounds how long discovery and JWKS are cached.
	CacheExpiration time.Duration
	// HMACIDTokens accepts HS256/384/512 ID tokens keyed with the client
	// secret. Off: only asymmetric signatures are accepted.
	HMACIDTokens bool
	// EndpointHosts are the hosts besides the issuer's on which the
	// discovery document may place the provider's endpoints, each as
	// lower-case "host:port" (port 443 when the setting names none).
	EndpointHosts []string
}

// SSOOnly reports whether password, passkey and login-with-device logins are refused.
func (c *Config) SSOOnly() bool { return c.SSO.Enabled && c.SSO.Only }

// SSOCallbackURL is the redirect URI registered at the provider.
func (c *Config) SSOCallbackURL() string {
	return strings.TrimRight(c.Domain, "/") + "/identity/connect/oidc-signin"
}

// SSOSignupAllowedFor reports whether a first SSO login may create an account
// for email: the domain allow-list wins over WARDEND_SSO_SIGNUPS_ALLOWED, as
// it wins over WARDEND_SIGNUPS_ALLOWED.
func (c *Config) SSOSignupAllowedFor(email string) bool {
	if len(c.SignupsDomainsAllowed) > 0 {
		return c.SignupAllowedFor(email)
	}
	return c.SSO.SignupsAllowed
}

// maxSSOMaxAge bounds WARDEND_SSO_MAX_AGE; a longer one checks nothing.
const maxSSOMaxAge = 366 * 24 * time.Hour

// reservedAuthorizeParams may not be set through WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS:
// they carry the protocol's security (state, nonce, PKCE) or its routing.
var reservedAuthorizeParams = []string{"client_id", "redirect_uri", "response_type", "response_mode", "scope",
	"state", "nonce", "code_challenge", "code_challenge_method", "request", "request_uri"}

// mpPolicyKeys are the fields a master password policy may carry and whether
// each is a boolean (else an integer).
var mpPolicyKeys = map[string]bool{
	"minComplexity": false, "minLength": false, "requireLower": true, "requireUpper": true,
	"requireNumbers": true, "requireSpecial": true, "enforceOnLogin": true,
}

func loadSSO(r *Reader, c *Config) {
	s := &c.SSO
	s.Enabled = r.Bool("WARDEND_SSO_ENABLED", false)
	s.Only = r.Bool("WARDEND_SSO_ONLY", false)
	s.SignupsAllowed = r.Bool("WARDEND_SSO_SIGNUPS_ALLOWED", true)
	s.SignupsMatchEmail = r.Bool("WARDEND_SSO_SIGNUPS_MATCH_EMAIL", false)
	s.AllowUnknownEmailVerification = r.Bool("WARDEND_SSO_ALLOW_UNKNOWN_EMAIL_VERIFICATION", false)
	s.Authority = r.String("WARDEND_SSO_AUTHORITY", "")
	s.ClientID = r.String("WARDEND_SSO_CLIENT_ID", "")
	s.ClientSecret = r.Secret("WARDEND_SSO_CLIENT_SECRET")
	s.PKCE = r.Bool("WARDEND_SSO_PKCE", true)
	s.AuthOnlyNotSession = r.Bool("WARDEND_SSO_AUTH_ONLY_NOT_SESSION", false)
	s.CacheExpiration = r.Duration("WARDEND_SSO_CLIENT_CACHE_EXPIRATION", 10*time.Minute, time.Minute, 24*time.Hour)
	s.HMACIDTokens = r.Bool("WARDEND_SSO_ID_TOKEN_HMAC", false)
	for _, h := range r.List("WARDEND_SSO_ENDPOINT_HOSTS") {
		hp, ok := endpointHost(h)
		if !ok {
			r.Fail("WARDEND_SSO_ENDPOINT_HOSTS", "%q is not a host name or host:port (no scheme, path or wildcard)", h)
			continue
		}
		s.EndpointHosts = append(s.EndpointHosts, hp)
	}

	seen := map[string]bool{"openid": true}
	for _, sc := range strings.Fields(r.String("WARDEND_SSO_SCOPES", "email profile")) {
		if !validScope(sc) {
			r.Fail("WARDEND_SSO_SCOPES", "invalid scope %q", sc)
			continue
		}
		if !seen[sc] {
			seen[sc] = true
			s.Scopes = append(s.Scopes, sc)
		}
	}
	if v := r.String("WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS", ""); v != "" {
		p, err := url.ParseQuery(v)
		if err != nil {
			r.Fail("WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS", "not a URL-encoded query string: %v", err)
		}
		for _, k := range reservedAuthorizeParams {
			if p.Has(k) {
				r.Fail("WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS", "%q is set by wardend and cannot be overridden", k)
			}
		}
		s.AuthorizeExtraParams = p
	}
	if r.String("WARDEND_SSO_MAX_AGE", "") != "" {
		s.MaxAge = r.Duration("WARDEND_SSO_MAX_AGE", 0, 0, maxSSOMaxAge)
		s.MaxAgeSet = true
		if s.MaxAge%time.Second != 0 {
			r.Fail("WARDEND_SSO_MAX_AGE", "must be a whole number of seconds (max_age is sent in seconds)")
		}
	}
	for _, v := range strings.FieldsFunc(r.String("WARDEND_SSO_ACR_VALUES", ""), func(c rune) bool { return c == ' ' || c == ',' }) {
		if !validScope(v) {
			r.Fail("WARDEND_SSO_ACR_VALUES", "invalid value %q", v)
			continue
		}
		if !slices.Contains(s.ACRValues, v) {
			s.ACRValues = append(s.ACRValues, v)
		}
	}
	// One source per parameter: a max_age or acr_values in the extra
	// parameters next to the explicit setting would send one value and
	// check another.
	if s.MaxAgeSet && s.AuthorizeExtraParams.Has("max_age") {
		r.Fail("WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS", "max_age is set by WARDEND_SSO_MAX_AGE; remove it from the extra parameters")
	}
	if len(s.ACRValues) > 0 && s.AuthorizeExtraParams.Has("acr_values") {
		r.Fail("WARDEND_SSO_AUTHORIZE_EXTRA_PARAMS", "acr_values is set by WARDEND_SSO_ACR_VALUES; remove it from the extra parameters")
	}
	if v := r.String("WARDEND_SSO_AUDIENCE_TRUSTED", ""); v != "" {
		re, err := regexp.Compile(`^(?:` + v + `)$`)
		if err != nil {
			r.Fail("WARDEND_SSO_AUDIENCE_TRUSTED", "invalid regular expression: %v", err)
		}
		s.AudienceTrusted = re
	}
	if v := r.String("WARDEND_SSO_MASTER_PASSWORD_POLICY", ""); v != "" {
		p, err := parseMasterPasswordPolicy(v)
		if err != nil {
			r.Fail("WARDEND_SSO_MASTER_PASSWORD_POLICY", "%v", err)
		}
		s.MasterPasswordPolicy = p
	}
}

// parseMasterPasswordPolicy accepts a JSON object with the known policy
// fields only, each of the right type.
func parseMasterPasswordPolicy(v string) (map[string]any, error) {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal([]byte(v), &raw); err != nil || raw == nil {
		return nil, fmt.Errorf("must be a JSON object, e.g. {\"minLength\":12,\"requireUpper\":true}")
	}
	out := map[string]any{}
	for k, msg := range raw {
		isBool, known := mpPolicyKeys[k]
		if !known {
			return nil, fmt.Errorf("unknown field %q", k)
		}
		if isBool {
			var b bool
			if err := json.Unmarshal(msg, &b); err != nil {
				return nil, fmt.Errorf("%s must be true or false", k)
			}
			out[k] = b
			continue
		}
		var n int
		if err := json.Unmarshal(msg, &n); err != nil || n < 0 || n > 128 {
			return nil, fmt.Errorf("%s must be an integer between 0 and 128", k)
		}
		out[k] = n
	}
	return out, nil
}

// endpointHost normalises an entry of WARDEND_SSO_ENDPOINT_HOSTS to
// "host:port": a DNS name or IP address, optionally with a port, nothing
// else. Without a port it is 443, the port of an https URL without one.
func endpointHost(v string) (string, bool) {
	host, port := v, "443"
	if h, p, err := net.SplitHostPort(v); err == nil {
		host, port = h, p
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != p {
			return "", false
		}
	}
	host = strings.ToLower(host)
	if ip := net.ParseIP(host); ip == nil && !hostName.MatchString(host) {
		return "", false
	}
	return net.JoinHostPort(host, port), true
}

// hostName: dot-separated labels of letters, digits and hyphens.
var hostName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// validScope: RFC 6749 scope-token characters.
func validScope(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch < 0x21 || ch > 0x7e || ch == '"' || ch == '\\' {
			return false
		}
	}
	return true
}

func (c *Config) validateSSO() []error {
	var errs []error
	fail := func(f string, a ...any) { errs = append(errs, fmt.Errorf(f, a...)) }
	s := &c.SSO
	if s.Only && !s.Enabled {
		fail("WARDEND_SSO_ONLY requires WARDEND_SSO_ENABLED")
	}
	if !s.Enabled {
		return errs
	}
	if s.Authority == "" || s.ClientID == "" || s.ClientSecret == "" {
		fail("WARDEND_SSO_ENABLED requires WARDEND_SSO_AUTHORITY, WARDEND_SSO_CLIENT_ID and WARDEND_SSO_CLIENT_SECRET")
	}
	if s.Authority != "" {
		u, err := url.Parse(s.Authority)
		switch {
		case err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "":
			fail("WARDEND_SSO_AUTHORITY: must be an absolute https URL without credentials, query or fragment")
		case u.Scheme == "http" && !isLocalHost(u.Hostname()):
			fail("WARDEND_SSO_AUTHORITY: http is only allowed for localhost; use https")
		case u.Scheme != "https" && u.Scheme != "http":
			fail("WARDEND_SSO_AUTHORITY: must be an https URL")
		}
	}
	if len(s.ClientID) > 512 || strings.ContainsAny(s.ClientID, "\r\n") {
		fail("WARDEND_SSO_CLIENT_ID: invalid")
	}
	return errs
}
