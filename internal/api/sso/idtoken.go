package sso

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
)

const (
	maxIDTokenLen = 16 << 10
	clockLeeway   = time.Minute
	// maxIDTokenAge: the token comes straight from the token endpoint, so
	// an old iat means a replayed or stale token.
	maxIDTokenAge = 10 * time.Minute
)

// idClaims are the ID token claims wardend reads. They are taken from the
// payload by exact key (claimsFromMap): encoding/json would match "Email" or
// "EMAIL_VERIFIED" too, and a custom claim must not stand in for a standard
// one.
type idClaims struct {
	Issuer, Subject   string
	Audience          []string
	IssuedAt          time.Time
	Nonce             string
	ATHash            string
	AZP               string
	Email             string
	EmailVerified     *bool // nil: absent; an unreadable value is false
	PreferredUsername string
	Name              string
	AuthTime          time.Time // zero: absent
	ACR               string
}

// claimsFromMap reads the claims wardend uses from a verified payload.
// A standard claim of the wrong type is an error, not "absent".
func claimsFromMap(mc jwt.MapClaims) (*idClaims, error) {
	c := &idClaims{}
	str := func(k string, dst *string) error {
		v, ok := mc[k]
		if !ok || v == nil {
			return nil
		}
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("claim %s is not a string", k)
		}
		*dst = s
		return nil
	}
	for k, dst := range map[string]*string{"iss": &c.Issuer, "sub": &c.Subject, "nonce": &c.Nonce, "at_hash": &c.ATHash,
		"azp": &c.AZP, "email": &c.Email, "preferred_username": &c.PreferredUsername, "name": &c.Name, "acr": &c.ACR} {
		if err := str(k, dst); err != nil {
			return nil, err
		}
	}
	aud, err := mc.GetAudience()
	if err != nil {
		return nil, err
	}
	c.Audience = aud
	iat, err := mc.GetIssuedAt()
	if err != nil {
		return nil, err
	}
	if iat != nil {
		c.IssuedAt = iat.Time
	}
	if v, ok := mc["email_verified"]; ok {
		c.EmailVerified = claimBool(v)
	}
	if v, ok := mc["auth_time"]; ok && v != nil {
		var secs float64
		switch n := v.(type) {
		case float64:
			secs = n
		case json.Number:
			f, err := n.Float64()
			if err != nil {
				return nil, errors.New("claim auth_time is not a number")
			}
			secs = f
		default:
			return nil, errors.New("claim auth_time is not a number")
		}
		if !(secs > 0 && secs < 1e11) { // also NaN
			return nil, errors.New("claim auth_time out of range")
		}
		c.AuthTime = time.Unix(int64(secs), 0)
	}
	return c, nil
}

// claimBool reads email_verified: a boolean, or the strings "true" and
// "false" some providers send. Anything else present counts as false: a
// claim the provider sent but wardend cannot read is not "not stated".
func claimBool(x any) *bool {
	t, fl := true, false
	switch v := x.(type) {
	case bool:
		return &v
	case string:
		if v == "true" {
			return &t
		}
	}
	return &fl
}

// errIDToken wraps every ID token rejection; the detail is for the log.
var errIDToken = errors.New("id token rejected")

// verifyIDToken checks an ID token from the token endpoint: signature with
// an allowed algorithm and the provider's key (or, only when configured, the
// client secret for HS*), iss, aud (client id; other audiences only if
// trusted), azp, exp, iat, nonce, sub, and at_hash when the provider sends
// one (it binds the access token used for userinfo to this ID token).
func (p *provider) verifyIDToken(ctx context.Context, m *metadata, raw, nonce, accessToken string) (*idClaims, error) {
	if raw == "" || len(raw) > maxIDTokenLen {
		return nil, fmt.Errorf("%w: missing or oversized", errIDToken)
	}
	algs := p.algs(m)
	if len(algs) == 0 {
		return nil, fmt.Errorf("%w: the provider announces no algorithm wardend accepts", errIDToken)
	}
	now := p.clk.Now()
	parser := jwt.NewParser(
		jwt.WithValidMethods(algs),
		jwt.WithIssuer(m.Issuer),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(clockLeeway),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	mc := jwt.MapClaims{}
	tok, err := parser.ParseWithClaims(raw, mc, func(t *jwt.Token) (any, error) {
		// RFC 7515 4.1.11: wardend understands no extension header, so any
		// critical one is refused.
		if _, has := t.Header["crit"]; has {
			return nil, errors.New("crit header")
		}
		alg := t.Method.Alg()
		if strings.HasPrefix(alg, "HS") {
			if !p.cfg.HMACIDTokens {
				return nil, errors.New("HMAC not allowed")
			}
			return []byte(p.cfg.ClientSecret), nil
		}
		kid, _ := t.Header["kid"].(string)
		k, err := p.key(ctx, m, kid, alg)
		if err != nil {
			return nil, err
		}
		return k.key, nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errIDToken, err)
	}
	c, err := claimsFromMap(mc)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errIDToken, err)
	}
	if c.IssuedAt.IsZero() || now.Sub(c.IssuedAt) > maxIDTokenAge {
		return nil, fmt.Errorf("%w: iat missing or too old", errIDToken)
	}
	if !p.audienceOK(c.Audience) {
		return nil, fmt.Errorf("%w: audience %q not accepted", errIDToken, c.Audience)
	}
	if c.AZP != "" && c.AZP != p.cfg.ClientID {
		return nil, fmt.Errorf("%w: azp %q is not the client id", errIDToken, httpSafe(c.AZP))
	}
	if c.Nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 {
		return nil, fmt.Errorf("%w: nonce mismatch", errIDToken)
	}
	if !ValidSubject(c.Subject) {
		return nil, fmt.Errorf("%w: sub missing or too long", errIDToken)
	}
	if c.ATHash != "" {
		want, ok := atHash(tok.Method.Alg(), accessToken)
		if !ok || subtle.ConstantTimeCompare([]byte(want), []byte(c.ATHash)) != 1 {
			return nil, fmt.Errorf("%w: at_hash does not match the access token", errIDToken)
		}
	}
	if err := p.authContextOK(c, now); err != nil {
		return nil, fmt.Errorf("%w: %w", errIDToken, err)
	}
	return c, nil
}

// authContextOK enforces WARDEND_SSO_MAX_AGE and WARDEND_SSO_ACR_VALUES.
// A provider may ignore both request parameters (OIDC Core 3.1.2.1 makes
// acr_values voluntary), so what it requested is only what it gets when the
// ID token says so: auth_time must be present and recent enough, acr
// present and one of the requested values. Absent claims are refused, not
// trusted.
func (p *provider) authContextOK(c *idClaims, now time.Time) error {
	if p.cfg.MaxAgeSet {
		switch {
		case c.AuthTime.IsZero():
			return errors.New("auth_time missing: WARDEND_SSO_MAX_AGE is set and the provider did not say when the user authenticated")
		case c.AuthTime.After(now.Add(clockLeeway)):
			return fmt.Errorf("auth_time %s is in the future", c.AuthTime.UTC().Format(time.RFC3339))
		case now.Sub(c.AuthTime) > p.cfg.MaxAge+clockLeeway:
			return fmt.Errorf("auth_time %s is older than WARDEND_SSO_MAX_AGE (%s)", c.AuthTime.UTC().Format(time.RFC3339), p.cfg.MaxAge)
		}
	}
	if len(p.cfg.ACRValues) > 0 {
		if c.ACR == "" {
			return errors.New("acr missing: WARDEND_SSO_ACR_VALUES is set and the provider did not say how the user authenticated")
		}
		if !slices.Contains(p.cfg.ACRValues, c.ACR) {
			return fmt.Errorf("acr %q is not one of WARDEND_SSO_ACR_VALUES", httpSafe(c.ACR))
		}
	}
	return nil
}

// ValidSubject reports whether s can be a provider's subject identifier:
// present, at most 255 bytes (OIDC Core 2), no control characters. The ID
// token check and the admin panel's link action use the same rule.
func ValidSubject(s string) bool {
	return s != "" && len(s) <= 255 && utf8.ValidString(s) &&
		strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) < 0
}

// atHash is OIDC Core 3.1.3.6: the left half of the access token's hash
// with the hash function of the ID token's algorithm (SHA-512 for EdDSA),
// base64url without padding.
func atHash(alg, accessToken string) (string, bool) {
	var sum []byte
	switch {
	case alg == "EdDSA" || strings.HasSuffix(alg, "512"):
		s := sha512.Sum512([]byte(accessToken))
		sum = s[:]
	case strings.HasSuffix(alg, "384"):
		s := sha512.Sum384([]byte(accessToken))
		sum = s[:]
	case strings.HasSuffix(alg, "256"):
		s := sha256.Sum256([]byte(accessToken))
		sum = s[:]
	default:
		return "", false
	}
	return base64.RawURLEncoding.EncodeToString(sum[:len(sum)/2]), true
}

// audienceOK: the client id must be an audience, and every other audience
// must match WARDEND_SSO_AUDIENCE_TRUSTED.
func (p *provider) audienceOK(aud []string) bool {
	mine := false
	for _, a := range aud {
		switch {
		case a == p.cfg.ClientID:
			mine = true
		case p.cfg.AudienceTrusted != nil && p.cfg.AudienceTrusted.MatchString(a):
		default:
			return false
		}
	}
	return mine
}
