package sso

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"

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
		"azp": &c.AZP, "email": &c.Email, "preferred_username": &c.PreferredUsername, "name": &c.Name} {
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
	if c.Subject == "" || len(c.Subject) > 255 || strings.IndexFunc(c.Subject, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return nil, fmt.Errorf("%w: sub missing or too long", errIDToken)
	}
	if c.ATHash != "" {
		want, ok := atHash(tok.Method.Alg(), accessToken)
		if !ok || subtle.ConstantTimeCompare([]byte(want), []byte(c.ATHash)) != 1 {
			return nil, fmt.Errorf("%w: at_hash does not match the access token", errIDToken)
		}
	}
	return c, nil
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
