package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/JanWelker/wardend/internal/crypto"
)

const (
	maxIDTokenLen = 16 << 10
	clockLeeway   = time.Minute
	// maxIDTokenAge: the token comes straight from the token endpoint, so
	// an old iat means a replayed or stale token.
	maxIDTokenAge = 10 * time.Minute
)

// idClaims are the ID token claims wardend reads.
type idClaims struct {
	jwt.RegisteredClaims
	Nonce             string   `json:"nonce"`
	AZP               string   `json:"azp"`
	Email             string   `json:"email"`
	EmailVerified     flexBool `json:"email_verified"`
	PreferredUsername string   `json:"preferred_username"`
	Name              string   `json:"name"`
}

// flexBool is a boolean claim some providers send as a string ("true").
// nil means absent.
type flexBool struct{ v *bool }

func (f *flexBool) UnmarshalJSON(b []byte) error {
	var x any
	if err := json.Unmarshal(b, &x); err != nil {
		return err
	}
	f.v = claimBool(x)
	return nil
}

func claimBool(x any) *bool {
	t, fl := true, false
	switch v := x.(type) {
	case bool:
		return &v
	case string:
		switch strings.ToLower(v) {
		case "true":
			return &t
		case "false":
			return &fl
		}
	}
	return nil
}

// errIDToken wraps every ID token rejection; the detail is for the log.
var errIDToken = errors.New("id token rejected")

// verifyIDToken checks an ID token from the token endpoint: signature with
// an allowed algorithm and the provider's key (or, only when configured, the
// client secret for HS*), iss, aud (client id; other audiences only if
// trusted), azp, exp, iat, nonce and sub.
func (p *provider) verifyIDToken(ctx context.Context, m *metadata, raw, nonceHash string) (*idClaims, error) {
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
	c := &idClaims{}
	_, err := parser.ParseWithClaims(raw, c, func(t *jwt.Token) (any, error) {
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
	if c.IssuedAt == nil || now.Sub(c.IssuedAt.Time) > maxIDTokenAge {
		return nil, fmt.Errorf("%w: iat missing or too old", errIDToken)
	}
	if !p.audienceOK(c.Audience) {
		return nil, fmt.Errorf("%w: audience %q not accepted", errIDToken, []string(c.Audience))
	}
	if c.AZP != "" && c.AZP != p.cfg.ClientID {
		return nil, fmt.Errorf("%w: azp %q is not the client id", errIDToken, httpSafe(c.AZP))
	}
	if c.Nonce == "" || !crypto.TokenMatchesHash(c.Nonce, nonceHash) {
		return nil, fmt.Errorf("%w: nonce mismatch", errIDToken)
	}
	if c.Subject == "" || len(c.Subject) > 255 {
		return nil, fmt.Errorf("%w: sub missing or too long", errIDToken)
	}
	return c, nil
}

// audienceOK: the client id must be an audience, and every other audience
// must match WARDEND_SSO_AUDIENCE_TRUSTED.
func (p *provider) audienceOK(aud jwt.ClaimStrings) bool {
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
