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
	ATHash            string   `json:"at_hash"`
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
// trusted), azp, exp, iat, nonce, sub, and at_hash when the provider sends
// one (it binds the access token used for userinfo to this ID token).
func (p *provider) verifyIDToken(ctx context.Context, m *metadata, raw, nonceHash, accessToken string) (*idClaims, error) {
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
	tok, err := parser.ParseWithClaims(raw, c, func(t *jwt.Token) (any, error) {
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
