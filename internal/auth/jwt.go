// Package auth issues and verifies JWTs and authenticates API requests.
//
// Every token is RS256-signed with the server key. Each purpose has its own
// Kind; the kind is encoded in both the issuer ("<origin>|<kind>") and the
// audience, and verification pins both plus the algorithm, so a token minted
// for one purpose (say an emailed delete-account link) can never be accepted
// for another (say an API access token).
package auth

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/JanWelker/wardend/internal/clock"
	"github.com/JanWelker/wardend/internal/crypto"
)

// Kind identifies the purpose of a token.
type Kind string

// Token kinds. Adding a kind is a shared change: kinds must stay unique.
const (
	KindLogin             Kind = "login"           // API access token (LoginClaims)
	KindInvite            Kind = "invite"          // organization / admin invitation (InviteClaims)
	KindEmergencyInvite   Kind = "emergencyinvite" // emergency access invitation (EmergencyInviteClaims)
	KindDelete            Kind = "delete"          // delete-account link (UserClaims)
	KindVerifyEmail       Kind = "verifyemail"     // verify-email link (UserClaims)
	KindRegisterVerify    Kind = "registerverify"  // registration email verification (RegisterVerifyClaims)
	KindAdmin             Kind = "admin"           // admin panel session cookie
	KindSend              Kind = "send"            // send file download
	KindSendAccess        Kind = "sendaccess"      // send access (send_access grant)
	KindFileDownload      Kind = "filedownload"    // attachment download
	KindOrgAPIKey         Kind = "orgapikey"       // organization API key access token
	KindTwoFactorRemember Kind = "2faremember"     // reserved for the twofactor module
	KindWebAuthn          Kind = "webauthn"        // passkey login challenge state
	KindProtectedAction   Kind = "protectedaction" // reserved
	KindTwoFactorVerify   Kind = "2faverify"       // twofactor: user verification token of 2FA setup
	KindSSOEmail2FA       Kind = "ssoemail2fa"     // sso: lets an SSO login ask for the email 2FA code (SSOEmail2FAClaims)
)

// maxTokenLen bounds parsing cost of attacker-supplied tokens.
const maxTokenLen = 16 << 10

// ErrInvalidToken is returned for every verification failure. The cause is
// wrapped for logging only.
var ErrInvalidToken = errors.New("invalid token")

// Base is embedded in every claims struct. It carries the registered claims.
type Base struct {
	jwt.RegisteredClaims
}

func (b *Base) base() *Base { return b }

// Claims is implemented by any struct embedding Base.
type Claims interface {
	jwt.Claims
	base() *Base
}

// Auth signs and verifies tokens.
type Auth struct {
	key    *rsa.PrivateKey
	origin string
	clock  clock.Clock
	// preloginKey keys the deterministic KDF choice for unknown emails.
	preloginKey []byte
}

// New returns an Auth using key, with issuers derived from origin
// (scheme://host[:port] of the public URL).
func New(key *rsa.PrivateKey, origin string, clk clock.Clock) *Auth {
	if clk == nil {
		clk = clock.System{}
	}
	// Derived from the private key so it is stable across restarts without
	// another secret on disk, and useless without the key.
	pk := crypto.HMACSHA256(key.D.Bytes(), []byte("wardend prelogin-kdf"))
	return &Auth{key: key, origin: origin, clock: clk, preloginKey: pk}
}

// Issuer returns the issuer string of kind.
func (a *Auth) Issuer(k Kind) string { return a.origin + "|" + string(k) }

// Now returns the current time of the auth clock.
func (a *Auth) Now() time.Time { return a.clock.Now() }

// Sign fills the registered claims of c (iss, aud, iat, nbf, exp; sub and jti
// are left to the caller) and returns the signed token.
func (a *Auth) Sign(kind Kind, c Claims, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		return "", errors.New("auth: token lifetime must be positive")
	}
	now := a.clock.Now().Truncate(time.Second)
	b := c.base()
	b.Issuer = a.Issuer(kind)
	b.Audience = jwt.ClaimStrings{string(kind)}
	b.IssuedAt = jwt.NewNumericDate(now)
	b.NotBefore = jwt.NewNumericDate(now)
	b.ExpiresAt = jwt.NewNumericDate(now.Add(ttl))
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	s, err := tok.SignedString(a.key)
	if err != nil {
		return "", fmt.Errorf("sign %s token: %w", kind, err)
	}
	return s, nil
}

// Verify parses token into c and checks signature (RS256 only), issuer and
// audience of kind, expiry (required) and not-before. Any failure returns an
// error wrapping ErrInvalidToken.
func (a *Auth) Verify(kind Kind, token string, c Claims) error {
	token = strings.TrimSpace(token)
	if token == "" || len(token) > maxTokenLen {
		return ErrInvalidToken
	}
	p := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(a.Issuer(kind)),
		jwt.WithAudience(string(kind)),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithTimeFunc(a.clock.Now),
		jwt.WithStrictDecoding(),
	)
	_, err := p.ParseWithClaims(token, c, func(_ *jwt.Token) (any, error) {
		return &a.key.PublicKey, nil
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	if c.base().NotBefore == nil {
		return fmt.Errorf("%w: missing nbf", ErrInvalidToken)
	}
	return nil
}

// PreloginKDFIndex returns a stable index in [0, n) for email, used to pick
// plausible KDF settings for unknown accounts so prelogin does not reveal
// whether an account exists.
func (a *Auth) PreloginKDFIndex(email string, n int) int {
	tag := crypto.HMACSHA256(a.preloginKey, []byte(email))
	return int(uint16(tag[0])<<8|uint16(tag[1])) % n
}

// UserClaims identify a user, bound to the security stamp at issue time, so
// changing the password (which rotates the stamp) voids outstanding links.
type UserClaims struct {
	Base
	Stamp string `json:"sstamp,omitempty"`
}

// InviteClaims are carried by organization and admin invitation links.
type InviteClaims struct {
	Base
	Email          string  `json:"email"`
	OrgID          string  `json:"org_id"`
	MemberID       string  `json:"member_id"`
	InvitedByEmail *string `json:"invited_by_email,omitempty"`
}

// EmergencyInviteClaims are carried by emergency access invitation links.
type EmergencyInviteClaims struct {
	Base
	Email        string `json:"email"`
	EmergencyID  string `json:"emer_id"`
	GrantorName  string `json:"grantor_name"`
	GrantorEmail string `json:"grantor_email"`
	// Handover marks a token returned to the grantor (no mail) rather than
	// mailed to the address: it lets the invited person accept, but it does
	// not prove the address, so it does not let it register.
	Handover bool `json:"handover,omitempty"`
}

// RegisterVerifyClaims are carried by the registration verification email
// (or returned directly when verification is not required).
type RegisterVerifyClaims struct {
	Base
	Name     *string `json:"name,omitempty"`
	Verified bool    `json:"verified"`
}

// SubjectClaims carry only a subject (admin session, file downloads, sends);
// modules put structured data in Subject or define their own claims type
// embedding Base.
type SubjectClaims struct {
	Base
}

// SSOEmail2FAClaims stand in for the master password when an SSO login asks
// for the email 2FA code (POST /api/two-factor/send-email-login): the
// subject is the user, Device the device of that login.
type SSOEmail2FAClaims struct {
	Base
	Device string `json:"device"`
}
