package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
)

// PurposeSSOToken keys the encryption of identity provider tokens stored
// for SSO logins and sessions.
const PurposeSSOToken = "sso-token"

// PurposeSSOPending keys the pending SSO login wardend hands the browser in
// a cookie between /identity/connect/authorize and the provider's callback.
// A key of its own: the cookie is held by the client, the tokens are not.
const PurposeSSOPending = "sso-pending"

// PurposeTwoFactorSecret keys the encryption of two-step login secrets the
// server must read back to check a code: authenticator keys and a user's
// own Duo application keys.
const PurposeTwoFactorSecret = "twofactor-secret"

// ErrSealed is returned by Open for any value that does not decrypt.
var ErrSealed = errors.New("crypto: sealed value invalid")

// Seal encrypts plain with AES-256-GCM under the key derived from key for
// purpose, binding it to aad (e.g. the row it is stored in, so a value
// copied into another row does not decrypt). It is for secrets the server
// must read back (tokens it sends to another service); secrets it only
// compares are hashed instead.
func Seal(key CodeKey, purpose string, plain, aad []byte) string {
	g := gcm(key, purpose)
	nonce := RandomBytes(g.NonceSize())
	return base64.RawURLEncoding.EncodeToString(g.Seal(nonce, nonce, plain, aad))
}

// Open reverses Seal.
func Open(key CodeKey, purpose, sealed string, aad []byte) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(sealed)
	g := gcm(key, purpose)
	if err != nil || len(b) < g.NonceSize()+g.Overhead() {
		return nil, ErrSealed
	}
	out, err := g.Open(nil, b[:g.NonceSize()], b[g.NonceSize():], aad)
	if err != nil {
		return nil, ErrSealed
	}
	return out, nil
}

func gcm(key CodeKey, purpose string) cipher.AEAD {
	b, err := aes.NewCipher(key.derive("seal: " + purpose))
	if err != nil {
		panic(err) // a 32-byte key always works
	}
	g, err := cipher.NewGCM(b)
	if err != nil {
		panic(err)
	}
	return g
}
