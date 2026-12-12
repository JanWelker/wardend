package crypto

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

// Two ways to store a secret for later comparison:
//
//   - HashToken (plain SHA-256) for HIGH-entropy, server-generated tokens:
//     refresh tokens, API keys, recovery codes, remember tokens. Reversing a
//     leaked hash is hopeless, so a fast unkeyed hash is enough.
//   - HashCode (HMAC-SHA256 under a server secret that is not in the
//     database) for LOW-entropy or client-chosen values: 6-digit mailed codes,
//     protected-action OTPs, send OTPs, auth-request access codes. A leaked
//     SHA-256 of a 6-digit code is reversed in microseconds; without the
//     secret a leaked HMAC is useless.

// CodeSecretLen is the length of the server-side code secret.
const CodeSecretLen = 32

// Code purposes. Every purpose gets its own HKDF-derived key, so a value
// stored for one purpose never verifies as another.
const (
	PurposeEmail2FA        = "email-2fa"
	PurposeProtectedAction = "protected-action-otp"
	PurposeSendOTP         = "send-otp"
	PurposeEmailChange     = "email-change"
	PurposeAuthRequestCode = "auth-request-access-code"
	PurposeRefreshRotation = "refresh-rotation"
	PurposeKeyID           = "key-id" // auth.CodeKeyID: tells a replaced code key from the one in use
)

// CodeKey is the server-side secret for HashCode. It is loaded from (or
// generated into) the data directory at start and never stored in the
// database (auth.LoadOrCreateCodeKey, app.Deps.CodeKey).
type CodeKey []byte

func (k CodeKey) derive(purpose string) []byte {
	if len(k) < CodeSecretLen {
		// Only a wiring bug gets here; failing loudly beats hashing with a
		// guessable key.
		panic("crypto: code key not loaded")
	}
	out, err := hkdf.Key(sha256.New, k, nil, "wardend code v1: "+purpose, sha256.Size)
	if err != nil {
		panic(fmt.Sprintf("hkdf: %v", err))
	}
	return out
}

// HashCode returns the hex HMAC-SHA256 of code under the key derived from key
// for purpose. Use it for low-entropy or client-chosen codes.
func HashCode(key CodeKey, purpose, code string) string {
	m := hmac.New(sha256.New, key.derive(purpose))
	m.Write([]byte(code))
	return hex.EncodeToString(m.Sum(nil))
}

// CodeMatches checks code against a stored HashCode value in constant time.
func CodeMatches(key CodeKey, purpose, code, storedHash string) bool {
	if storedHash == "" {
		return false
	}
	return ConstantTimeEqual(HashCode(key, purpose, code), storedHash)
}

// DeriveToken returns a token derived from prev under the purpose key:
// unpredictable without the server secret, yet deterministic, so retrying
// one derivation yields the same successor (refresh token rotation uses it
// so two concurrent refreshes with one token do not fork the chain).
func DeriveToken(key CodeKey, purpose, prev string) string {
	m := hmac.New(sha256.New, key.derive(purpose))
	m.Write([]byte(prev))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
