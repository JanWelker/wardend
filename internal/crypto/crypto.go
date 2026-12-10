// Package crypto holds the server-side cryptographic primitives: CSPRNG tokens,
// hashing of the client's master password hash, token hashing, Argon2id PHC
// verification and constant-time comparison.
//
// Every random value comes from crypto/rand. Every secret comparison goes
// through ConstantTimeEqual or subtle.ConstantTimeCompare.
package crypto

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"math/big"

	"github.com/google/uuid"
)

// RandomBytes returns n bytes from the CSPRNG.
func RandomBytes(n int) []byte {
	b := make([]byte, n)
	// crypto/rand.Read never returns an error since Go 1.24; it crashes the
	// program instead if the OS source fails, which is the safe behaviour.
	_, _ = rand.Read(b)
	return b
}

// RandomToken returns nBytes of randomness encoded as unpadded base64url.
func RandomToken(nBytes int) string {
	return base64.RawURLEncoding.EncodeToString(RandomBytes(nBytes))
}

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// RandomString returns n characters drawn uniformly from alphabet.
func RandomString(n int, alphabet string) string {
	out := make([]byte, n)
	limit := big.NewInt(int64(len(alphabet)))
	for i := range out {
		v, err := rand.Int(rand.Reader, limit)
		if err != nil {
			panic(fmt.Sprintf("crypto/rand failed: %v", err))
		}
		out[i] = alphabet[v.Int64()]
	}
	return string(out)
}

// RandomAlnum returns n random alphanumeric characters.
func RandomAlnum(n int) string { return RandomString(n, alnum) }

// RandomDigits returns n random decimal digits, e.g. for emailed codes.
func RandomDigits(n int) string { return RandomString(n, "0123456789") }

// NewUUID returns a random UUIDv4 string.
func NewUUID() string { return uuid.NewString() }

// IsUUID reports whether s is a canonical lowercase or uppercase UUID string
// (36 chars with hyphens). Use it to validate IDs taken from requests.
func IsUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	_, err := uuid.Parse(s)
	return err == nil
}

// ConstantTimeEqual compares two strings in time independent of their content.
// The length of the inputs may leak, which is acceptable for fixed-length
// tokens and hashes.
func ConstantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// HashToken returns the hex SHA-256 of a high-entropy, server-generated
// token. Refresh tokens, API keys, recovery codes and remember tokens are
// stored this way: they are long and random, so a fast hash suffices to make
// a database leak useless. Short or client-chosen codes use HashCode instead
// (see code.go).
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// TokenMatchesHash checks token against a stored HashToken value in constant time.
func TokenMatchesHash(token, storedHash string) bool {
	if storedHash == "" {
		return false
	}
	return ConstantTimeEqual(HashToken(token), storedHash)
}

// HMACSHA256 returns HMAC-SHA256(key, msg).
func HMACSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// Server-side master password hashing.
//
// Clients never send the master password. They send the "master password
// hash": PBKDF2-SHA256(masterKey, password, 1) where masterKey is itself the
// output of a slow KDF (PBKDF2 >= 100k rounds or Argon2id). The value is
// therefore a uniformly random 256-bit secret and cannot be brute-forced.
// The server hashes it again so a database leak does not give an attacker a
// value it can replay as a login credential.
//
// PBKDF2-SHA256 is chosen over Argon2id deliberately:
//   - the input already has full entropy, so memory hardness buys nothing;
//   - Argon2id with useful parameters costs tens of MiB per login, which turns
//     the unauthenticated login endpoint into a memory-exhaustion vector;
//   - the iteration count is stored per user (users.password_iterations) and
//     raised transparently on the next successful login, and the format is
//     compatible with vaultwarden databases.

// PasswordHashLen is the length of the stored server-side hash and of a salt.
const (
	PasswordHashLen = 32
	PasswordSaltLen = 64
)

// HashPassword hashes the client's master password hash with salt and iterations.
func HashPassword(clientHash string, salt []byte, iterations int) []byte {
	k, err := pbkdf2.Key(sha256.New, clientHash, salt, iterations, PasswordHashLen)
	if err != nil {
		// Only returned for invalid parameters (e.g. FIPS limits); treat as a bug.
		panic(fmt.Sprintf("pbkdf2: %v", err))
	}
	return k
}

// VerifyPassword checks clientHash against a stored hash in constant time.
// An empty stored hash (an invited user without a password) never matches.
func VerifyPassword(clientHash string, salt, stored []byte, iterations int) bool {
	if len(stored) == 0 || iterations <= 0 || clientHash == "" {
		return false
	}
	got := HashPassword(clientHash, salt, iterations)
	return subtle.ConstantTimeCompare(got, stored) == 1
}

// NewPasswordSalt returns a fresh per-user salt.
func NewPasswordSalt() []byte { return RandomBytes(PasswordSaltLen) }

// dummySalt is used by DummyVerify so a login attempt for an unknown user costs
// the same as one for a real user.
var dummySalt = RandomBytes(PasswordSaltLen)

// DummyVerify burns the same CPU time as VerifyPassword with iterations, to
// keep unknown-user logins indistinguishable by timing.
func DummyVerify(clientHash string, iterations int) {
	if iterations <= 0 {
		return
	}
	_ = HashPassword(clientHash, dummySalt, iterations)
}
