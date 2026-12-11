package crypto

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
)

// Public key limits. Official clients (the SDK behind web, desktop, browser
// and CLI) generate RSA-2048 key pairs and upload the public half as standard
// padded base64 of its SubjectPublicKeyInfo DER, for accounts and for
// organizations alike; the signed public key and the verifying key of newer
// accounts are separate fields and not parsed here. bitwarden/server stores
// whatever string arrives; wardend refuses what is not such a key, because the
// server hands the value to every other user and members encrypt to it.
// Larger RSA keys are accepted up to MaxPublicKeyBits.
const (
	MinPublicKeyBits = 2048
	MaxPublicKeyBits = 8192
	// MaxPublicKeyLen bounds the base64 text (an 8192-bit SPKI is about 1.4 KB).
	MaxPublicKeyLen = 2048
)

// ValidPublicKey reports whether s is the base64 SubjectPublicKeyInfo DER of
// an RSA public key of MinPublicKeyBits to MaxPublicKeyBits bits. A private
// key (PKCS#8, PKCS#1), trailing bytes and any other key type are refused.
func ValidPublicKey(s string) bool {
	if s == "" || len(s) > MaxPublicKeyLen {
		return false
	}
	der, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return false
	}
	k, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return false
	}
	rk, ok := k.(*rsa.PublicKey)
	if !ok {
		return false
	}
	bits := rk.N.BitLen()
	return bits >= MinPublicKeyBits && bits <= MaxPublicKeyBits
}
