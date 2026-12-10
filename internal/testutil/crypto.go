package testutil

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // RSA-OAEP-SHA1 is what Bitwarden clients use for org key wrapping
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

// This file implements the client-side cryptography of the official
// clients, so tests exercise the server with real key material:
//
//	masterKey      = PBKDF2-SHA256(password, salt=lowercase email, iterations, 32)
//	masterPwHash   = base64(PBKDF2-SHA256(masterKey, password, 1, 32))   (sent to the server)
//	stretched key  = HKDF-Expand(masterKey, "enc", 32) || HKDF-Expand(masterKey, "mac", 32)
//	user key       = 64 random bytes (32 AES key || 32 HMAC key)
//	EncString 2    = "2." + b64(iv) + "|" + b64(AES-256-CBC(ct)) + "|" + b64(HMAC-SHA256(mac, iv||ct))
//	EncString 4    = "4." + b64(RSA-OAEP-SHA1(ct))

// SymmetricKey is a 64-byte AES-256-CBC + HMAC-SHA256 key.
type SymmetricKey struct {
	Enc []byte // 32 bytes
	Mac []byte // 32 bytes
}

// NewSymmetricKey returns a random key, like a user, org or cipher key.
func NewSymmetricKey() SymmetricKey {
	b := make([]byte, 64)
	rand.Read(b)
	return SymmetricKeyFromBytes(b)
}

// SymmetricKeyFromBytes splits 64 bytes into enc and mac halves.
func SymmetricKeyFromBytes(b []byte) SymmetricKey {
	return SymmetricKey{Enc: append([]byte(nil), b[:32]...), Mac: append([]byte(nil), b[32:64]...)}
}

// Bytes returns enc||mac.
func (k SymmetricKey) Bytes() []byte { return append(append([]byte(nil), k.Enc...), k.Mac...) }

// MasterKey derives the PBKDF2 master key.
func MasterKey(password, email string, iterations int) []byte {
	k, err := pbkdf2.Key(sha256.New, password, []byte(strings.ToLower(strings.TrimSpace(email))), iterations, 32)
	if err != nil {
		panic(err)
	}
	return k
}

// MasterPasswordHash derives the hash the client sends to the server.
func MasterPasswordHash(masterKey []byte, password string) string {
	k, err := pbkdf2.Key(sha256.New, string(masterKey), []byte(password), 1, 32)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(k)
}

// StretchMasterKey expands the master key into an enc/mac key pair.
func StretchMasterKey(masterKey []byte) SymmetricKey {
	enc, err := hkdf.Expand(sha256.New, masterKey, "enc", 32)
	if err != nil {
		panic(err)
	}
	mac, err := hkdf.Expand(sha256.New, masterKey, "mac", 32)
	if err != nil {
		panic(err)
	}
	return SymmetricKey{Enc: enc, Mac: mac}
}

// Encrypt returns an EncString of type 2.
func (k SymmetricKey) Encrypt(plain []byte) string {
	iv := make([]byte, 16)
	rand.Read(iv)
	pad := 16 - len(plain)%16
	buf := append(append([]byte(nil), plain...), bytes.Repeat([]byte{byte(pad)}, pad)...)
	block, err := aes.NewCipher(k.Enc)
	if err != nil {
		panic(err)
	}
	ct := make([]byte, len(buf))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ct, buf)
	m := hmac.New(sha256.New, k.Mac)
	m.Write(iv)
	m.Write(ct)
	b64 := base64.StdEncoding.EncodeToString
	return "2." + b64(iv) + "|" + b64(ct) + "|" + b64(m.Sum(nil))
}

// EncryptString encrypts a UTF-8 string.
func (k SymmetricKey) EncryptString(s string) string { return k.Encrypt([]byte(s)) }

// Decrypt opens an EncString of type 2, verifying the MAC first.
func (k SymmetricKey) Decrypt(enc string) ([]byte, error) {
	typ, rest, ok := strings.Cut(enc, ".")
	if !ok || typ != "2" {
		return nil, fmt.Errorf("unsupported EncString type %q", typ)
	}
	parts := strings.Split(rest, "|")
	if len(parts) != 3 {
		return nil, errors.New("malformed EncString")
	}
	var raw [3][]byte
	for i, p := range parts {
		b, err := base64.StdEncoding.DecodeString(p)
		if err != nil {
			return nil, err
		}
		raw[i] = b
	}
	iv, ct, mac := raw[0], raw[1], raw[2]
	m := hmac.New(sha256.New, k.Mac)
	m.Write(iv)
	m.Write(ct)
	if subtle.ConstantTimeCompare(m.Sum(nil), mac) != 1 {
		return nil, errors.New("EncString MAC mismatch")
	}
	if len(iv) != 16 || len(ct) == 0 || len(ct)%16 != 0 {
		return nil, errors.New("malformed ciphertext")
	}
	block, err := aes.NewCipher(k.Enc)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ct))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, ct)
	pad := int(out[len(out)-1])
	if pad < 1 || pad > 16 || pad > len(out) {
		return nil, errors.New("bad padding")
	}
	return out[:len(out)-pad], nil
}

// DecryptString opens an EncString into a string.
func (k SymmetricKey) DecryptString(enc string) (string, error) {
	b, err := k.Decrypt(enc)
	return string(b), err
}

// NewRSAKey returns an RSA-2048 key pair as clients generate it.
func NewRSAKey() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}

// PublicKeyB64 returns the base64 SPKI DER public key, as clients upload it.
func PublicKeyB64(k *rsa.PrivateKey) string {
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		panic(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// PrivateKeyDER returns the PKCS#8 DER private key (to be encrypted with the user key).
func PrivateKeyDER(k *rsa.PrivateKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		panic(err)
	}
	return der
}

// RSAEncrypt returns an EncString of type 4 (RSA-2048-OAEP-SHA1) for the
// base64 SPKI public key, e.g. to share an org key with a member.
func RSAEncrypt(publicKeyB64 string, plain []byte) (string, error) {
	der, err := base64.StdEncoding.DecodeString(publicKeyB64)
	if err != nil {
		return "", err
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", err
	}
	rk, ok := pub.(*rsa.PublicKey)
	if !ok {
		return "", errors.New("not an RSA key")
	}
	ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, rk, plain, nil) //nolint:gosec // OAEP-SHA1 is the Bitwarden wire format
	if err != nil {
		return "", err
	}
	return "4." + base64.StdEncoding.EncodeToString(ct), nil
}

// RSADecrypt opens an EncString of type 4 with k.
func RSADecrypt(k *rsa.PrivateKey, enc string) ([]byte, error) {
	typ, rest, ok := strings.Cut(enc, ".")
	if !ok || typ != "4" {
		return nil, fmt.Errorf("unsupported EncString type %q", typ)
	}
	ct, err := base64.StdEncoding.DecodeString(rest)
	if err != nil {
		return nil, err
	}
	return rsa.DecryptOAEP(sha1.New(), rand.Reader, k, ct, nil) //nolint:gosec // OAEP-SHA1 is the Bitwarden wire format
}

// SendKey derives the encryption key of a Send from the 16-byte key
// material the share link carries, as the clients do:
// HKDF-SHA256(material, salt "bitwarden-send", info "send", 64 bytes).
func SendKey(material []byte) SymmetricKey {
	k, err := hkdf.Key(sha256.New, material, []byte("bitwarden-send"), "send", 64)
	if err != nil {
		panic(err)
	}
	return SymmetricKeyFromBytes(k)
}

// TOTP returns the RFC 6238 code (SHA-1, 6 digits, 30 s) for a base32 key,
// as authenticator apps compute it.
func TOTP(key string, at time.Time) string {
	k, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(key, "=")))
	if err != nil {
		panic(err)
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(at.Unix()/30)) //nolint:gosec // Unix time is positive here
	m := hmac.New(sha1.New, k)
	m.Write(msg[:])
	s := m.Sum(nil)
	o := s[len(s)-1] & 15
	v := (uint32(s[o])&0x7f)<<24 | uint32(s[o+1])<<16 | uint32(s[o+2])<<8 | uint32(s[o+3])
	return fmt.Sprintf("%06d", v%1_000_000)
}
