package sso

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// The asymmetric JWS algorithms accepted for ID tokens. "none" and the HMAC
// algorithms are never in this list; HMAC is added only with
// WARDEND_SSO_ID_TOKEN_HMAC.
var asymmetricAlgs = []string{"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"}

var hmacAlgs = []string{"HS256", "HS384", "HS512"}

// minRSABits: smaller RSA keys are refused.
const minRSABits = 2048

// maxJWKSKeys bounds the keys kept from one JWKS document.
const maxJWKSKeys = 64

// jwk is one usable verification key of the provider.
type jwk struct {
	kid string
	alg string // "" when the provider did not restrict it
	key crypto.PublicKey
}

// fits reports whether the key may verify alg: RS/PS for RSA, ES with the
// matching curve for EC, EdDSA for Ed25519, and the JWK's own alg if it names one.
func (k *jwk) fits(alg string) bool {
	if k.alg != "" && k.alg != alg {
		return false
	}
	switch pk := k.key.(type) {
	case *rsa.PublicKey:
		return strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS")
	case *ecdsa.PublicKey:
		switch alg {
		case "ES256":
			return pk.Curve == elliptic.P256()
		case "ES384":
			return pk.Curve == elliptic.P384()
		case "ES512":
			return pk.Curve == elliptic.P521()
		}
	case ed25519.PublicKey:
		return alg == "EdDSA"
	}
	return false
}

type rawJWK struct {
	Kty string   `json:"kty"`
	Use string   `json:"use"`
	Kid string   `json:"kid"`
	Alg string   `json:"alg"`
	Ops []string `json:"key_ops"`
	N   string   `json:"n"`
	E   string   `json:"e"`
	Crv string   `json:"crv"`
	X   string   `json:"x"`
	Y   string   `json:"y"`
	// Private parts: a JWKS that publishes them is misconfigured; such keys
	// are skipped rather than trusted.
	D string `json:"d"`
}

// parseJWKS returns the signature keys of a JWKS document. Keys of unknown
// type, encryption keys and malformed keys are skipped; a document without
// any usable key is an error.
func parseJWKS(b []byte) ([]*jwk, error) {
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	var out []*jwk
	for _, raw := range doc.Keys {
		if len(out) == maxJWKSKeys {
			break
		}
		var r rawJWK
		if json.Unmarshal(raw, &r) != nil {
			continue
		}
		k, err := r.parse()
		if err != nil {
			continue
		}
		out = append(out, k)
	}
	if len(out) == 0 {
		return nil, errors.New("jwks: no usable signature key")
	}
	return out, nil
}

func (r *rawJWK) parse() (*jwk, error) {
	if r.Use != "" && r.Use != "sig" {
		return nil, errors.New("not a signature key")
	}
	if len(r.Ops) > 0 && !contains(r.Ops, "verify") {
		return nil, errors.New("not a verification key")
	}
	if r.D != "" {
		return nil, errors.New("private key published")
	}
	if r.Alg != "" && !contains(asymmetricAlgs, r.Alg) {
		return nil, errors.New("unsupported alg")
	}
	k := &jwk{kid: r.Kid, alg: r.Alg}
	switch r.Kty {
	case "RSA":
		n, err1 := b64Int(r.N)
		e, err2 := b64Int(r.E)
		if err1 != nil || err2 != nil || !e.IsInt64() || e.Int64() < 3 || e.Int64() >= 1<<31 || e.Bit(0) == 0 {
			return nil, errors.New("bad RSA key")
		}
		if n.BitLen() < minRSABits || n.BitLen() > 16384 {
			return nil, errors.New("RSA key size not accepted")
		}
		k.key = &rsa.PublicKey{N: n, E: int(e.Int64())}
	case "EC":
		var c elliptic.Curve
		var size int
		switch r.Crv {
		case "P-256":
			c, size = elliptic.P256(), 32
		case "P-384":
			c, size = elliptic.P384(), 48
		case "P-521":
			c, size = elliptic.P521(), 66
		default:
			return nil, errors.New("unsupported curve")
		}
		x, err1 := base64.RawURLEncoding.DecodeString(r.X)
		y, err2 := base64.RawURLEncoding.DecodeString(r.Y)
		if err1 != nil || err2 != nil || len(x) != size || len(y) != size {
			return nil, errors.New("bad EC key")
		}
		pt := append(append([]byte{4}, x...), y...)
		pk, err := ecdsa.ParseUncompressedPublicKey(c, pt) // checks the point is on the curve
		if err != nil {
			return nil, errors.New("bad EC key")
		}
		k.key = pk
	case "OKP":
		x, err := base64.RawURLEncoding.DecodeString(r.X)
		if r.Crv != "Ed25519" || err != nil || len(x) != ed25519.PublicKeySize {
			return nil, errors.New("unsupported OKP key")
		}
		k.key = ed25519.PublicKey(x)
	default:
		return nil, errors.New("unsupported key type")
	}
	return k, nil
}

func b64Int(s string) (*big.Int, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) == 0 || len(b) > 2048 {
		return nil, errors.New("bad integer")
	}
	return new(big.Int).SetBytes(b), nil
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
