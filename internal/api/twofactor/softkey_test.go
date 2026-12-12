package twofactor_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"
)

// softKey is a software WebAuthn authenticator: an ECDSA P-256 key that
// produces "none" attestations and assertions exactly as a browser would
// hand them to the client, serialised the way the official clients send
// them (clientDataJson, PascalCase AttestationObject, standard base64 for
// rawId).
type softKey struct {
	t       testing.TB
	priv    *ecdsa.PrivateKey
	credID  []byte
	counter uint32
	origin  string
	rpID    string
	handle  []byte // user handle stored at registration (discoverable keys)
}

func newSoftKey(t testing.TB, origin, rpID string) *softKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	rand.Read(id)
	return &softKey{t: t, priv: priv, credID: id, origin: origin, rpID: rpID}
}

// ---- minimal CBOR encoder ----

func cborHead(major byte, n uint64) []byte {
	switch {
	case n < 24:
		return []byte{major<<5 | byte(n)}
	case n < 256:
		return []byte{major<<5 | 24, byte(n)}
	case n < 65536:
		return []byte{major<<5 | 25, byte(n >> 8), byte(n)}
	}
	b := make([]byte, 5)
	b[0] = major<<5 | 26
	binary.BigEndian.PutUint32(b[1:], uint32(n))
	return b
}

func cborInt(v int) []byte {
	if v >= 0 {
		return cborHead(0, uint64(v))
	}
	return cborHead(1, uint64(-1-v))
}
func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }
func cborText(s string) []byte  { return append(cborHead(3, uint64(len(s))), s...) }

func (k *softKey) coseKey() []byte {
	pt, err := k.priv.PublicKey.Bytes() // uncompressed point: 0x04 || X || Y
	if err != nil {
		panic(err)
	}
	x, y := pt[1:33], pt[33:65]
	out := cborHead(5, 5)
	out = append(out, cborInt(1)...)
	out = append(out, cborInt(2)...) // kty: EC2
	out = append(out, cborInt(3)...)
	out = append(out, cborInt(-7)...) // alg: ES256
	out = append(out, cborInt(-1)...)
	out = append(out, cborInt(1)...) // crv: P-256
	out = append(out, cborInt(-2)...)
	out = append(out, cborBytes(x)...)
	out = append(out, cborInt(-3)...)
	out = append(out, cborBytes(y)...)
	return out
}

const (
	flagUP = 0x01
	flagUV = 0x04
	flagAT = 0x40
)

func (k *softKey) authData(attested bool) []byte {
	h := sha256.Sum256([]byte(k.rpID))
	flags := byte(flagUP | flagUV)
	if attested {
		flags |= flagAT
	}
	out := append(h[:], flags)
	out = binary.BigEndian.AppendUint32(out, k.counter)
	if attested {
		out = append(out, make([]byte, 16)...) // AAGUID
		out = binary.BigEndian.AppendUint16(out, uint16(len(k.credID)))
		out = append(out, k.credID...)
		out = append(out, k.coseKey()...)
	}
	return out
}

func (k *softKey) clientData(typ, challenge string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": k.origin, "crossOrigin": false})
	return b
}

// attest answers registration options (the "options" object of the server).
func (k *softKey) attest(options map[string]any) map[string]any {
	k.t.Helper()
	challenge, _ := options["challenge"].(string)
	if user, ok := options["user"].(map[string]any); ok {
		if id, ok := user["id"].(string); ok {
			k.handle, _ = base64.RawURLEncoding.DecodeString(id)
		}
	}
	att := cborHead(5, 3)
	att = append(att, cborText("fmt")...)
	att = append(att, cborText("none")...)
	att = append(att, cborText("attStmt")...)
	att = append(att, cborHead(5, 0)...)
	att = append(att, cborText("authData")...)
	att = append(att, cborBytes(k.authData(true))...)
	return map[string]any{
		"id":         base64.RawURLEncoding.EncodeToString(k.credID),
		"rawId":      base64.StdEncoding.EncodeToString(k.credID),
		"type":       "public-key",
		"extensions": map[string]any{},
		"response": map[string]any{
			"AttestationObject": base64.StdEncoding.EncodeToString(att),
			"clientDataJson":    base64.RawURLEncoding.EncodeToString(k.clientData("webauthn.create", challenge)),
		},
	}
}

// assert answers assertion options and bumps the signature counter.
func (k *softKey) assert(options map[string]any) map[string]any {
	k.t.Helper()
	k.counter++
	return k.assertWith(options, k.counter)
}

func (k *softKey) assertWith(options map[string]any, counter uint32) map[string]any {
	k.t.Helper()
	challenge, _ := options["challenge"].(string)
	saved := k.counter
	k.counter = counter
	ad := k.authData(false)
	k.counter = saved
	cd := k.clientData("webauthn.get", challenge)
	cdh := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		k.t.Fatal(err)
	}
	var handle any
	if k.handle != nil {
		handle = base64.RawURLEncoding.EncodeToString(k.handle)
	}
	return map[string]any{
		"id":         base64.RawURLEncoding.EncodeToString(k.credID),
		"rawId":      base64.StdEncoding.EncodeToString(k.credID),
		"type":       "public-key",
		"extensions": map[string]any{"appid": false},
		"response": map[string]any{
			"authenticatorData": base64.RawURLEncoding.EncodeToString(ad),
			"clientDataJson":    base64.RawURLEncoding.EncodeToString(cd),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
			"userHandle":        handle,
		},
	}
}

func mustJSON(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
