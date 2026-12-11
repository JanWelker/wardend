package notify

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // RSA-OAEP-SHA1 is what clients use for EncString type 4
	"crypto/x509"
	"encoding/base64"
	"testing"
)

// FuzzAuthRequestKeys feeds attacker-controlled request public keys and
// approval keys through the parsers: no panics, and an accepted approval is
// always exactly one block below the modulus of an accepted request key.
func FuzzAuthRequestKeys(f *testing.F) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		f.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		f.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(der)
	ct, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, &k.PublicKey, []byte("user key"), nil)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(pub, "4."+base64.StdEncoding.EncodeToString(ct))
	f.Add(pub, "4.")
	f.Add(pub, "2.aGVsbG8=|aGVsbG8=|aGVsbG8=")
	f.Add("", "4.AAAA")
	f.Add("MIIB", "4.////")
	f.Fuzz(func(t *testing.T, pubKey, key string) {
		p, ok := parseRequestKey(pubKey)
		if !ok {
			if validApprovalKey(key, nil) {
				t.Fatal("approval accepted without a request key")
			}
			return
		}
		if b := p.N.BitLen(); b != 2048 && b != 3072 && b != 4096 {
			t.Fatalf("accepted %d-bit key", b)
		}
		if validApprovalKey(key, p) {
			raw, err := base64.StdEncoding.DecodeString(key[2:])
			if err != nil || len(raw) != p.Size() {
				t.Fatalf("accepted %q", key)
			}
		}
	})
}
