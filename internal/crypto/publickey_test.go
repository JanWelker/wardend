package crypto

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"sync"
	"testing"
)

var (
	keysOnce         sync.Once
	rsa2048, rsa1024 *rsa.PrivateKey
)

func testKeys(t *testing.T) {
	t.Helper()
	keysOnce.Do(func() {
		var err error
		if rsa2048, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if rsa1024, err = rsa.GenerateKey(rand.Reader, 1024); err != nil {
			panic(err)
		}
	})
}

func TestValidPublicKey(t *testing.T) {
	testKeys(t)
	b64 := base64.StdEncoding.EncodeToString
	spki := func(pub any) string {
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return b64(der)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(rsa2048)
	if err != nil {
		t.Fatal(err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	good := spki(&rsa2048.PublicKey)
	raw, _ := base64.StdEncoding.DecodeString(good)

	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"rsa 2048 spki", good, true},
		{"empty", "", false},
		{"pkcs8 private key", b64(pkcs8), false},
		{"pkcs1 private key", b64(x509.MarshalPKCS1PrivateKey(rsa2048)), false},
		{"pkcs1 public key", b64(x509.MarshalPKCS1PublicKey(&rsa2048.PublicKey)), false},
		{"rsa 1024", spki(&rsa1024.PublicKey), false},
		{"ecdsa", spki(&ec.PublicKey), false},
		{"ed25519", spki(edPub), false},
		{"trailing bytes", b64(append(append([]byte(nil), raw...), 0)), false},
		{"not base64", "not a key!", false},
		{"too long", strings.Repeat("A", MaxPublicKeyLen+1), false},
		{"plain text", "2.abc|def|ghi", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidPublicKey(tc.in); got != tc.want {
				t.Fatalf("ValidPublicKey = %v, want %v", got, tc.want)
			}
		})
	}
}
