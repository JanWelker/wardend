package testutil

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
)

func TestEncStringRoundTripAndTamper(t *testing.T) {
	k := NewSymmetricKey()
	for _, s := range []string{"", "a", "exactly16bytes!!", strings.Repeat("x", 1000)} {
		enc := k.EncryptString(s)
		if !strings.HasPrefix(enc, "2.") || strings.Count(enc, "|") != 2 {
			t.Fatalf("format %q", enc)
		}
		got, err := k.DecryptString(enc)
		if err != nil || got != s {
			t.Fatalf("roundtrip %q: %q %v", s, got, err)
		}
	}
	enc := k.EncryptString("secret")
	parts := strings.Split(enc[2:], "|")
	ct, _ := base64.StdEncoding.DecodeString(parts[1])
	ct[0] ^= 1
	tampered := "2." + parts[0] + "|" + base64.StdEncoding.EncodeToString(ct) + "|" + parts[2]
	if _, err := k.Decrypt(tampered); err == nil {
		t.Fatal("tampered ciphertext decrypted")
	}
	if _, err := NewSymmetricKey().Decrypt(enc); err == nil {
		t.Fatal("decrypted with wrong key")
	}
}

func TestMasterKeyDerivation(t *testing.T) {
	a := MasterKey("pw", "User@Example.com", 5000)
	b := MasterKey("pw", "user@example.com", 5000)
	if !bytes.Equal(a, b) {
		t.Fatal("email not normalized as salt")
	}
	if MasterPasswordHash(a, "pw") == MasterPasswordHash(MasterKey("pw2", "user@example.com", 5000), "pw2") {
		t.Fatal("hash collision")
	}
	s := StretchMasterKey(a)
	if len(s.Enc) != 32 || len(s.Mac) != 32 || bytes.Equal(s.Enc, s.Mac) {
		t.Fatal("stretch")
	}
}

func TestRSA(t *testing.T) {
	k := NewRSAKey()
	enc, err := RSAEncrypt(PublicKeyB64(k), []byte("hello"))
	if err != nil || !strings.HasPrefix(enc, "4.") {
		t.Fatal(err)
	}
	pt, err := RSADecrypt(k, enc)
	if err != nil || string(pt) != "hello" {
		t.Fatal(err)
	}
}
