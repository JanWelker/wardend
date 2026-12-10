package crypto

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func TestHashCode(t *testing.T) {
	k1 := CodeKey(RandomBytes(CodeSecretLen))
	k2 := CodeKey(RandomBytes(CodeSecretLen))
	h := HashCode(k1, PurposeEmail2FA, "123456")
	sha := sha256.Sum256([]byte("123456"))
	tests := []struct {
		name string
		ok   bool
	}{
		{"same key, purpose and code", CodeMatches(k1, PurposeEmail2FA, "123456", h)},
		{"other code", !CodeMatches(k1, PurposeEmail2FA, "123457", h)},
		{"other purpose", !CodeMatches(k1, PurposeSendOTP, "123456", h)},
		{"other server key", !CodeMatches(k2, PurposeEmail2FA, "123456", h)},
		{"empty stored hash", !CodeMatches(k1, PurposeEmail2FA, "", "")},
		// A database leak of the stored value must not equal the plain
		// SHA-256 that a 10^6 dictionary reverses instantly.
		{"not plain sha256", h != hex.EncodeToString(sha[:])},
		{"not HashToken", h != HashToken("123456")},
		{"deterministic", h == HashCode(k1, PurposeEmail2FA, "123456")},
	}
	for _, tt := range tests {
		if !tt.ok {
			t.Errorf("%s: failed", tt.name)
		}
	}
}

func TestHashCodePanicsWithoutKey(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("HashCode with a missing key must panic, not hash with a guessable key")
		}
	}()
	HashCode(nil, PurposeEmail2FA, "1")
}

func TestDeriveToken(t *testing.T) {
	k := CodeKey(RandomBytes(CodeSecretLen))
	a := DeriveToken(k, PurposeRefreshRotation, "tok")
	if a != DeriveToken(k, PurposeRefreshRotation, "tok") {
		t.Fatal("not deterministic")
	}
	if a == DeriveToken(k, PurposeRefreshRotation, "tok2") || a == DeriveToken(CodeKey(RandomBytes(CodeSecretLen)), PurposeRefreshRotation, "tok") {
		t.Fatal("collision")
	}
	if len(a) < 40 {
		t.Fatalf("short token %q", a)
	}
}
