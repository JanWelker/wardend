package twofactor

import (
	"encoding/base32"
	"strings"
	"testing"
	"time"
)

func TestHOTPRFC4226(t *testing.T) {
	key := []byte("12345678901234567890")
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for i, w := range want {
		if got := hotp(key, uint64(i), 6); got != w {
			t.Errorf("HOTP(%d) = %s, want %s", i, got, w)
		}
	}
}

func TestTOTPRFC6238(t *testing.T) {
	// RFC 6238 appendix B, SHA-1, 8 digits.
	key := []byte("12345678901234567890")
	tests := []struct {
		unix int64
		want string
	}{
		{59, "94287082"}, {1111111109, "07081804"}, {1111111111, "14050471"},
		{1234567890, "89005924"}, {2000000000, "69279037"}, {20000000000, "65353130"},
	}
	for _, tc := range tests {
		if got := hotp(key, uint64(totpStep(time.Unix(tc.unix, 0))), 8); got != tc.want {
			t.Errorf("TOTP(%d) = %s, want %s", tc.unix, got, tc.want)
		}
	}
}

func TestMatchTOTPWindow(t *testing.T) {
	key := []byte("12345678901234567890")
	now := time.Unix(1_700_000_000, 0)
	cur := totpStep(now)
	tests := []struct {
		name   string
		offset int64
		steps  int64
		ok     bool
	}{
		{"current", 0, 1, true},
		{"previous step", -1, 1, true},
		{"next step", 1, 1, true},
		{"two back", -2, 1, false},
		{"two ahead", 2, 1, false},
		{"previous without drift", -1, 0, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code := hotp(key, uint64(cur+tc.offset), 6)
			step, ok := matchTOTP(key, code, now, tc.steps)
			if ok != tc.ok || (ok && step != cur+tc.offset) {
				t.Fatalf("matchTOTP = %d, %v", step, ok)
			}
		})
	}
	for _, bad := range []string{"", "12345", "1234567", "12a456", " 12345"} {
		if _, ok := matchTOTP(key, bad, now, 1); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestDecodeTOTPKey(t *testing.T) {
	good := base32.StdEncoding.EncodeToString(make([]byte, 20))
	tests := []struct {
		in string
		ok bool
	}{
		{good, true},
		{strings.ToLower(good), true},
		{good + "====", true},
		{base32.StdEncoding.EncodeToString(make([]byte, 10)), false},
		{"not base32 !!", false},
		{"", false},
		{strings.Repeat("A", 100), false},
	}
	for _, tc := range tests {
		if _, ok := decodeTOTPKey(tc.in); ok != tc.ok {
			t.Errorf("decodeTOTPKey(%q) ok=%v", tc.in, ok)
		}
	}
}

func TestRecoveryCodeNormalize(t *testing.T) {
	code, hash := newRecoveryCode()
	if len(code) != 32 {
		t.Fatalf("code length %d", len(code))
	}
	spaced := strings.ToLower(code[:8] + " " + code[8:16] + "-" + code[16:])
	if normalizeRecoveryCode(spaced) != normalizeRecoveryCode(code) || hash == "" {
		t.Fatal("normalization differs")
	}
}

func TestObscureEmail(t *testing.T) {
	tests := map[string]string{
		"bytes@example.ext": "by***@example.ext",
		"byt@example.ext":   "***@example.ext",
		"bɏtes@example.ext": "bɏ***@example.ext",
		"bɏt_at_example":    "**************",
	}
	for in, want := range tests {
		if got := obscureEmail(in); got != want {
			t.Errorf("obscureEmail(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidPRFKey(t *testing.T) {
	tests := []struct {
		v   string
		rsa bool
		ok  bool
	}{
		{"4.QmFzZTY0UGFydA==", true, true},
		{"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", true, false},
		{"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=", false, true},
		{"4.QmFzZTY0UGFydA==", false, false},
		{"x.abc", false, false},
		{"", false, false},
		{"2." + strings.Repeat("a", 3000), false, false},
	}
	for _, tc := range tests {
		if got := validPRFKey(tc.v, tc.rsa); got != tc.ok {
			t.Errorf("validPRFKey(%.10q, %v) = %v", tc.v, tc.rsa, got)
		}
	}
}

func TestDecodeClientCredential(t *testing.T) {
	tests := []struct {
		name string
		in   string
		ok   bool
	}{
		{"url-safe", `{"id":"AQID","rawId":"AQID","type":"public-key","response":{"clientDataJson":"e30"}}`, true},
		{"standard padded", `{"id":"AQID","rawId":"AQID","type":"public-key","response":{"clientDataJSON":"e30="}}`, true},
		{"id mismatch", `{"id":"AQIE","rawId":"AQID","type":"public-key","response":{"clientDataJson":"e30"}}`, false},
		{"no rawId", `{"id":"AQID","type":"public-key","response":{"clientDataJson":"e30"}}`, false},
		{"no client data", `{"id":"AQID","rawId":"AQID","type":"public-key","response":{}}`, false},
		{"bad base64", `{"rawId":"*","type":"public-key","response":{"clientDataJson":"e30"}}`, false},
		{"not json", `[`, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := decodeClientCredential([]byte(tc.in))
			if (err == nil) != tc.ok {
				t.Fatalf("err = %v", err)
			}
		})
	}
	if _, err := decodeClientCredential(make([]byte, maxCredentialJSON+1)); err == nil {
		t.Fatal("oversized document accepted")
	}
}

// FuzzParseClientCredential feeds attacker-controlled credential JSON (the
// deviceResponse / two_factor_token of WebAuthn) to both parsers: they must
// never panic.
func FuzzParseClientCredential(f *testing.F) {
	f.Add([]byte(`{"id":"AQID","rawId":"AQID","type":"public-key","response":{"clientDataJson":"e30","AttestationObject":"oA"}}`))
	f.Add([]byte(`{"id":"AQID","rawId":"AQID","type":"public-key","extensions":{"appid":false},"response":{"authenticatorData":"AAAA","clientDataJson":"e30","signature":"AA","userHandle":null}}`))
	f.Add([]byte(`{"rawId":"AQ==","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0="}}`))
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = parseAttestation(b)
		_, _ = parseAssertion(b)
	})
}
