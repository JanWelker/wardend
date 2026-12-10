package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestHashPasswordKnownVector(t *testing.T) {
	// PBKDF2-HMAC-SHA256, P="passwd", S="salt", c=1, dkLen=64 (RFC 7914 style vector).
	full := "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
	want, _ := hex.DecodeString(full)
	got := HashPassword("passwd", []byte("salt"), 1)
	if len(got) != PasswordHashLen {
		t.Fatalf("len = %d", len(got))
	}
	if !bytes.Equal(got, want[:32]) {
		t.Errorf("got %x want %x", got, want[:32])
	}
}

func TestHashPassword(t *testing.T) {
	salt := []byte("0123456789abcdef")
	base := HashPassword("pw", salt, 1000)
	tests := []struct {
		name  string
		pw    string
		salt  []byte
		iter  int
		equal bool
	}{
		{"same", "pw", salt, 1000, true},
		{"other salt", "pw", []byte("0123456789abcdeX"), 1000, false},
		{"other iterations", "pw", salt, 1001, false},
		{"other password", "pw2", salt, 1000, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := HashPassword(tt.pw, tt.salt, tt.iter)
			if bytes.Equal(got, base) != tt.equal {
				t.Errorf("equal = %v, want %v", !tt.equal, tt.equal)
			}
		})
	}
}

func TestVerifyPassword(t *testing.T) {
	salt := NewPasswordSalt()
	if len(salt) != PasswordSaltLen {
		t.Fatalf("salt len %d", len(salt))
	}
	stored := HashPassword("client-hash", salt, 2000)
	tests := []struct {
		name   string
		hash   string
		salt   []byte
		stored []byte
		iter   int
		want   bool
	}{
		{"correct", "client-hash", salt, stored, 2000, true},
		{"wrong password", "other", salt, stored, 2000, false},
		{"wrong iterations", "client-hash", salt, stored, 2001, false},
		{"wrong salt", "client-hash", NewPasswordSalt(), stored, 2000, false},
		{"empty stored", "client-hash", salt, nil, 2000, false},
		{"empty stored slice", "client-hash", salt, []byte{}, 2000, false},
		{"zero iterations", "client-hash", salt, stored, 0, false},
		{"negative iterations", "client-hash", salt, stored, -1, false},
		{"empty client hash", "", salt, HashPassword("", salt, 2000), 2000, false},
		{"truncated stored", "client-hash", salt, stored[:16], 2000, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := VerifyPassword(tt.hash, tt.salt, tt.stored, tt.iter); got != tt.want {
				t.Errorf("got %v", got)
			}
		})
	}
}

func TestDummyVerify(_ *testing.T) {
	DummyVerify("x", 10)
	DummyVerify("x", 0)
	DummyVerify("x", -5)
}

func TestHashToken(t *testing.T) {
	// SHA-256("abc")
	if got := HashToken("abc"); got != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Errorf("got %s", got)
	}
	tok := RandomToken(32)
	h := HashToken(tok)
	if len(h) != 64 {
		t.Errorf("len = %d", len(h))
	}
	tests := []struct {
		name          string
		token, stored string
		want          bool
	}{
		{"match", tok, h, true},
		{"wrong token", tok + "x", h, false},
		{"empty stored", tok, "", false},
		{"empty both", "", "", false},
		{"plaintext stored", tok, tok, false},
		{"uppercase stored", tok, strings.ToUpper(h), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := TokenMatchesHash(tt.token, tt.stored); got != tt.want {
				t.Errorf("got %v", got)
			}
		})
	}
}

func TestConstantTimeEqual(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"", "", true},
		{"a", "a", true},
		{"abc", "abd", false},
		{"abc", "abcd", false},
		{"abc", "", false},
	}
	for _, tt := range tests {
		if got := ConstantTimeEqual(tt.a, tt.b); got != tt.want {
			t.Errorf("(%q,%q) = %v", tt.a, tt.b, got)
		}
	}
}

func TestRandomBytesAndToken(t *testing.T) {
	for _, n := range []int{0, 1, 16, 33, 64} {
		if got := len(RandomBytes(n)); got != n {
			t.Errorf("RandomBytes(%d) len %d", n, got)
		}
		tok := RandomToken(n)
		raw, err := base64.RawURLEncoding.DecodeString(tok)
		if err != nil || len(raw) != n {
			t.Errorf("RandomToken(%d) = %q (%v)", n, tok, err)
		}
	}
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		tok := RandomToken(16)
		if seen[tok] {
			t.Fatalf("duplicate token %s", tok)
		}
		seen[tok] = true
	}
}

func TestRandomStrings(t *testing.T) {
	tests := []struct {
		name string
		gen  func(int) string
		re   *regexp.Regexp
	}{
		{"alnum", RandomAlnum, regexp.MustCompile(`^[A-Za-z0-9]*$`)},
		{"digits", RandomDigits, regexp.MustCompile(`^\d*$`)},
		{"custom", func(n int) string { return RandomString(n, "ab") }, regexp.MustCompile(`^[ab]*$`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, n := range []int{0, 1, 6, 64} {
				s := tt.gen(n)
				if len(s) != n || !tt.re.MatchString(s) {
					t.Errorf("n=%d got %q", n, s)
				}
			}
			a, b := tt.gen(40), tt.gen(40)
			if tt.name != "custom" && a == b {
				t.Errorf("repeated output %q", a)
			}
		})
	}
	// Both alphabet halves are reachable for digits.
	seen := map[rune]bool{}
	for i := 0; i < 50; i++ {
		for _, c := range RandomDigits(20) {
			seen[c] = true
		}
	}
	if len(seen) != 10 {
		t.Errorf("digits seen: %d", len(seen))
	}
}

func TestUUID(t *testing.T) {
	u := NewUUID()
	if !IsUUID(u) {
		t.Errorf("NewUUID %q not valid", u)
	}
	if u == NewUUID() {
		t.Error("duplicate uuid")
	}
	tests := []struct {
		s    string
		want bool
	}{
		{"123e4567-e89b-12d3-a456-426614174000", true},
		{"123E4567-E89B-12D3-A456-426614174000", true},
		{"", false},
		{"123e4567e89b12d3a456426614174000", false},
		{"{123e4567-e89b-12d3-a456-426614174000}", false},
		{"urn:uuid:123e4567-e89b-12d3-a456-426614174000", false},
		{"123e4567-e89b-12d3-a456-42661417400g", false},
		{"123e4567-e89b-12d3-a456-4266141740000", false},
		{"../../etc/passwd", false},
	}
	for _, tt := range tests {
		if got := IsUUID(tt.s); got != tt.want {
			t.Errorf("IsUUID(%q) = %v", tt.s, got)
		}
	}
}

func TestHMACSHA256(t *testing.T) {
	// RFC 4231 test case 2.
	got := HMACSHA256([]byte("Jefe"), []byte("what do ya want for nothing?"))
	want := "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
	if hex.EncodeToString(got) != want {
		t.Errorf("got %x", got)
	}
}

// --- Argon2id ---

const argonMem = 19 * 1024

func TestArgon2idRoundTrip(t *testing.T) {
	phc := HashArgon2idPHCWith("correct horse", argonMem, 1, 1)
	if !strings.HasPrefix(phc, "$argon2id$v=19$m=19456,t=1,p=1$") {
		t.Fatalf("phc = %s", phc)
	}
	if phc == HashArgon2idPHCWith("correct horse", argonMem, 1, 1) {
		t.Error("salt must differ between hashes")
	}
	ok, err := VerifyArgon2idPHC(phc, "correct horse")
	if err != nil || !ok {
		t.Errorf("ok=%v err=%v", ok, err)
	}
	for _, pw := range []string{"wrong", "", "correct horse "} {
		ok, err = VerifyArgon2idPHC(phc, pw)
		if err != nil || ok {
			t.Errorf("pw %q: ok=%v err=%v", pw, ok, err)
		}
	}
	p, err := ParseArgon2idPHC(phc)
	if err != nil {
		t.Fatal(err)
	}
	if p.Memory != argonMem || p.Iterations != 1 || p.Parallelism != 1 || len(p.Salt) != 16 || len(p.Hash) != 32 {
		t.Errorf("params = %+v", p)
	}
}

func TestVerifyArgon2idMalformed(t *testing.T) {
	ok, err := VerifyArgon2idPHC("garbage", "x")
	if ok || !errors.Is(err, ErrInvalidPHC) {
		t.Errorf("ok=%v err=%v", ok, err)
	}
}

func TestParseArgon2idPHCRejects(t *testing.T) {
	salt := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 16))
	hash := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32))
	mk := func(params string) string { return fmt.Sprintf("$argon2id$v=19$%s$%s$%s", params, salt, hash) }
	good := "m=19456,t=2,p=1"
	if _, err := ParseArgon2idPHC(mk(good)); err != nil {
		t.Fatalf("baseline must parse: %v", err)
	}
	shortSalt := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 7))
	shortHash := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 15))
	longHash := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 129))

	tests := []struct {
		name string
		phc  string
	}{
		{"empty", ""},
		{"argon2i", "$argon2i$v=19$" + good + "$" + salt + "$" + hash},
		{"argon2d", "$argon2d$v=19$" + good + "$" + salt + "$" + hash},
		{"wrong version", "$argon2id$v=16$" + good + "$" + salt + "$" + hash},
		{"missing version", "$argon2id$" + good + "$" + salt + "$" + hash},
		{"no leading dollar", "argon2id$v=19$" + good + "$" + salt + "$" + hash},
		{"too few parts", "$argon2id$v=19$" + good + "$" + salt},
		{"too many parts", mk(good) + "$extra"},
		{"missing m", mk("t=2,p=1")},
		{"missing t", mk("m=19456,p=1")},
		{"missing p", mk("m=19456,t=2")},
		{"duplicate m", mk("m=19456,m=19456,t=2,p=1")},
		{"unknown param", mk("m=19456,t=2,p=1,x=1")},
		{"no equals", mk("m=19456,t,p=1")},
		{"non numeric", mk("m=abc,t=2,p=1")},
		{"negative", mk("m=19456,t=-1,p=1")},
		{"memory overflow", mk("m=99999999999,t=2,p=1")},
		{"memory below min", mk("m=19455,t=2,p=1")},
		{"memory tiny", mk("m=8,t=2,p=1")},
		{"memory above 1GiB", mk("m=1048577,t=2,p=1")},
		{"t zero", mk("m=19456,t=0,p=1")},
		{"t above 20", mk("m=19456,t=21,p=1")},
		{"p zero", mk("m=19456,t=2,p=0")},
		{"p above 255", mk("m=19456,t=2,p=256")},
		{"bad base64 salt", "$argon2id$v=19$" + good + "$!!!$" + hash},
		{"bad base64 hash", "$argon2id$v=19$" + good + "$" + salt + "$!!!"},
		{"padded base64 salt", "$argon2id$v=19$" + good + "$" + salt + "==$" + hash},
		{"short salt", "$argon2id$v=19$" + good + "$" + shortSalt + "$" + hash},
		{"short hash", "$argon2id$v=19$" + good + "$" + salt + "$" + shortHash},
		{"long hash", "$argon2id$v=19$" + good + "$" + salt + "$" + longHash},
		{"empty salt", "$argon2id$v=19$" + good + "$$" + hash},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := ParseArgon2idPHC(tt.phc)
			if err == nil || !errors.Is(err, ErrInvalidPHC) || p != nil {
				t.Errorf("p=%v err=%v", p, err)
			}
		})
	}
}

func TestParseArgon2idPHCBoundaries(t *testing.T) {
	salt := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 8))
	hash := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 16))
	for _, params := range []string{"m=19456,t=1,p=1", "m=1048576,t=20,p=255", "p=1,t=1,m=19456"} {
		if _, err := ParseArgon2idPHC("$argon2id$v=19$" + params + "$" + salt + "$" + hash); err != nil {
			t.Errorf("%s: %v", params, err)
		}
	}
}
