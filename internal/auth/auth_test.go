package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/JanWelker/wardend/internal/clock"
	"github.com/JanWelker/wardend/internal/model"
)

var (
	keyOnce sync.Once
	testKey *rsa.PrivateKey
)

func key(_ testing.TB) *rsa.PrivateKey {
	keyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		testKey = k
	})
	return testKey
}

func newAuth(t testing.TB) (*Auth, *clock.Fake) {
	t.Helper()
	clk := clock.NewFake(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	return New(key(t), "https://vault.example.com", clk), clk
}

func TestSignVerifyRoundTrip(t *testing.T) {
	a, _ := newAuth(t)
	c := &UserClaims{Stamp: "s1"}
	c.Subject = "u1"
	tok, err := a.Sign(KindDelete, c, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	got := &UserClaims{}
	if err := a.Verify(KindDelete, tok, got); err != nil {
		t.Fatal(err)
	}
	if got.Subject != "u1" || got.Stamp != "s1" || got.Issuer != "https://vault.example.com|delete" {
		t.Fatalf("claims = %+v", got)
	}
}

func TestKindConfusionRejected(t *testing.T) {
	a, _ := newAuth(t)
	c := &UserClaims{}
	c.Subject = "u1"
	tok, _ := a.Sign(KindVerifyEmail, c, time.Hour)
	for _, k := range []Kind{KindLogin, KindDelete, KindInvite, KindAdmin, KindRegisterVerify, KindSend} {
		if err := a.Verify(k, tok, &UserClaims{}); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("verify-email token accepted as %s: %v", k, err)
		}
	}
}

func TestExpiredAndNotYetValid(t *testing.T) {
	a, clk := newAuth(t)
	c := &UserClaims{}
	tok, _ := a.Sign(KindDelete, c, time.Minute)
	clk.Advance(time.Minute + time.Second)
	if err := a.Verify(KindDelete, tok, &UserClaims{}); err == nil {
		t.Fatal("expired token accepted")
	}
	clk.Advance(-2 * time.Hour)
	if err := a.Verify(KindDelete, tok, &UserClaims{}); err == nil {
		t.Fatal("token used before nbf/iat accepted")
	}
}

func TestWrongIssuerOrigin(t *testing.T) {
	a, _ := newAuth(t)
	b := New(key(t), "https://other.example.com", clock.NewFake(a.Now()))
	tok, _ := b.Sign(KindLogin, &LoginClaims{}, time.Hour)
	if err := a.Verify(KindLogin, tok, &LoginClaims{}); err == nil {
		t.Fatal("token of another origin accepted")
	}
}

func TestOtherKeyRejected(t *testing.T) {
	a, clk := newAuth(t)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	b := New(other, "https://vault.example.com", clk)
	tok, _ := b.Sign(KindLogin, &LoginClaims{}, time.Hour)
	if err := a.Verify(KindLogin, tok, &LoginClaims{}); err == nil {
		t.Fatal("token signed with another key accepted")
	}
}

func b64(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestAlgorithmAttacksRejected(t *testing.T) {
	a, clk := newAuth(t)
	now := clk.Now().Unix()
	claims := map[string]any{
		"iss": a.Issuer(KindLogin), "aud": []string{"login"}, "sub": "u", "iat": now, "nbf": now, "exp": now + 3600,
	}
	// alg=none
	none := b64(map[string]any{"alg": "none", "typ": "JWT"}) + "." + b64(claims) + "."
	if err := a.Verify(KindLogin, none, &LoginClaims{}); err == nil {
		t.Fatal("alg=none accepted")
	}
	// HS256 keyed with the public key (classic RS/HS confusion).
	pubDER := a.key.N.Bytes()
	hs := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims(claims))
	s, err := hs.SignedString(pubDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Verify(KindLogin, s, &LoginClaims{}); err == nil {
		t.Fatal("HS256 token accepted")
	}
	// PS256 with the right key is still not RS256.
	ps := jwt.NewWithClaims(jwt.SigningMethodPS256, jwt.MapClaims(claims))
	s, _ = ps.SignedString(a.key)
	if err := a.Verify(KindLogin, s, &LoginClaims{}); err == nil {
		t.Fatal("PS256 token accepted")
	}
	// Valid RS256 but without exp.
	noExp := map[string]any{"iss": a.Issuer(KindLogin), "aud": []string{"login"}, "iat": now, "nbf": now}
	s, _ = jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(noExp)).SignedString(a.key)
	if err := a.Verify(KindLogin, s, &LoginClaims{}); err == nil {
		t.Fatal("token without exp accepted")
	}
	// Valid RS256 but without nbf.
	noNbf := map[string]any{"iss": a.Issuer(KindLogin), "aud": []string{"login"}, "iat": now, "exp": now + 60}
	s, _ = jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(noNbf)).SignedString(a.key)
	if err := a.Verify(KindLogin, s, &LoginClaims{}); err == nil {
		t.Fatal("token without nbf accepted")
	}
	// Right issuer, wrong audience.
	wrongAud := map[string]any{"iss": a.Issuer(KindLogin), "aud": []string{"delete"}, "iat": now, "nbf": now, "exp": now + 60}
	s, _ = jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims(wrongAud)).SignedString(a.key)
	if err := a.Verify(KindLogin, s, &LoginClaims{}); err == nil {
		t.Fatal("wrong audience accepted")
	}
}

func TestTamperedAndOversized(t *testing.T) {
	a, _ := newAuth(t)
	c := &LoginClaims{Email: "a@example.com"}
	c.Subject = "u1"
	tok, _ := a.Sign(KindLogin, c, time.Hour)
	parts := strings.Split(tok, ".")
	evil := &LoginClaims{Email: "a@example.com"}
	evil.Subject = "u2"
	evil.Issuer, evil.Audience, evil.ExpiresAt, evil.NotBefore, evil.IssuedAt = c.Issuer, c.Audience, c.ExpiresAt, c.NotBefore, c.IssuedAt
	parts[1] = b64(evil)
	if err := a.Verify(KindLogin, strings.Join(parts, "."), &LoginClaims{}); err == nil {
		t.Fatal("tampered payload accepted")
	}
	for _, bad := range []string{"", "a.b.c", strings.Repeat("A", maxTokenLen+1), tok + "x"} {
		if err := a.Verify(KindLogin, bad, &LoginClaims{}); err == nil {
			t.Errorf("accepted %q", bad[:min(len(bad), 20)])
		}
	}
}

func TestIssueAccessToken(t *testing.T) {
	a, _ := newAuth(t)
	u := &model.User{ID: "u1", Email: "a@example.com", Name: "A", SecurityStamp: "stamp"}
	d := &model.Device{ID: "d1", Type: model.DeviceAndroid}
	at, err := a.IssueAccessToken(u, d, MethodPassword, "mobile", true, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	c := &LoginClaims{}
	if err := a.Verify(KindLogin, at.Token, c); err != nil {
		t.Fatal(err)
	}
	if c.Subject != "u1" || c.Device != "d1" || c.SecurityStamp != "stamp" || c.DeviceType != "Android" ||
		!c.Premium || !c.EmailVerified || strings.Join(c.Scope, " ") != ScopePassword || c.AMR[0] != "Application" {
		t.Fatalf("claims = %+v", c)
	}
	if at.ExpiresIn != 3600 {
		t.Fatalf("expires_in = %d", at.ExpiresIn)
	}
}

func TestRefreshTokensRandom(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 100; i++ {
		tok, hash := NewRefreshToken()
		if len(tok) < 64 || hash == tok || seen[tok] {
			t.Fatal("weak refresh token")
		}
		seen[tok] = true
	}
}

func TestPreloginKDFIndexStable(t *testing.T) {
	a, _ := newAuth(t)
	for _, e := range []string{"a@x.y", "b@x.y", ""} {
		i := a.PreloginKDFIndex(e, 6)
		if i < 0 || i >= 6 || i != a.PreloginKDFIndex(e, 6) {
			t.Fatalf("index %d", i)
		}
	}
}

func TestLoadOrCreateKey(t *testing.T) {
	dir := t.TempDir()
	k1, err := LoadOrCreateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, KeyFile))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v, %v", st.Mode(), err)
	}
	k2, err := LoadOrCreateKey(dir)
	if err != nil || !k1.Equal(k2) {
		t.Fatalf("reload: %v", err)
	}
	os.Chmod(filepath.Join(dir, KeyFile), 0o644)
	if _, err := LoadOrCreateKey(dir); err == nil {
		t.Fatal("world-readable key accepted")
	}
	os.WriteFile(filepath.Join(dir, KeyFile), []byte("garbage"), 0o600)
	os.Chmod(filepath.Join(dir, KeyFile), 0o600)
	if _, err := LoadOrCreateKey(dir); err == nil {
		t.Fatal("garbage key accepted")
	}
}

func TestLoadOrCreateCodeKey(t *testing.T) {
	dir := t.TempDir()
	k1, err := LoadOrCreateCodeKey(dir)
	if err != nil || len(k1) != 32 {
		t.Fatalf("create: %d bytes, %v", len(k1), err)
	}
	path := filepath.Join(dir, CodeKeyFile)
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("code key file mode %v, %v", st.Mode(), err)
	}
	k2, err := LoadOrCreateCodeKey(dir)
	if err != nil || string(k1) != string(k2) {
		t.Fatalf("reload: %v", err)
	}
	os.Chmod(path, 0o640)
	if _, err := LoadOrCreateCodeKey(dir); err == nil {
		t.Fatal("group-readable code key accepted")
	}
	os.Chmod(path, 0o600)
	os.WriteFile(path, []byte("abcd\n"), 0o600)
	if _, err := LoadOrCreateCodeKey(dir); err == nil {
		t.Fatal("short code key accepted")
	}
}

func TestBearerToken(t *testing.T) {
	cases := map[string]string{"Bearer abc": "abc", "bearer  abc ": "abc", "Basic abc": "", "": "", "Bearer": ""}
	for h, want := range cases {
		r, _ := newRequest(h)
		if got := BearerToken(r); got != want {
			t.Errorf("%q -> %q, want %q", h, got, want)
		}
	}
}

// FuzzVerify feeds arbitrary strings to the verifier; it must never panic
// and never accept anything not signed by the key.
func FuzzVerify(f *testing.F) {
	a, _ := newAuth(f)
	tok, _ := a.Sign(KindLogin, &LoginClaims{}, time.Hour)
	f.Add(tok)
	f.Add("eyJhbGciOiJub25lIn0.e30.")
	f.Add("a.b.c")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		c := &LoginClaims{}
		if err := a.Verify(KindLogin, s, c); err == nil && s != tok {
			// A different string can verify only if it decodes to the same
			// signed bytes (e.g. base64 variants); the claims must match.
			if c.Issuer != a.Issuer(KindLogin) {
				t.Fatalf("accepted foreign token %q", s)
			}
		}
	})
}
