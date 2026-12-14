package sso

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/JanWelker/wardend/internal/config"
)

func TestValidClientState(t *testing.T) {
	tests := map[string]bool{
		strings.Repeat("a", 64) + "_identifier=00000000-01DC-01DC-01DC-000000000000":                  true,
		strings.Repeat("a", 64) + "_identifier=00000000-01DC-01DC-01DC-000000000000:clientId=browser": true,
		"":                       false,
		"a b":                    false,
		"a\nb":                   false,
		strings.Repeat("a", 513): false,
		"café":                   false,
	}
	for in, want := range tests {
		if got := validClientState(in); got != want {
			t.Errorf("validClientState(%q) = %v", in, got)
		}
	}
}

func TestAllowedRedirect(t *testing.T) {
	tests := []struct {
		client, uri string
		want        bool
	}{
		{"desktop", "bitwarden://sso-callback", true},
		{"mobile", "bitwarden://sso-callback", true},
		{"mobile", "http://localhost:8065", false},
		{"cli", "http://localhost:8065", true},
		{"cli", "http://localhost:8070", true},
		{"cli", "http://localhost:8064", false},
		{"cli", "http://localhost:8065/x", false},
		{"cli", "http://127.0.0.1:8065", false},
		{"cli", "https://localhost:8065", false},
		{"cli", "http://localhost:8065@evil.example.com", false},
		{"connector", "bitwarden://sso-callback", false},
	}
	for _, tt := range tests {
		if got := allowedRedirectWithDomain("https://vault.example.com", tt.client, tt.uri); got != tt.want {
			t.Errorf("%s %s: %v", tt.client, tt.uri, got)
		}
	}
	if !allowedRedirectWithDomain("https://vault.example.com/", "web", "https://vault.example.com/sso-connector.html") ||
		allowedRedirectWithDomain("https://vault.example.com", "web", "https://vault.example.com.evil.example.com/sso-connector.html") {
		t.Error("web redirect")
	}
}

func TestClaimsFromMap(t *testing.T) {
	// email_verified: a boolean or the strings "true"/"false"; anything else
	// present is false, absent is nil.
	ev := map[string]*bool{`true`: ptr(true), `false`: ptr(false), `"true"`: ptr(true), `"false"`: ptr(false),
		`null`: ptr(false), `1`: ptr(false), `"yes"`: ptr(false), `"TRUE"`: ptr(false), `{}`: ptr(false)}
	for in, want := range ev {
		mc := jwt.MapClaims{}
		if err := json.Unmarshal([]byte(`{"email_verified":`+in+`}`), &mc); err != nil {
			t.Fatal(err)
		}
		c, err := claimsFromMap(mc)
		if err != nil || c.EmailVerified == nil || *c.EmailVerified != *want {
			t.Errorf("email_verified %s: %v %v", in, c, err)
		}
	}
	c, err := claimsFromMap(jwt.MapClaims{})
	if err != nil || c.EmailVerified != nil {
		t.Errorf("absent email_verified: %v %v", c, err)
	}
	// Keys match exactly: a custom claim differing in case is not the
	// standard one (encoding/json would have matched it).
	c, err = claimsFromMap(jwt.MapClaims{"Email": "victim@example.com", "EMAIL_VERIFIED": true, "Sub": "x"})
	if err != nil || c.Email != "" || c.EmailVerified != nil || c.Subject != "" {
		t.Errorf("case-folded claims read: %+v %v", c, err)
	}
	// A standard claim of the wrong type is an error, not "absent".
	for _, mc := range []jwt.MapClaims{{"email": 1}, {"sub": true}, {"nonce": []any{"a"}}, {"aud": 3}, {"iat": "x"}} {
		if _, err := claimsFromMap(mc); err == nil {
			t.Errorf("%v accepted", mc)
		}
	}
}

func ptr(b bool) *bool { return &b }

func FuzzValidClientState(f *testing.F) {
	f.Add(strings.Repeat("a", 64) + "_identifier=x")
	f.Fuzz(func(t *testing.T, s string) {
		if validClientState(s) && (len(s) > 512 || strings.ContainsAny(s, " \r\n\t")) {
			t.Fatalf("accepted %q", s)
		}
	})
}

func FuzzAllowedRedirect(f *testing.F) {
	for _, c := range []string{"web", "browser", "desktop", "mobile", "cli"} {
		f.Add(c, "http://localhost:8065")
		f.Add(c, "bitwarden://sso-callback")
		f.Add(c, "https://vault.example.com/sso-connector.html")
	}
	f.Fuzz(func(t *testing.T, client, uri string) {
		if !allowedRedirectWithDomain("https://vault.example.com", client, uri) {
			return
		}
		ok := uri == "bitwarden://sso-callback" || uri == "https://vault.example.com/sso-connector.html"
		for p := 8065; p <= 8070; p++ {
			ok = ok || uri == "http://localhost:"+itoa(p)
		}
		if !ok {
			t.Fatalf("%s may redirect to %q", client, uri)
		}
	})
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func FuzzParseJWKS(f *testing.F) {
	f.Add([]byte(`{"keys":[{"kty":"RSA","n":"AQAB","e":"AQAB","kid":"a"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"EC","crv":"P-256","x":"AA","y":"AA"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AA"}]}`))
	f.Add([]byte(`{"keys":[{"kty":"oct","k":"AA"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		keys, err := parseJWKS(b)
		if err != nil {
			return
		}
		if len(keys) == 0 || len(keys) > maxJWKSKeys {
			t.Fatalf("%d keys", len(keys))
		}
		for _, k := range keys {
			if k.key == nil {
				t.Fatal("nil key")
			}
		}
	})
}

func FuzzIDTokenClaims(f *testing.F) {
	f.Add([]byte(`{"sub":"a","email_verified":"true","aud":["x"]}`))
	f.Fuzz(func(_ *testing.T, b []byte) {
		mc := jwt.MapClaims{}
		if json.Unmarshal(b, &mc) != nil {
			return
		}
		_, _ = claimsFromMap(mc)
	})
}

// The log line of a refused authentication context names the claim and the
// setting, so an operator can tell a provider that ignores the request
// from a user who authenticated the wrong way.
func TestAuthContextMessages(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	p := &provider{cfg: &config.SSO{MaxAge: time.Hour, MaxAgeSet: true, ACRValues: []string{"mfa"}}}
	tests := []struct {
		c    idClaims
		want string
	}{
		{idClaims{ACR: "mfa"}, "auth_time missing: WARDEND_SSO_MAX_AGE is set"},
		{idClaims{ACR: "mfa", AuthTime: now.Add(-2 * time.Hour)}, "older than WARDEND_SSO_MAX_AGE (1h0m0s)"},
		{idClaims{ACR: "mfa", AuthTime: now.Add(10 * time.Minute)}, "in the future"},
		{idClaims{AuthTime: now}, "acr missing: WARDEND_SSO_ACR_VALUES is set"},
		{idClaims{AuthTime: now, ACR: "pwd\n"}, `acr "pwd?" is not one of WARDEND_SSO_ACR_VALUES`},
		{idClaims{AuthTime: now.Add(-time.Hour), ACR: "mfa"}, ""},
	}
	for _, tt := range tests {
		err := p.authContextOK(&tt.c, now)
		if tt.want == "" {
			if err != nil {
				t.Errorf("%+v: %v", tt.c, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%+v: %v, want %q", tt.c, err, tt.want)
		}
	}
}

func TestAuthTimeClaim(t *testing.T) {
	for in, ok := range map[string]bool{`1800000000`: true, `1800000000.5`: true, `"1800000000"`: false, `0`: false,
		`-5`: false, `1e300`: false, `true`: false} {
		mc := jwt.MapClaims{}
		if err := json.Unmarshal([]byte(`{"auth_time":`+in+`}`), &mc); err != nil {
			t.Fatal(err)
		}
		c, err := claimsFromMap(mc)
		if (err == nil) != ok || ok && c.AuthTime.Unix() != 1_800_000_000 {
			t.Errorf("auth_time %s: %v %v", in, c, err)
		}
	}
}
