package sso

import (
	"encoding/json"
	"strings"
	"testing"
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

func TestFlexBool(t *testing.T) {
	tests := map[string]*bool{`true`: ptr(true), `false`: ptr(false), `"true"`: ptr(true), `"false"`: ptr(false),
		`null`: nil, `1`: nil, `"yes"`: nil, `{}`: nil}
	for in, want := range tests {
		var f flexBool
		_ = json.Unmarshal([]byte(in), &f)
		if (f.v == nil) != (want == nil) || (want != nil && *f.v != *want) {
			t.Errorf("%s: %v", in, f.v)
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
		var c idClaims
		_ = json.Unmarshal(b, &c)
	})
}
