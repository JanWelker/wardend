package twofactor

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
)

func TestNormalizeDuoHost(t *testing.T) {
	tests := []struct {
		in, want string
		ok       bool
	}{
		{"api-1234abcd.duosecurity.com", "api-1234abcd.duosecurity.com", true},
		{"API-1234ABCD.DuoSecurity.com", "api-1234abcd.duosecurity.com", true},
		{"https://api-1234abcd.duosecurity.com", "api-1234abcd.duosecurity.com", true},
		{"https://api-1234abcd.duosecurity.com/", "api-1234abcd.duosecurity.com", true},
		{" api-1234abcd.duosecurity.com ", "api-1234abcd.duosecurity.com", true},
		{"http://api-1234abcd.duosecurity.com", "", false},
		{"api-1234abcd.duosecurity.com:8443", "", false},
		{"https://api-1234abcd.duosecurity.com/path", "", false},
		{"https://user@api-1234abcd.duosecurity.com", "", false},
		{"api-1234abcd.duosecurity.com.evil.example", "", false},
		{"evil.example/api-1234abcd.duosecurity.com", "", false},
		{"api-1234abcd.duosecurity.com.", "", false},
		{"api-1234abc.duosecurity.com", "", false},
		{"api-1234abcde.duosecurity.com", "", false},
		{"api-1234abcd.duofederal.com", "", false},
		{"xapi-1234abcd.duosecurity.com", "", false},
		{"api-1234abcd%2eduosecurity.com", "", false},
		{"169.254.169.254", "", false},
		{"localhost", "", false},
		{"[::1]", "", false},
		{"", "", false},
		{"api-1234abcd.duosecurity.com\n", "api-1234abcd.duosecurity.com", true}, // trimmed
		{"api-1234abcd.duosecurity.com\x00", "", false},
	}
	for _, tc := range tests {
		got, ok := normalizeDuoHost(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Errorf("normalizeDuoHost(%q) = %q, %v", tc.in, got, ok)
		}
	}
}

func TestDuoConfig(t *testing.T) {
	ik, sk := "DIABCDEFGHIJKLMNOPQR", strings.Repeat("s", 40)
	tests := []struct {
		name   string
		env    map[string]string
		global bool
		err    bool
	}{
		{"unset", nil, false, false},
		{"complete", map[string]string{"WARDEND_DUO_IKEY": ik, "WARDEND_DUO_SKEY": sk, "WARDEND_DUO_HOST": "api-1234abcd.duosecurity.com"}, true, false},
		{"https host", map[string]string{"WARDEND_DUO_IKEY": ik, "WARDEND_DUO_SKEY": sk, "WARDEND_DUO_HOST": "https://api-1234abcd.duosecurity.com"}, true, false},
		{"http host", map[string]string{"WARDEND_DUO_IKEY": ik, "WARDEND_DUO_SKEY": sk, "WARDEND_DUO_HOST": "http://api-1234abcd.duosecurity.com"}, false, true},
		{"other host", map[string]string{"WARDEND_DUO_IKEY": ik, "WARDEND_DUO_SKEY": sk, "WARDEND_DUO_HOST": "duo.internal"}, false, true},
		{"missing host", map[string]string{"WARDEND_DUO_IKEY": ik, "WARDEND_DUO_SKEY": sk}, false, true},
		{"missing secret", map[string]string{"WARDEND_DUO_IKEY": ik, "WARDEND_DUO_HOST": "api-1234abcd.duosecurity.com"}, false, true},
		{"short secret", map[string]string{"WARDEND_DUO_IKEY": ik, "WARDEND_DUO_SKEY": "short", "WARDEND_DUO_HOST": "api-1234abcd.duosecurity.com"}, false, true},
		{"bad client id", map[string]string{"WARDEND_DUO_IKEY": "di-lower", "WARDEND_DUO_SKEY": sk, "WARDEND_DUO_HOST": "api-1234abcd.duosecurity.com"}, false, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.Default()
			cfg.Lookup = config.MapLookup(tc.env)
			s, err := newDuo(cfg)
			if (err != nil) != tc.err || (err == nil && (s.global != nil) != tc.global) {
				t.Fatalf("newDuo = %+v, %v", s, err)
			}
		})
	}
}

func TestPublicAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"52.1.2.3": true, "2606:4700::1": true,
		"127.0.0.1": false, "10.0.0.1": false, "172.16.0.1": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.0.1": false, "0.0.0.0": false, "::1": false, "fe80::1": false, "fc00::1": false,
		"::ffff:127.0.0.1": false, "64:ff9b::a00:1": false, "64:ff9b::3401:203": true, "224.0.0.1": false,
	} {
		if got := publicAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("publicAddr(%s) = %v", addr, got)
		}
	}
}

func TestParseDuoToken(t *testing.T) {
	state := strings.Repeat("a", duoStateLen)
	tests := []struct {
		in string
		ok bool
	}{
		{"code|" + state, true},
		{" code|" + state + " ", true},
		{"|" + state, false},
		{"code|" + state[:63], false},
		{"code|" + state + "|x", false},
		{"code", false},
		{"co de|" + state, false},
		{strings.Repeat("c", 513) + "|" + state, false},
		{"códe|" + state, false},
	}
	for _, tc := range tests {
		if _, _, ok := parseDuoToken(tc.in); ok != tc.ok {
			t.Errorf("parseDuoToken(%q) = %v", tc.in, ok)
		}
	}
}

func FuzzParseDuoToken(f *testing.F) {
	f.Add("code|" + strings.Repeat("a", duoStateLen))
	f.Add("|||")
	f.Fuzz(func(t *testing.T, tok string) {
		code, state, ok := parseDuoToken(tok)
		if ok && (code == "" || len(state) != duoStateLen || strings.ContainsAny(state, "| ") || len(code) > 512) {
			t.Fatalf("parseDuoToken(%q) = %q, %q", tok, code, state)
		}
	})
}

func FuzzNormalizeDuoHost(f *testing.F) {
	f.Add("api-1234abcd.duosecurity.com")
	f.Add("https://api-1234abcd.duosecurity.com/")
	f.Fuzz(func(t *testing.T, in string) {
		h, ok := normalizeDuoHost(in)
		if ok && (!strings.HasPrefix(h, "api-") || !strings.HasSuffix(h, ".duosecurity.com") || len(h) != 28) {
			t.Fatalf("normalizeDuoHost(%q) = %q", in, h)
		}
	})
}
