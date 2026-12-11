package push

import (
	"net/url"
	"testing"
)

// FuzzNormalizeURI: whatever an operator (or attacker-controlled config)
// supplies, an accepted URI is a plain https origin with an optional clean
// path, and nothing panics.
func FuzzNormalizeURI(f *testing.F) {
	for _, s := range []string{
		"https://push.bitwarden.com", "https://api.bitwarden.eu/", "http://127.0.0.1:1", "https://u:p@h/",
		"https://h/?q", "https://h/#f", "https:///x", "https://h/%2e%2e", "https://h/a//b", "", "://", "https://[::1]:443/x",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := normalizeURI(s, false)
		if err != nil {
			return
		}
		u, err := url.Parse(got)
		if err != nil {
			t.Fatalf("accepted %q -> unparsable %q", s, got)
		}
		if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			t.Fatalf("accepted unsafe %q -> %q", s, got)
		}
		if got[len(got)-1] == '/' {
			t.Fatalf("trailing slash kept: %q", got)
		}
	})
}
