package sso

import (
	"net/url"
	"testing"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
)

// The pending-login cookie carries the __Secure- prefix exactly when it is
// Secure (https public URL); on an http URL (local development) a prefixed
// cookie would be rejected by browsers, so the plain name is used.
func TestPendingCookieName(t *testing.T) {
	for _, tc := range []struct {
		domain, name string
		secure       bool
	}{
		{"https://vault.example.com", "__Secure-WARDEND_SSO_PENDING", true},
		{"http://localhost:8000", "WARDEND_SSO_PENDING", false},
	} {
		u, err := url.Parse(tc.domain)
		if err != nil {
			t.Fatal(err)
		}
		h := &handler{d: &app.Deps{Config: &config.Config{Domain: tc.domain, DomainURL: u, DomainPath: "/vault"}}}
		c := h.pendingCookieOf("v", 60)
		if c.Name != tc.name || c.Secure != tc.secure || c.Path != "/vault/identity/connect/" || !c.HttpOnly {
			t.Errorf("%s: cookie %+v, want name %q secure %v", tc.domain, c, tc.name, tc.secure)
		}
	}
}
