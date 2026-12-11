package web_test

import (
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
)

// The connector pages of the pinned web vault build: each loads only bundle
// scripts through <script src>, with no inline script or style.
const shippedPage = `<!doctype html><html><head><meta charset="utf-8"/><link href="styles.7b4e836b041b0b1d10ae.css" rel="stylesheet"></head>` +
	`<body><script defer="defer" src="connectors/x.84b26889c52a9ee9fb01.js"></script></body></html>`

func connectorServer(t *testing.T, pages map[string]string, mut func(*config.Config)) (get func(string) (int, http.Header, string)) {
	t.Helper()
	dir := fakeVault(t)
	for n, body := range pages {
		writeFile(t, filepath.Join(dir, n), body)
	}
	srv := newServer(t, func(c *config.Config) {
		c.WebVaultEnabled, c.WebVaultDir = true, dir
		if mut != nil {
			mut(c)
		}
	})
	return func(p string) (int, http.Header, string) { return rawGet(t, srv, "GET", p) }
}

func directive(csp, name string) string {
	for _, d := range strings.Split(csp, ";") {
		d = strings.TrimSpace(d)
		if d == name || strings.HasPrefix(d, name+" ") {
			return d
		}
	}
	return ""
}

// Every connector page has its own CSP: scripts only from the page's own
// origin, nothing embedded or submitted, and framing only where a client
// needs it.
func TestConnectorPagesHaveTheirOwnPolicy(t *testing.T) {
	pages := map[string]string{}
	names := []string{
		"webauthn-connector.html", "webauthn-fallback-connector.html", "webauthn-mobile-connector.html",
		"sso-connector.html", "duo-redirect-connector.html", "redirect-connector.html",
		"proxy-cookie-redirect-connector.html",
		"duo-connector.html", "captcha-connector.html", // not in the pinned build: the policy for unknown pages
	}
	for _, n := range names {
		pages[n] = shippedPage
	}
	get := connectorServer(t, pages, func(c *config.Config) { c.AllowedIframeAncestors = "https://portal.example.com" })
	for _, n := range names {
		st, h, body := get("/" + n)
		csp := h.Get("Content-Security-Policy")
		if st != http.StatusOK || body != shippedPage {
			t.Fatalf("%s: status %d, page changed", n, st)
		}
		for want, got := range map[string]string{
			"script-src 'self'":  directive(csp, "script-src"),
			"default-src 'none'": directive(csp, "default-src"),
			"object-src 'none'":  directive(csp, "object-src"),
			"base-uri 'none'":    directive(csp, "base-uri"),
			"form-action 'none'": directive(csp, "form-action"),
			"connect-src 'self'": directive(csp, "connect-src"),
		} {
			if got != want {
				t.Errorf("%s: %q, want %q (CSP %q)", n, got, want, csp)
			}
		}
		for _, bad := range []string{"unsafe-inline", "unsafe-eval", "*.", " https:", " http:"} {
			if d := directive(csp, "script-src"); strings.Contains(d, bad) {
				t.Errorf("%s: script-src %q contains %q", n, d, bad)
			}
		}
		fa := directive(csp, "frame-ancestors")
		switch n {
		case "webauthn-connector.html", "duo-connector.html", "captcha-connector.html":
			// Framed by the web vault, the extensions and the desktop app.
			for _, src := range []string{"'self'", "chrome-extension://nngceckbapebfimnlniiiahkandclblb", "moz-extension://*", "bw-desktop-file:", "file:", "https://portal.example.com"} {
				if !strings.Contains(fa, src) {
					t.Errorf("%s: frame-ancestors %q lacks %q", n, fa, src)
				}
			}
			if h.Get("X-Frame-Options") != "" {
				t.Errorf("%s: X-Frame-Options %q would block the clients", n, h.Get("X-Frame-Options"))
			}
		default:
			if fa != "frame-ancestors 'none'" || h.Get("X-Frame-Options") != "DENY" {
				t.Errorf("%s: frame-ancestors %q, X-Frame-Options %q; a top-level page must refuse framing", n, fa, h.Get("X-Frame-Options"))
			}
		}
		if n == "duo-connector.html" || n == "captcha-connector.html" {
			if d := directive(csp, "frame-src"); !strings.Contains(d, "duosecurity.com") {
				t.Errorf("legacy Duo page cannot frame Duo: %q", d)
			}
		} else if d := directive(csp, "frame-src"); d != "frame-src 'none'" {
			t.Errorf("%s: %q", n, d)
		}
		// The other security headers stay.
		if h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Referrer-Policy") == "" {
			t.Errorf("%s: security headers missing: %v", n, h)
		}
	}
}

// An inline script in a page (none in the pinned build) is allowed by hash,
// computed from the file being served, and only that script.
func TestConnectorInlineScriptIsHashed(t *testing.T) {
	const js = "window.name='x'"
	page := `<html><body><script>` + js + `</script><script src="a.js"></script></body></html>`
	get := connectorServer(t, map[string]string{"sso-connector.html": page, "webauthn-connector.html": shippedPage}, nil)
	sum := sha256.Sum256([]byte(js))
	want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	_, h, _ := get("/sso-connector.html")
	if sp := directive(h.Get("Content-Security-Policy"), "script-src"); sp != "script-src 'self' "+want {
		t.Fatalf("script-src %q, want the hash of the inline script", sp)
	}
	_, h, _ = get("/webauthn-connector.html")
	if sp := directive(h.Get("Content-Security-Policy"), "script-src"); sp != "script-src 'self'" {
		t.Fatalf("script-src %q for a page without inline script", sp)
	}
}

// Pages other than connectors keep the main policy.
func TestConnectorPolicyDoesNotLeakToOtherPages(t *testing.T) {
	get := connectorServer(t, map[string]string{"sso-connector.html": shippedPage}, nil)
	_, h, _ := get("/")
	if h.Get("X-Frame-Options") != "SAMEORIGIN" || directive(h.Get("Content-Security-Policy"), "script-src") != "script-src 'self' 'wasm-unsafe-eval'" {
		t.Fatalf("index: %v", h)
	}
}
