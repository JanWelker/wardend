package web

import (
	"crypto/sha256"
	"encoding/base64"
	"regexp"
	"strings"

	"github.com/JanWelker/wardend/internal/httpx"
)

// Connector pages (*connector.html) are small static pages of the web vault
// bundle that clients open to finish a Duo, WebAuthn or SSO step. They used to
// be served with the Content-Security-Policy and X-Frame-Options removed (as
// vaultwarden and Bitwarden's own nginx do), because one of them is framed by
// the clients. Each page now gets its own policy:
//
//   - the shipped pages load only their own bundle scripts and stylesheet, so
//     script-src is 'self' (plus a hash for every inline script the page has,
//     computed from the file that is being served; the pinned build has none);
//   - nothing is embedded, nothing is submitted (form-action, frame-src,
//     object-src and base-uri are closed), and connect-src is 'self' (the Duo
//     page fetches its translations);
//   - only webauthn-connector.html is framed (by the web vault, the browser
//     extensions and the desktop app, which show it in an iframe); every other
//     page is opened as a top-level page, popup or mobile web view and refuses
//     framing (frame-ancestors 'none' and X-Frame-Options DENY).
//
// Navigations the pages perform (to the Duo authorize URL, the vault's own
// routes, bitwarden:// deep links) are not restricted by CSP. The SSO page only
// needs 'self': it reads code and state from the query string and navigates to
// the vault's own origin.

// framedConnectors are the connector pages clients embed in an iframe.
var framedConnectors = map[string]bool{"webauthn-connector.html": true}

// topLevelConnectors are the pages shipped by the pinned web vault that are
// never framed.
var topLevelConnectors = map[string]bool{
	"duo-redirect-connector.html":          true,
	"proxy-cookie-redirect-connector.html": true,
	"redirect-connector.html":              true,
	"sso-connector.html":                   true,
	"webauthn-fallback-connector.html":     true,
	"webauthn-mobile-connector.html":       true,
}

// framingClients are the clients that show webauthn-connector.html in an
// iframe besides the web vault itself: the desktop app (file: or its custom
// scheme), the Safari extension, and the browser extensions the main policy
// lists.
const framingClients = httpx.OfficialFrameAncestors + " file: bw-desktop-file: safari-web-extension:"

func isConnector(name string) bool { return strings.HasSuffix(name, "connector.html") }

// connectorHeaders returns the Content-Security-Policy and X-Frame-Options
// (empty when none is set) for a connector page whose HTML is html.
func connectorHeaders(name string, html []byte, extraAncestors string) (csp, xfo string) {
	script := "script-src 'self'"
	for _, h := range inlineScriptHashes(html) {
		script += " " + h
	}
	var ancestors, frames string
	switch {
	case framedConnectors[name]:
		ancestors = strings.TrimSpace("'self' " + framingClients + " " + extraAncestors)
		frames = "'none'"
	case topLevelConnectors[name]:
		ancestors, frames, xfo = "'none'", "'none'", "DENY"
	default:
		// A connector this build does not know (an older or newer web vault in
		// the directory, such as the Duo v2 page that frames Duo): keep the
		// framing the clients may rely on and allow Duo frames, but still
		// close scripts, objects and base.
		ancestors = strings.TrimSpace("'self' " + framingClients + " " + extraAncestors)
		frames = "https://*.duosecurity.com https://*.duofederal.com"
	}
	return strings.Join([]string{
		"default-src 'none'",
		script,
		"style-src 'self'",
		"img-src 'self' data:",
		"font-src 'self' data:",
		"connect-src 'self'",
		"frame-src " + frames,
		"object-src 'none'",
		"base-uri 'none'",
		"form-action 'none'",
		"frame-ancestors " + ancestors,
	}, "; "), xfo
}

var scriptSrc = regexp.MustCompile(`(?i)\bsrc\s*=`)

var inlineScript = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script\s*>`)

// inlineScriptHashes returns the CSP hash sources of the script elements
// without a src attribute in html.
func inlineScriptHashes(html []byte) []string {
	var out []string
	for _, m := range inlineScript.FindAllSubmatch(html, -1) {
		if scriptSrc.Match(m[1]) || len(m[2]) == 0 {
			continue
		}
		sum := sha256.Sum256(m[2])
		out = append(out, "'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'")
	}
	return out
}
