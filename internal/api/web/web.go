// Package web implements the health, version and config endpoints and serves
// the web vault static files.
//
// Ported from vaultwarden's src/api/web.rs and the /api/config, /api/version,
// /api/now, /alive and /api/hibp parts of src/api/core/mod.rs.
//
// Differences from upstream, all deliberate:
//
//   - static files are opened through an os.Root, so ".." segments, absolute
//     paths and symlinks cannot reach outside the web vault directory;
//   - dotfiles and directories are never served;
//   - the HIBP proxy requires a logged-in user and talks only to a fixed host,
//     without following redirects;
//   - the dynamic stylesheet is generated in Go (no SCSS toolchain).
package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/httpx"
)

// compatVersion is the Bitwarden server version this server claims. Clients
// gate features on it ("individual cipher key encryption" 2024.2.0, mobile
// MasterPasswordUnlockData 2025.8.0, ...), so it must track the newest server
// feature set wardend supports, independent of wardend's own version.
//
// It is deliberately not the version of the bundled web vault: a client that
// sees a newer server version uses the endpoints of that version, and raising
// the claim is a decision about what the server implements, taken together
// with the port of those endpoints. It may never exceed the web vault the
// image ships (the web vault would then expect a server newer than the one it
// is served by); TestCompatVersionNotNewerThanWebVault checks that against
// WEB_VAULT_VERSION in the Dockerfile, which Renovate bumps. Raise it when a
// web vault bump brings a server feature the port implements.
const compatVersion = "2026.6.0"

const timeFormat = "2006-01-02T15:04:05.000000Z"

var flagName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,99}$`)

type handler struct {
	d       *app.Deps
	flags   map[string]bool
	hibpKey string
	hibpURL string // overridable in tests
	hc      *http.Client
	ready   readyCache
}

// Register adds the web routes.
func Register(r *httpx.Router, d *app.Deps) error {
	rd := config.NewReader(d.Config.Lookup)
	flags := map[string]bool{"pm-19148-innovation-archive": true}
	for _, f := range rd.List("WARDEND_CLIENT_FEATURE_FLAGS") {
		f = strings.ToLower(f)
		if !flagName.MatchString(f) {
			rd.Fail("WARDEND_CLIENT_FEATURE_FLAGS", "invalid flag name %q", f)
			continue
		}
		flags[f] = true
	}
	hibpKey := rd.Secret("WARDEND_HIBP_API_KEY")
	fill := rd.String("WARDEND_FILL_ASSIST_RULES_URL", "https://fillassist.bitwarden.com")
	if u, err := url.Parse(fill); fill != "" && (err != nil || u.Scheme != "https" || u.Host == "") {
		rd.Fail("WARDEND_FILL_ASSIST_RULES_URL", "must be an https URL")
	}
	suppress := rd.Bool("WARDEND_CLIENT_SUPPRESS_ONBOARDING", false)
	if err := rd.Err(); err != nil {
		return err
	}

	h := &handler{d: d, flags: flags, hibpKey: hibpKey, hibpURL: "https://haveibeenpwned.com/api/v3/breachedaccount/",
		hc: newHIBPClient()}

	r.Handle("GET /alive", h.alive)
	r.Handle("GET /api/alive", h.alive)
	r.Handle("GET /livez", h.livez)
	r.Handle("GET /readyz", h.readyz)
	r.Handle("GET /api/now", h.now)
	r.Handle("GET /api/version", h.version)
	r.Handle("GET /api/config", func(w http.ResponseWriter, _ *http.Request) error {
		return httpx.JSON(w, h.config(fill, suppress))
	})
	r.With(d.RequireAuth(), httpx.RateLimitIP(d.Limits.Unauth)).Handle("GET /api/hibp/breach", h.hibp)

	sv := newStatic(d)
	if sv.fsys != nil {
		r.Handle("GET /app-id.json", h.appID)
		r.Handle("GET /.well-known/apple-app-site-association", h.appleAssociation)
		r.Handle("GET /index.html", func(w http.ResponseWriter, req *http.Request) error {
			http.Redirect(w, req, d.Config.DomainPath+"/", http.StatusMovedPermanently)
			return nil
		})
		css := buildCSS(d.Config)
		r.Handle("GET /css/vaultwarden.css", css.serve)
	}
	// Catch-all for every method: serves the web vault for GET/HEAD and a
	// Bitwarden-shaped 404 for everything else, instead of ServeMux's 405 for
	// a wrong method on an unregistered path.
	r.HandleHTTP("/{path...}", http.HandlerFunc(sv.serve))
	return nil
}

func (h *handler) alive(w http.ResponseWriter, r *http.Request) error {
	// A real (but trivial) query so the health check also covers the database.
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := h.d.Store.DB().PingContext(ctx); err != nil {
		h.d.Log.Error("health check: database ping failed", "err", err)
		return &httpx.Error{Status: http.StatusServiceUnavailable, Message: "Service unavailable."}
	}
	return httpx.JSON(w, h.d.Now().UTC().Format(timeFormat))
}

// Health endpoints for orchestrators. /alive keeps vaultwarden's meaning
// (the server answers and reaches its database) for clients and monitors
// that already call it; it is the readiness answer under its old name.
// /livez and /readyz split it so a database outage takes the instance out
// of rotation without the orchestrator restarting a process that is fine:
//
//   - /livez: the process serves HTTP. No database, no work.
//   - /readyz: the database answers a ping (3s bound).
//
// Both answer an empty 200, or 503 with the generic error body: nothing
// beyond up or down. No per-IP rate limit (probes come from the node's
// address and would share it); instead the readiness ping runs at most
// once a second and every caller in that second gets its answer, so the
// request rate does not reach the database.
func (h *handler) livez(w http.ResponseWriter, _ *http.Request) error {
	return httpx.NoContent(w)
}

func (h *handler) readyz(w http.ResponseWriter, r *http.Request) error {
	if !h.ready.check(r.Context(), h.d.Now(), h.ping) {
		return &httpx.Error{Status: http.StatusServiceUnavailable, Message: "Service unavailable."}
	}
	return httpx.NoContent(w)
}

func (h *handler) ping(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := h.d.Store.DB().PingContext(ctx); err != nil {
		h.d.Log.Warn("readiness: database ping failed", "err", httpx.LogErr(err))
		return false
	}
	return true
}

// readyCache shares one readiness answer per second between callers.
type readyCache struct {
	mu sync.Mutex
	at time.Time
	ok bool
}

func (c *readyCache) check(ctx context.Context, now time.Time, ping func(context.Context) bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && now.Sub(c.at) >= 0 && now.Sub(c.at) < time.Second {
		return c.ok
	}
	c.ok, c.at = ping(ctx), now
	return c.ok
}

func (h *handler) now(w http.ResponseWriter, _ *http.Request) error {
	return httpx.JSON(w, h.d.Now().UTC().Format(timeFormat))
}

func (h *handler) version(w http.ResponseWriter, _ *http.Request) error {
	v := h.d.Config.Version
	if v == "" {
		v = "dev"
	}
	return httpx.JSON(w, v)
}

// signupsDisabled hides registration: closed signups, or SSO-only, where
// accounts come from the identity provider (as vaultwarden).
func signupsDisabled(c *config.Config) bool {
	return (!c.SignupsAllowed && len(c.SignupsDomainsAllowed) == 0) || c.SSOOnly()
}

func (h *handler) config(fillAssist string, suppress bool) map[string]any {
	c := h.d.Config
	domain := strings.TrimRight(c.Domain, "/")
	var gitHash any
	if c.Commit != "" && c.Commit != "unknown" {
		gitHash = c.Commit
	}
	var fill any
	if fillAssist != "" {
		fill = fillAssist
	}
	return map[string]any{
		"version": compatVersion,
		"gitHash": gitHash,
		"server":  map[string]any{"name": "wardend", "url": "https://github.com/JanWelker/wardend"},
		"settings": map[string]any{
			"disableUserRegistration":         signupsDisabled(c),
			"suppressOnboardingInterstitials": suppress,
		},
		"environment": map[string]any{
			"vault":           domain,
			"api":             domain + "/api",
			"identity":        domain + "/identity",
			"notifications":   domain + "/notifications",
			"sso":             "",
			"cloudRegion":     nil,
			"fillAssistRules": fill,
		},
		// pushTechnology 0 = none: clients poll and use the websocket hub.
		"push":          map[string]any{"pushTechnology": 0, "vapidPublicKey": nil},
		"featureStates": h.flags,
		"communication": nil,
		"object":        "config",
	}
}

func (h *handler) appID(w http.ResponseWriter, _ *http.Request) error {
	w.Header().Set("Content-Type", "application/fido.trusted-apps+json")
	w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
	return json.NewEncoder(w).Encode(map[string]any{
		"trustedFacets": []any{map[string]any{
			"version": map[string]any{"major": 1, "minor": 0},
			// FIDO wants the web origin with an empty path.
			"ids": []string{h.d.Config.DomainOrigin, "ios:bundle-id:com.8bit.bitwarden", "android:apk-key-hash:dUGFzUzf3lmHSLBDBIv+WaFyZMI"},
		}},
	})
}

func (h *handler) appleAssociation(w http.ResponseWriter, _ *http.Request) error {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
	return json.NewEncoder(w).Encode(map[string]any{
		"webcredentials": map[string]any{"apps": []string{"LTZ2PFU5D6.com.8bit.bitwarden", "LTZ2PFU5D6.com.8bit.bitwarden.beta"}},
	})
}

// newHIBPClient is the client of the breach check. It never follows a
// redirect: the request carries the operator's API key in a header that a
// redirect would hand to whichever host it names (see httpx.RefuseRedirects).
func newHIBPClient() *http.Client {
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{Proxy: httpx.ProxyFromEnv().For, MaxIdleConns: 2},
		CheckRedirect: httpx.RefuseRedirects,
	}
}

// hibp proxies the breach check for a username. Without an API key it returns
// the same "check manually" placeholder entry as upstream rather than an
// empty list, which would wrongly read as "no breaches".
func (h *handler) hibp(w http.ResponseWriter, r *http.Request) error {
	username := r.URL.Query().Get("username")
	if username == "" || len(username) > 320 {
		return httpx.BadRequest("Invalid username.")
	}
	esc := strings.ReplaceAll(url.QueryEscape(username), "+", "%20")
	if h.hibpKey == "" {
		return httpx.JSON(w, []any{map[string]any{
			"name": "HaveIBeenPwned", "title": "Manual HIBP Check", "domain": "haveibeenpwned.com",
			"breachDate": "2019-08-18T00:00:00Z", "addedDate": "2019-08-18T00:00:00Z",
			"description": "Go to: <a href=\"https://haveibeenpwned.com/account/" + esc +
				"\" target=\"_blank\" rel=\"noreferrer\">https://haveibeenpwned.com/account/" + esc +
				"</a> for a manual check.<br/><br/>HaveIBeenPwned API key not set!",
			"logoPath": "", "pwnCount": 0, "dataClasses": []string{"Error - No API key set!"},
		}})
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, //nolint:gosec // G704: base URL is operator config; the username is query-escaped
		h.hibpURL+esc+"?truncateResponse=false&includeUnverified=false", http.NoBody)
	if err != nil {
		return httpx.Internal(err)
	}
	req.Header.Set("hibp-api-key", h.hibpKey)
	req.Header.Set("User-Agent", "wardend")
	resp, err := h.hc.Do(req) //nolint:gosec // G704: see the request above
	if err != nil {
		return httpx.Internal(fmt.Errorf("hibp request: %w", err))
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return httpx.NotFound("")
	}
	if resp.StatusCode != http.StatusOK {
		return httpx.Internal(fmt.Errorf("hibp status %d", resp.StatusCode))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil || !json.Valid(body) {
		return httpx.Internal(errors.New("hibp: bad response"))
	}
	w.Header().Set("Content-Type", "application/json")
	_, err = w.Write(body)
	return err
}

// ---- custom stylesheet ----

type stylesheet struct {
	body []byte
	etag string
}

func isLocal(c *config.Config) bool {
	h := c.DomainURL.Hostname()
	return h == "localhost" || strings.HasSuffix(h, ".localhost") || h == "127.0.0.1" || h == "::1"
}

// buildCSS renders the rules that hide web vault features this server is
// configured not to offer (the patched web vault builds request
// /css/vaultwarden.css and use the .vw-* helper classes).
func buildCSS(c *config.Config) *stylesheet {
	hide := []string{
		// always: features that do not exist on a self-hosted server
		`bit-nav-item[route="settings/subscription"]`,
		`a[href$="/settings/sponsored-families"]`,
		`bit-nav-item[route="settings/two-factor"]`, `a[href$="/settings/two-factor"]`,
		`app-organization-plans > form > bit-section:nth-child(2)`,
		`app-security > app-two-factor-setup > form`,
		`ng-dropdown-panel div.ng-dropdown-panel-items div:has(> [title="Firefox Relay"])`,
		`ng-dropdown-panel div.ng-dropdown-panel-items div:has(> [title="DuckDuckGo"])`,
	}
	add := func(cond bool, sel ...string) {
		if cond {
			hide = append(hide, sel...)
		}
	}
	// SSO, as vaultwarden's stylesheet: the SSO button and its email field
	// only with SSO; the "continue" path and the other login options go
	// away with SSO-only, as does passkey login (refused there).
	sso, only := c.SSO.Enabled, c.SSOOnly()
	add(!sso, `.vw-email-sso`, `.vw-sso-login`)
	add(sso, `.vw-email-continue`, `.vw-continue-login`)
	add(!sso || only, `.vw-other-login`)
	add(only, `.vw-or-text`, `.vw-passkey-login`,
		`app-user-layout app-password-settings app-webauthn-login-settings > button`)
	add(signupsDisabled(c), `app-root a[routerlink="/signup"]`)
	add(c.Disable2FARemember, `app-two-factor-auth > form > bit-form-control`)
	add(!c.MailEnabled(), `.providers-2fa-1`)
	add(!c.IsHTTPS() && !isLocal(c), `.providers-2fa-7`)
	add(!c.EmergencyAccessAllowed, `bit-nav-item[route="settings/emergency-access"]`)
	add(!c.SendsAllowed, `bit-nav-item[route="sends"]`)
	add(!c.PasswordHintsAllowed, `a[routerlink="/hint"]`, `.vw-password-hint`)
	add(!c.EmailChangeAllowed, `div:has(> app-change-email)`)
	sort.Strings(hide)
	var b strings.Builder
	b.WriteString("/* generated by wardend */\n")
	b.WriteString(strings.Join(hide, ",\n"))
	b.WriteString(" {\n  display: none !important;\n}\n")
	sum := sha256.Sum256([]byte(b.String()))
	return &stylesheet{body: []byte(b.String()), etag: `"` + hex.EncodeToString(sum[:16]) + `"`}
}

func (s *stylesheet) serve(w http.ResponseWriter, r *http.Request) error {
	h := w.Header()
	h.Set("Content-Type", "text/css; charset=utf-8")
	h.Set("ETag", s.etag)
	h.Set("Cache-Control", "no-cache")
	if r.Header.Get("If-None-Match") == s.etag {
		w.WriteHeader(http.StatusNotModified)
		return nil
	}
	_, err := w.Write(s.body)
	return err
}
