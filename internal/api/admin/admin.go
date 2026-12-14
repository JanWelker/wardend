// Package admin implements the /admin panel: a small server-rendered HTML
// interface (plus a JSON user list) for the instance operator.
//
// Differences from vaultwarden, all deliberate:
//   - The panel is enabled only when WARDEND_ADMIN_TOKEN holds an Argon2id PHC
//     string; plain-text tokens are refused by the config. Disabled means every
//     /admin route answers 404.
//   - Configuration is env-only and immutable at runtime, so there is no config
//     editor (and no config.json that could be written through the web).
//   - No outbound calls: the diagnostics page never asks GitHub or Docker Hub
//     for newer versions, which would reveal the instance to third parties.
//   - Every state-changing request needs a CSRF token bound to the session in
//     addition to SameSite=Strict, and is rejected when Origin or
//     Sec-Fetch-Site say it came from another site. The login form carries a
//     double-submit token for the same reason.
//   - The session cookie is a signed token naming a server-side session:
//     logout ends the session even for a copy of the cookie, and a restart
//     ends every session. Changing the admin token ends them too. The cookie
//     is HttpOnly, SameSite=Strict, Secure on https and scoped to the admin
//     path (so it cannot carry the __Host- prefix, which requires Path=/).
//   - Admin pages have their own strict CSP (no scripts at all, own stylesheet
//     only) and are never cacheable or readable cross-origin.
//
// The UI is plain HTML forms and one embedded stylesheet; there is no
// JavaScript.
package admin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
)

//go:embed tpl/*.html
var tplFS embed.FS

//go:embed static/admin.css
var adminCSS []byte

const (
	sessionCookie   = "wardend_admin"
	loginCSRFCookie = "wardend_admin_login"
	// maxSessionAge caps sliding renewal: after this the operator must log in again.
	maxSessionAge = 12 * time.Hour
	maxTokenLen   = 1024

	// Concurrent Argon2id verifications are bounded: each one allocates the
	// PHC's memory cost (64 MiB by default), the largest allocation the
	// server makes, so unbounded parallel logins from many addresses would
	// exhaust the container's memory. There are two pools of one slot each
	// (see login): one for addresses that failed an admin login in the last
	// hour, one for every other address, so that failing addresses cannot
	// keep the operator out. At most two verifications run at once.
	verifySlots = 1
	// freshVerifyWait is how long a login from an address without recent
	// failures waits for its slot; failing addresses never wait.
	freshVerifyWait = 3 * time.Second
	// globalLoginFactor scales the per-IP admin login limit into one limit for
	// hashed login attempts across all clients; the per-IP limiter alone is
	// bypassed by rotating addresses. Each pool has its own such limit.
	globalLoginFactor = 10
	// failureMemory is how long an address counts as failing after a wrong
	// admin token.
	failureMemory = time.Hour

	adminCSP = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

// sessionClaims is the payload of the admin session cookie (auth.KindAdmin).
type sessionClaims struct {
	auth.Base
	CSRF    string `json:"csrf"`
	Started int64  `json:"started"`
	// TokenID binds the session to the configured admin token (see tokenID), so
	// rotating the token ends every existing session.
	TokenID string `json:"tid"`
	// SID names the session in the server-side registry (see sessionRegistry);
	// a cookie whose session was ended there is refused.
	SID string `json:"sid"`
}

// verifyPHC is replaced in tests to observe concurrency.
var verifyPHC = crypto.VerifyArgon2idPHC

// tokenID is a short digest of the configured admin PHC string.
func tokenID(phc string) string {
	sum := sha256.Sum256([]byte(phc))
	return base64.RawURLEncoding.EncodeToString(sum[:12])
}

// maxSessions bounds the registry; logging in needs the Argon2id-hashed token,
// so this only matters for an operator who never logs out.
const maxSessions = 64

// sessionRegistry is the server-side list of live admin sessions: a cookie is
// valid only while its session id is registered, so logout ends a session
// even for a copy of the cookie. It is held in memory on purpose: a restart
// ends every admin session (the operator logs in again), which fails closed.
// Ids are stored as SHA-256 digests.
type sessionRegistry struct {
	mu   sync.Mutex
	live map[string]time.Time // digest of the session id -> latest expiry
}

func sidKey(sid string) string {
	sum := sha256.Sum256([]byte(sid))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// add registers or extends a session and drops expired ones; at the cap the
// session expiring first is dropped.
func (g *sessionRegistry) add(sid string, expires, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.live == nil {
		g.live = map[string]time.Time{}
	}
	for k, exp := range g.live {
		if !exp.After(now) {
			delete(g.live, k)
		}
	}
	k := sidKey(sid)
	if _, ok := g.live[k]; !ok && len(g.live) >= maxSessions {
		var oldest string
		for kk, exp := range g.live {
			if oldest == "" || exp.Before(g.live[oldest]) {
				oldest = kk
			}
		}
		delete(g.live, oldest)
	}
	g.live[k] = expires
}

func (g *sessionRegistry) valid(sid string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	exp, ok := g.live[sidKey(sid)]
	return ok && exp.After(now)
}

func (g *sessionRegistry) remove(sid string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.live, sidKey(sid))
}

type session struct {
	sid     string
	csrf    string
	started time.Time
	expires time.Time
}

type handler struct {
	d     *app.Deps
	base  string // public path prefix of the panel, e.g. "/vault/admin"
	tpl   *template.Template
	start time.Time

	// verifySem and globalLogin serve addresses that failed an admin login
	// within failureMemory (recorded in failed); freshSem and freshLogin
	// serve every other address.
	verifySem   chan struct{}
	globalLogin *httpx.Limiter
	freshSem    chan struct{}
	freshLogin  *httpx.Limiter
	failed      *httpx.Limiter
	sessions    sessionRegistry
}

// adminFn is a route handler; s is nil on routes without a session.
type adminFn func(w http.ResponseWriter, r *http.Request, s *session) error

type routeDef struct {
	method string
	path   string
	fn     adminFn
	public bool // no session required (login page, stylesheet)
	login  bool // the login POST: double-submit CSRF instead of a session
}

func (h *handler) routeTable() []routeDef {
	return []routeDef{
		{method: "GET", path: "/admin", fn: h.loginPage, public: true},
		{method: "POST", path: "/admin", fn: h.login, public: true, login: true},
		{method: "POST", path: "/admin/logout", fn: h.logout},
		{method: "GET", path: "/admin/static/admin.css", fn: h.css, public: true},

		{method: "GET", path: "/admin/users", fn: h.usersJSON},
		{method: "GET", path: "/admin/users/overview", fn: h.usersPage},
		{method: "POST", path: "/admin/invite", fn: h.invite},
		{method: "GET", path: "/admin/users/sign-out-all", fn: h.confirmSignOutAll},
		{method: "POST", path: "/admin/users/sign-out-all", fn: h.signOutAll},
		{method: "POST", path: "/admin/users/{id}/deauth", fn: h.deauth},
		{method: "POST", path: "/admin/users/{id}/disable", fn: h.disable},
		{method: "POST", path: "/admin/users/{id}/enable", fn: h.enable},
		{method: "POST", path: "/admin/users/{id}/remove-2fa", fn: h.remove2FA},
		{method: "POST", path: "/admin/users/{id}/unlink-sso", fn: h.unlinkSSO},
		{method: "POST", path: "/admin/users/{id}/link-sso", fn: h.linkSSO},
		{method: "POST", path: "/admin/users/{id}/resend-invite", fn: h.resendInvite},
		{method: "GET", path: "/admin/users/{id}/delete", fn: h.confirmDeleteUser},
		{method: "POST", path: "/admin/users/{id}/delete", fn: h.deleteUser},
		{method: "POST", path: "/admin/invitations/resend", fn: h.resendInvitation},
		{method: "POST", path: "/admin/invitations/revoke", fn: h.revokeInvitation},

		{method: "GET", path: "/admin/organizations/overview", fn: h.orgsPage},
		{method: "GET", path: "/admin/organizations/{id}/invitations", fn: h.orgInvitations},
		{method: "GET", path: "/admin/organizations/{id}/delete", fn: h.confirmDeleteOrg},
		{method: "POST", path: "/admin/organizations/{id}/delete", fn: h.deleteOrg},

		{method: "GET", path: "/admin/diagnostics", fn: h.diagnostics},
		{method: "POST", path: "/admin/test/smtp", fn: h.testSMTP},
		{method: "POST", path: "/admin/config/backup_db", fn: h.backupDB},
	}
}

// MutatingRoutes lists the method patterns of every state-changing admin
// route. Tests iterate over it to prove each one demands a CSRF token.
func MutatingRoutes() []string {
	var out []string
	for _, rt := range (&handler{}).routeTable() {
		if rt.method != http.MethodGet {
			out = append(out, rt.method+" "+rt.path)
		}
	}
	return out
}

// Register adds the admin routes. Without an admin token every /admin path
// answers 404.
func Register(r *httpx.Router, d *app.Deps) error {
	// Catch-alls so that unknown /admin paths (and unsupported methods) are a
	// plain 404 whether or not the panel is enabled; specific routes win.
	notFound := func(_ http.ResponseWriter, _ *http.Request) error { return httpx.NotFound("") }
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		r.Handle(m+" /admin/{p...}", notFound, adminHeaders)
		if d.Config.AdminToken == "" {
			r.Handle(m+" /admin", notFound, adminHeaders)
		}
	}
	if d.Config.AdminToken == "" {
		return nil
	}
	if _, err := crypto.ParseArgon2idPHC(d.Config.AdminToken); err != nil {
		return fmt.Errorf("WARDEND_ADMIN_TOKEN: %w", err)
	}

	tpl, err := template.New("").Funcs(template.FuncMap{}).ParseFS(tplFS, "tpl/*.html")
	if err != nil {
		return err
	}
	h := &handler{d: d, base: d.Config.DomainPath + "/admin", tpl: tpl, start: d.Now(),
		verifySem:   make(chan struct{}, verifySlots),
		globalLogin: httpx.NewLimiter(d.Config.AdminRateLimit.PerMinute*globalLoginFactor, d.Config.AdminRateLimit.Burst*globalLoginFactor, 1, d.Now),
		freshSem:    make(chan struct{}, verifySlots),
		freshLogin:  httpx.NewLimiter(d.Config.AdminRateLimit.PerMinute*globalLoginFactor, d.Config.AdminRateLimit.Burst*globalLoginFactor, 1, d.Now),
		// One token per address, refilled after failureMemory: an empty
		// bucket means "failed recently".
		failed: httpx.NewLimiter(1/failureMemory.Minutes(), 1, d.Config.RateLimitMaxKeys, d.Now)}
	for _, rt := range h.routeTable() {
		var mw []httpx.Middleware
		mw = append(mw, adminHeaders)
		if rt.login {
			mw = append(mw, httpx.RateLimitIP(d.Limits.Admin))
		}
		r.Handle(rt.method+" "+rt.path, h.guard(rt), mw...)
	}
	// "/admin/" -> "/admin"
	r.Handle("GET /admin/{$}", func(w http.ResponseWriter, r *http.Request) error {
		http.Redirect(w, r, h.base, http.StatusSeeOther)
		return nil
	}, adminHeaders)
	return nil
}

// adminHeaders sets the admin response headers. It runs inside the global
// security-header and CORS middleware and overrides them: the web-vault CSP
// does not apply here, and no CORS header may remain.
func adminHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", adminCSP)
		h.Set("Cache-Control", "no-store")
		h.Set("Pragma", "no-cache")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Del("Access-Control-Allow-Origin")
		h.Del("Access-Control-Allow-Credentials")
		h.Del("Access-Control-Allow-Methods")
		h.Del("Access-Control-Allow-Headers")
		h.Del("Access-Control-Max-Age")
		next.ServeHTTP(w, r)
	})
}

// guard wraps a route with the origin check, session and CSRF verification.
func (h *handler) guard(rt routeDef) httpx.HandlerFunc {
	mutating := rt.method != http.MethodGet
	return func(w http.ResponseWriter, r *http.Request) error {
		if !fetchMetadataOK(r) {
			h.d.Log.Warn("admin request refused by fetch metadata", "path", httpx.LogSafe(r.URL.Path), "ip", httpx.LogSafe(app.ClientIP(r)))
			return httpx.Forbidden("Request refused.")
		}
		if mutating {
			if !h.sameOrigin(r) {
				h.d.Log.Warn("admin request from foreign origin refused", "path", httpx.LogSafe(r.URL.Path), "ip", httpx.LogSafe(app.ClientIP(r)))
				return httpx.Forbidden("Cross-site request refused.")
			}
			r.Body = http.MaxBytesReader(w, r.Body, h.d.Config.MaxJSONBody)
			if err := r.ParseForm(); err != nil {
				return httpx.BadRequest("Invalid form.")
			}
		}
		if rt.login {
			c, err := r.Cookie(h.cookieName(loginCSRFCookie))
			if err != nil || !tokenEqual(c.Value, r.PostFormValue("csrf")) {
				return httpx.Forbidden("Invalid or missing CSRF token. Reload the page and try again.")
			}
			return rt.fn(w, r, nil)
		}
		s := h.session(r)
		if s == nil {
			if rt.public {
				return rt.fn(w, r, nil)
			}
			if mutating {
				return httpx.Unauthorized("Not logged in.")
			}
			http.Redirect(w, r, h.loginURL(r), http.StatusSeeOther) //nolint:gosec // G710: loginURL is the configured DomainPath plus a fixed login path; the next parameter is URL-escaped
			return nil
		}
		if mutating {
			got := r.PostFormValue("csrf")
			if got == "" {
				got = r.Header.Get("X-CSRF-Token")
			}
			if !tokenEqual(got, s.csrf) {
				h.d.Log.Warn("admin request without valid CSRF token", "path", httpx.LogSafe(r.URL.Path), "ip", httpx.LogSafe(app.ClientIP(r)))
				return httpx.Forbidden("Invalid or missing CSRF token. Reload the page and try again.")
			}
		}
		h.renew(w, s)
		return rt.fn(w, r, s)
	}
}

func tokenEqual(a, b string) bool {
	return a != "" && len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// sameOrigin rejects state-changing requests that browsers mark as coming
// from another site. Requests without either header (non-browser clients)
// pass here and still need the CSRF token.
func (h *handler) sameOrigin(r *http.Request) bool {
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" && o != h.d.Config.DomainOrigin {
		return false
	}
	return true
}

func (h *handler) loginURL(r *http.Request) string {
	next := safeNext(r.URL.RequestURI())
	if next == "" || next == "/admin" {
		return h.base
	}
	return h.base + "?next=" + url.QueryEscape(next)
}

// safeNext returns s when it is a local path inside the admin area and ""
// otherwise. The redirect target is always the configured path prefix plus
// this value, so it can never leave the site; the checks keep it inside
// /admin and free of control characters and backslashes that some browsers
// treat as slashes.
func safeNext(s string) string {
	if len(s) > 512 || !strings.HasPrefix(s, "/admin") {
		return ""
	}
	if rest := s[len("/admin"):]; rest != "" && rest[0] != '/' && rest[0] != '?' {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= 0x20 || c == 0x7f || c == '\\' {
			return ""
		}
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || strings.HasPrefix(u.Path, "//") {
		return ""
	}
	// Only canonical paths: no dot segments, no empty segments ("/admin/..//evil.com").
	if u.Path != "/admin" && !strings.HasPrefix(u.Path, "/admin/") || path.Clean(u.Path) != u.Path {
		return ""
	}
	return s
}

// ---- session ----

// cookieName is the name the cookie is set and read under: with the
// __Secure- prefix when the public URL is https (browsers then refuse to
// store it from, or send it over, a plain-HTTP connection), the plain name on
// an http URL, where a prefixed cookie without Secure would be rejected.
// __Secure- rather than __Host-: the admin cookies are scoped to the admin
// path so that they are not sent with every request to the web vault and the
// API on the same origin, and __Host- requires Path=/.
func (h *handler) cookieName(name string) string {
	if h.d.Config.IsHTTPS() {
		return "__Secure-" + name
	}
	return name
}

// clearLegacy expires the cookie under its unprefixed name, used before the
// prefix was introduced, so that a copy is not left in the browser.
func (h *handler) clearLegacy(w http.ResponseWriter, name string) {
	if h.d.Config.IsHTTPS() {
		c := h.cookie(name, "", h.base, -1, time.Unix(0, 0)) //nolint:gosec // G124: h.cookie sets the attributes
		c.Name = name
		http.SetCookie(w, c)
	}
}

func (h *handler) cookie(name, value, cookiePath string, maxAge int, expires time.Time) *http.Cookie {
	name = h.cookieName(name)
	return &http.Cookie{ //nolint:gosec // G124: Secure follows the configured scheme on purpose so plain-HTTP dev setups still log in; HttpOnly and SameSite=Strict are always set
		Name: name, Value: value, Path: cookiePath, MaxAge: maxAge, Expires: expires,
		HttpOnly: true, Secure: h.d.Config.IsHTTPS(), SameSite: http.SameSiteStrictMode,
	}
}

func (h *handler) lifetime() time.Duration { return h.d.Config.AdminSessionLifetime }

func (h *handler) issue(w http.ResponseWriter, sid, csrf string, started time.Time) (*session, error) {
	ttl := h.lifetime()
	if rest := started.Add(maxSessionAge).Sub(h.d.Now()); rest < ttl {
		ttl = rest
	}
	c := &sessionClaims{CSRF: csrf, Started: started.Unix(), TokenID: tokenID(h.d.Config.AdminToken), SID: sid}
	c.Subject = "admin"
	tok, err := h.d.Auth.Sign(auth.KindAdmin, c, ttl)
	if err != nil {
		return nil, err
	}
	exp := h.d.Now().Add(ttl)
	h.sessions.add(sid, exp, h.d.Now())
	http.SetCookie(w, h.cookie(sessionCookie, tok, h.base, int(ttl.Seconds()), exp))
	return &session{sid: sid, csrf: csrf, started: started, expires: exp}, nil
}

// session returns the verified session of the request, or nil.
func (h *handler) session(r *http.Request) *session {
	c, err := r.Cookie(h.cookieName(sessionCookie))
	if err != nil {
		return nil
	}
	claims := &sessionClaims{}
	if err := h.d.Auth.Verify(auth.KindAdmin, c.Value, claims); err != nil || claims.Subject != "admin" || claims.CSRF == "" || claims.SID == "" {
		return nil
	}
	if !h.sessions.valid(claims.SID, h.d.Now()) {
		return nil // logged out, or issued before a restart
	}
	if subtle.ConstantTimeCompare([]byte(claims.TokenID), []byte(tokenID(h.d.Config.AdminToken))) != 1 {
		return nil
	}
	started := time.Unix(claims.Started, 0)
	if h.d.Now().Sub(started) > maxSessionAge {
		return nil
	}
	return &session{sid: claims.SID, csrf: claims.CSRF, started: started, expires: claims.ExpiresAt.Time}
}

// renew extends the session when less than half of its lifetime is left
// (sliding expiry, bounded by maxSessionAge).
func (h *handler) renew(w http.ResponseWriter, s *session) {
	if s.expires.Sub(h.d.Now()) > h.lifetime()/2 {
		return
	}
	if ns, err := h.issue(w, s.sid, s.csrf, s.started); err == nil {
		*s = *ns
	}
}

// ---- rendering ----

type common struct {
	Base  string
	CSRF  string
	Title string
	Nav   string
}

func (h *handler) common(s *session, title, nav string) common {
	c := common{Base: h.base, Title: title, Nav: nav}
	if s != nil {
		c.CSRF = s.csrf
	}
	return c
}

func (h *handler) render(w http.ResponseWriter, status int, name string, data any) error {
	var buf bytes.Buffer
	if err := h.tpl.ExecuteTemplate(&buf, name, data); err != nil {
		return httpx.Internal(err)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
	return nil
}

type resultPage struct {
	common
	Message string
	Failed  bool
	Back    string
}

// result renders the outcome of an action.
func (h *handler) result(w http.ResponseWriter, s *session, status int, title, msg, back string) error {
	return h.render(w, status, "result.html", resultPage{
		common: h.common(s, title, ""), Message: msg, Failed: status >= 400, Back: h.base + back,
	})
}

func (h *handler) audit(r *http.Request, action, target string) {
	if strings.Contains(target, "@") {
		target = "email:" + httpx.HashForLog(target) // an invitee's address stays out of the log
	}
	h.d.Log.Info("admin action", "action", httpx.LogSafe(action), "target", httpx.LogSafe(target), "ip", httpx.LogSafe(app.ClientIP(r)))
}

func (h *handler) css(w http.ResponseWriter, _ *http.Request, _ *session) error {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = w.Write(adminCSS)
	return nil
}

// ---- login / logout ----

type loginPage struct {
	common
	LoginCSRF string
	Next      string
	Error     string
}

func (h *handler) loginPage(w http.ResponseWriter, r *http.Request, s *session) error {
	if s != nil {
		http.Redirect(w, r, h.base+"/users/overview", http.StatusSeeOther)
		return nil
	}
	return h.renderLogin(w, r, http.StatusOK, "")
}

func (h *handler) renderLogin(w http.ResponseWriter, r *http.Request, status int, msg string) error {
	csrf := crypto.RandomToken(32)
	http.SetCookie(w, h.cookie(loginCSRFCookie, csrf, h.base, 600, time.Time{}))
	next := r.URL.Query().Get("next")
	if r.Method == http.MethodPost {
		next = r.PostFormValue("next")
	}
	return h.render(w, status, "login.html", loginPage{
		common: h.common(nil, "Login", ""), LoginCSRF: csrf, Next: safeNext(next), Error: msg,
	})
}

func (h *handler) login(w http.ResponseWriter, r *http.Request, _ *session) error {
	ip := app.ClientIP(r)
	tok := r.PostFormValue("token")
	ok := false
	if tok != "" && len(tok) <= maxTokenLen {
		// Global limit first, then a slot: Argon2id is memory-hard and must
		// not run in parallel without bound. An address that failed within
		// failureMemory draws from the failing pool and never waits; any
		// other address from the fresh pool. So the global limits cannot be
		// used up from a few addresses: once each has failed once, they only
		// compete with each other, and the operator, who has not failed,
		// still gets in. Taking the fresh pool away takes a new address
		// group (IPv6 /64) for every attempt.
		key := httpx.IPKey(netipOf(r))
		limiter, sem, wait := h.freshLogin, h.freshSem, freshVerifyWait
		if h.failed.Blocked(key) {
			limiter, sem, wait = h.globalLogin, h.verifySem, 0
		}
		if !limiter.Allow("admin-login") {
			return httpx.TooManyRequests()
		}
		if !acquire(r.Context(), sem, wait) {
			return httpx.TooManyRequests()
		}
		defer func() { <-sem }()
		var err error
		ok, err = verifyPHC(h.d.Config.AdminToken, tok)
		if err != nil {
			h.d.Log.Error("admin token in config is not a valid Argon2id PHC string", "err", err)
			ok = false
		}
		if ok {
			limiter.Refund("admin-login")
		} else {
			h.failed.Allow(key)
		}
	}
	if !ok {
		h.d.Log.Warn("admin login failed", "ip", ip)
		return h.renderLogin(w, r, http.StatusUnauthorized, "Invalid admin token.")
	}
	if _, err := h.issue(w, crypto.RandomToken(32), crypto.RandomToken(32), h.d.Now()); err != nil {
		return httpx.Internal(err)
	}
	http.SetCookie(w, h.cookie(loginCSRFCookie, "", h.base, -1, time.Unix(0, 0)))
	h.clearLegacy(w, loginCSRFCookie)
	h.clearLegacy(w, sessionCookie)
	h.d.Log.Info("admin login", "ip", ip)
	target := h.d.Config.DomainPath + "/admin/users/overview"
	if next := safeNext(r.PostFormValue("next")); next != "" {
		target = h.d.Config.DomainPath + next
	}
	http.Redirect(w, r, target, http.StatusSeeOther) //nolint:gosec // G710: target is DomainPath plus a fixed path or a safeNext value, which rejects absolute and scheme-relative URLs
	return nil
}

// acquire takes a slot of sem, waiting at most wait (or until ctx ends).
func acquire(ctx context.Context, sem chan struct{}, wait time.Duration) bool {
	select {
	case sem <- struct{}{}:
		return true
	default:
	}
	if wait <= 0 {
		return false
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case sem <- struct{}{}:
		return true
	case <-t.C:
		return false
	case <-ctx.Done():
		return false
	}
}

func netipOf(r *http.Request) netip.Addr {
	ip, _ := httpx.ClientIP(r.Context())
	return ip
}

func (h *handler) logout(w http.ResponseWriter, r *http.Request, s *session) error {
	if s != nil {
		h.sessions.remove(s.sid) // a copy of the cookie stops working too
	}
	http.SetCookie(w, h.cookie(sessionCookie, "", h.base, -1, time.Unix(0, 0)))
	h.clearLegacy(w, sessionCookie)
	h.audit(r, "logout", "")
	http.Redirect(w, r, h.base, http.StatusSeeOther)
	return nil
}
