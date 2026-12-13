package admin_test

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/admin"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/db/dbtest"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/store"
	"github.com/JanWelker/wardend/internal/testutil"
)

const adminPW = "correct-admin-token-123"

var phc = crypto.HashArgon2idPHCWith(adminPW, 19*1024, 1, 1)

const wardenCSP = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

func withAdmin(c *config.Config) { c.AdminToken = phc }

func withMail(c *config.Config) {
	c.SMTP.Host, c.SMTP.From, c.SMTP.Port = "smtp.invalid", "noreply@example.com", 25
}

func newSrv(t *testing.T, opts ...func(*config.Config)) *testutil.Server {
	t.Helper()
	return testutil.NewServer(t, append([]func(*config.Config){withAdmin}, opts...)...)
}

// browser is a minimal cookie-handling client that never follows redirects.
type browser struct {
	t       *testing.T
	srv     *testutil.Server
	cookies map[string]string
	hc      *http.Client
}

func newBrowser(t *testing.T, srv *testutil.Server) *browser {
	t.Helper()
	return &browser{t: t, srv: srv, cookies: map[string]string{}, hc: &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// reply is the already-read result of a browser request: the body is closed
// and drained, so tests cannot leak it.
type reply struct {
	StatusCode int
	Header     http.Header
	cookies    []*http.Cookie
}

// Cookies returns the Set-Cookie headers of the response.
func (r reply) Cookies() []*http.Cookie { return r.cookies }

func (b *browser) do(method, path string, form url.Values, hdr ...string) (res reply, body string) {
	b.t.Helper()
	var rd io.Reader
	if form != nil {
		rd = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, b.srv.URL+path, rd)
	if err != nil {
		b.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	for k, v := range b.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	resp, err := b.hc.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 || c.Value == "" {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c.Value
		}
	}
	return reply{StatusCode: resp.StatusCode, Header: resp.Header, cookies: resp.Cookies()}, string(data)
}

var csrfRe = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (b *browser) loginWith(token, next string) (res reply, body string) {
	b.t.Helper()
	_, page := b.do(http.MethodGet, "/admin", nil)
	m := csrfRe.FindStringSubmatch(page)
	if m == nil {
		b.t.Fatalf("no login csrf field in %q", page)
	}
	return b.do(http.MethodPost, "/admin", url.Values{"csrf": {m[1]}, "token": {token}, "next": {next}})
}

func (b *browser) mustLogin() {
	b.t.Helper()
	resp, _ := b.loginWith(adminPW, "")
	if resp.StatusCode != http.StatusSeeOther {
		b.t.Fatalf("login: status %d", resp.StatusCode)
	}
}

// pageCSRF fetches a page and returns the CSRF token embedded in its forms.
func (b *browser) pageCSRF() string {
	b.t.Helper()
	_, page := b.do(http.MethodGet, "/admin/users/overview", nil)
	m := csrfRe.FindStringSubmatch(page)
	if m == nil {
		b.t.Fatalf("no csrf token on users page: %q", page)
	}
	return m[1]
}

func (b *browser) post(path string, csrf string, extra url.Values) (res reply, body string) {
	b.t.Helper()
	f := url.Values{"csrf": {csrf}}
	for k, v := range extra {
		f[k] = v
	}
	return b.do(http.MethodPost, path, f)
}

func TestDisabledWithoutToken(t *testing.T) {
	srv := testutil.NewServer(t)
	b := newBrowser(t, srv)
	for _, p := range []string{"/admin", "/admin/", "/admin/users", "/admin/users/overview", "/admin/diagnostics", "/admin/static/admin.css"} {
		if resp, _ := b.do(http.MethodGet, p, nil); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, resp.StatusCode)
		}
	}
	for _, p := range []string{"/admin", "/admin/logout", "/admin/invite", "/admin/config/backup_db"} {
		if resp, _ := b.do(http.MethodPost, p, url.Values{"token": {adminPW}}); resp.StatusCode != http.StatusNotFound {
			t.Errorf("POST %s = %d, want 404", p, resp.StatusCode)
		}
	}
	if resp, _ := b.do(http.MethodPut, "/admin/users", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("PUT = %d", resp.StatusCode)
	}
}

func TestLoginWrongAndRight(t *testing.T) {
	srv := newSrv(t)
	b := newBrowser(t, srv)
	resp, page := b.loginWith("wrong-token", "")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(page, "Invalid admin token.") {
		t.Fatalf("wrong token: %d %q", resp.StatusCode, page)
	}
	if _, ok := b.cookies["wardend_admin"]; ok {
		t.Fatal("session cookie set after failed login")
	}
	if resp, _ := b.loginWith("", ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("empty token: %d", resp.StatusCode)
	}
	if resp, _ := b.loginWith(strings.Repeat("x", 5000), ""); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("huge token: %d", resp.StatusCode)
	}
	resp, _ = b.loginWith(adminPW, "")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/admin/users/overview" {
		t.Fatalf("login: %d -> %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, body := b.do(http.MethodGet, "/admin/users/overview", nil); resp.StatusCode != http.StatusOK || !strings.Contains(body, "Users") {
		t.Fatalf("overview: %d", resp.StatusCode)
	}
}

func TestSessionCookieAttributes(t *testing.T) {
	for _, https := range []bool{false, true} {
		srv := newSrv(t, func(c *config.Config) {
			if https {
				c.Domain = "https://vault.example.com"
				c.DomainOrigin = c.Domain
				c.DomainURL, _ = url.Parse(c.Domain)
			}
		})
		b := newBrowser(t, srv)
		resp, _ := b.loginWith(adminPW, "")
		// The prefix is only used when the cookie is Secure: a browser
		// rejects a prefixed cookie without the attribute. __Secure- and not
		// __Host-, so that the cookie keeps its /admin path.
		name := "wardend_admin"
		if https {
			name = "__Secure-wardend_admin"
		}
		var got *http.Cookie
		legacyCleared := false
		for _, c := range resp.Cookies() {
			if c.Name == name {
				got = c
			}
			legacyCleared = legacyCleared || (https && c.Name == "wardend_admin" && c.MaxAge < 0)
		}
		if got == nil {
			t.Fatalf("https=%v: no session cookie %q", https, name)
		}
		if https != legacyCleared {
			t.Errorf("https=%v: unprefixed session cookie cleared at login = %v", https, legacyCleared)
		}
		if _, ok := b.cookies[name]; !ok {
			t.Errorf("https=%v: login cookie names %v", https, b.cookies)
		}
		if resp, _ := b.do(http.MethodGet, "/admin/users/overview", nil); resp.StatusCode != http.StatusOK {
			t.Errorf("https=%v: session cookie not accepted: %d", https, resp.StatusCode)
		}
		if !got.HttpOnly || got.SameSite != http.SameSiteStrictMode || got.Path != "/admin" || got.Secure != https {
			t.Errorf("https=%v cookie attributes: %+v", https, got)
		}
		if got.MaxAge != 20*60 {
			t.Errorf("max-age = %d, want 1200", got.MaxAge)
		}
	}
}

func TestLoginRateLimit(t *testing.T) {
	srv := newSrv(t, func(c *config.Config) { c.AdminRateLimit = config.RateLimit{PerMinute: 1, Burst: 2} })
	b := newBrowser(t, srv)
	_, page := b.do(http.MethodGet, "/admin", nil)
	csrf := csrfRe.FindStringSubmatch(page)[1]
	var codes []int
	for i := 0; i < 4; i++ {
		resp, body := b.do(http.MethodPost, "/admin", url.Values{"csrf": {csrf}, "token": {"bad"}})
		codes = append(codes, resp.StatusCode)
		if m := csrfRe.FindStringSubmatch(body); m != nil {
			csrf = m[1] // a failed login rotates the double-submit token
		}
	}
	if codes[0] != 401 || codes[1] != 401 || codes[2] != 429 || codes[3] != 429 {
		t.Fatalf("codes = %v", codes)
	}
	// Even the right token is refused while limited.
	if resp, _ := b.do(http.MethodPost, "/admin", url.Values{"csrf": {csrf}, "token": {adminPW}}); resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("limited correct token: %d", resp.StatusCode)
	}
}

func TestSessionExpiryAndSlidingRenewal(t *testing.T) {
	srv := newSrv(t)
	b := newBrowser(t, srv)
	b.mustLogin()
	srv.Clock.Advance(11 * time.Minute)
	resp, _ := b.do(http.MethodGet, "/admin/users/overview", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("after 11m: %d", resp.StatusCode)
	}
	renewed := false
	for _, c := range resp.Cookies() {
		renewed = renewed || c.Name == "wardend_admin"
	}
	if !renewed {
		t.Fatal("session not renewed past half its lifetime")
	}
	srv.Clock.Advance(11 * time.Minute) // 22 min after login, 11 after renewal
	if resp, _ := b.do(http.MethodGet, "/admin/users/overview", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("renewed session rejected: %d", resp.StatusCode)
	}
	srv.Clock.Advance(21 * time.Minute)
	resp, _ = b.do(http.MethodGet, "/admin/users/overview", nil)
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/admin?next=") {
		t.Fatalf("expired: %d -> %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	// An expired session cannot act either.
	if resp, _ := b.post("/admin/config/backup_db", "x", nil); resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST with expired session: %d", resp.StatusCode)
	}
}

func TestAbsoluteSessionCap(t *testing.T) {
	srv := newSrv(t)
	b := newBrowser(t, srv)
	b.mustLogin()
	for i := 0; i < 80; i++ { // keep it alive for 13 hours of 10 minute steps
		srv.Clock.Advance(10 * time.Minute)
		b.do(http.MethodGet, "/admin/users/overview", nil)
	}
	if resp, _ := b.do(http.MethodGet, "/admin/users/overview", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("session outlived the absolute cap: %d", resp.StatusCode)
	}
}

func TestTokenTypeConfusion(t *testing.T) {
	srv := newSrv(t)
	alice := srv.NewUser("alice@example.com")
	b := newBrowser(t, srv)
	// A user's access token is not an admin session.
	b.cookies["wardend_admin"] = alice.AccessToken
	if resp, _ := b.do(http.MethodGet, "/admin/users/overview", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("user access token accepted as admin session: %d", resp.StatusCode)
	}
	// An admin session is not an API access token.
	b2 := newBrowser(t, srv)
	b2.mustLogin()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/accounts/profile", http.NoBody)
	req.Header.Set("Authorization", "Bearer "+b2.cookies["wardend_admin"])
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("admin JWT accepted on /api: %d", resp.StatusCode)
	}
}

func TestCSRFRequiredEverywhere(t *testing.T) {
	srv := newSrv(t, withMail)
	alice := srv.NewUser("alice@example.com")
	b := newBrowser(t, srv)
	b.mustLogin()
	csrf := b.pageCSRF()
	routes := admin.MutatingRoutes()
	if len(routes) < 10 {
		t.Fatalf("suspiciously few mutating routes: %v", routes)
	}
	for _, pat := range routes {
		method, path, _ := strings.Cut(pat, " ")
		path = strings.ReplaceAll(path, "{id}", alice.UserID)
		form := url.Values{"email": {"x@example.com"}}
		// valid session, no token
		if resp, _ := b.do(method, path, form); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s without token: %d, want 403", pat, resp.StatusCode)
		}
		// wrong token
		f := url.Values{"csrf": {csrf + "x"}, "email": {"x@example.com"}}
		if resp, _ := b.do(method, path, f); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s with wrong token: %d, want 403", pat, resp.StatusCode)
		}
		// token of another session
		other := newBrowser(t, srv)
		other.mustLogin()
		f.Set("csrf", other.pageCSRF())
		if resp, _ := b.do(method, path, f); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s with other session's token: %d, want 403", pat, resp.StatusCode)
		}
		// right token but cross-site
		f.Set("csrf", csrf)
		if resp, _ := b.do(method, path, f, "Origin", "https://evil.example"); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s from foreign Origin: %d, want 403", pat, resp.StatusCode)
		}
		if resp, _ := b.do(method, path, f, "Sec-Fetch-Site", "cross-site"); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s with Sec-Fetch-Site cross-site: %d, want 403", pat, resp.StatusCode)
		}
		// no session at all
		if path != "/admin" {
			if resp, _ := newBrowser(t, srv).do(method, path, f); resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s without session: %d, want 401", pat, resp.StatusCode)
			}
		}
	}
	// Nothing above may have changed anything.
	if _, err := srv.Deps.Store.GetUser(context.Background(), alice.UserID); err != nil {
		t.Fatalf("user vanished: %v", err)
	}
	if st := alice.GetJSON("/api/accounts/profile", nil); st != 200 {
		t.Fatalf("alice was deauthorized by a rejected request: %d", st)
	}
	// Login needs its double-submit token too.
	nb := newBrowser(t, srv)
	nb.do(http.MethodGet, "/admin", nil)
	if resp, _ := nb.do(http.MethodPost, "/admin", url.Values{"token": {adminPW}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("login without csrf: %d", resp.StatusCode)
	}
	if resp, _ := nb.do(http.MethodPost, "/admin", url.Values{"token": {adminPW}, "csrf": {"nope"}}); resp.StatusCode != http.StatusForbidden {
		t.Errorf("login with wrong csrf: %d", resp.StatusCode)
	}
	// The valid header form also works.
	if resp, _ := b.do(http.MethodPost, "/admin/config/backup_db", url.Values{}, "X-CSRF-Token", csrf); resp.StatusCode != backupStatus() {
		t.Errorf("header CSRF token rejected: %d", resp.StatusCode)
	}
}

func TestSecurityHeaders(t *testing.T) {
	srv := newSrv(t)
	b := newBrowser(t, srv)
	check := func(p string) {
		resp, _ := b.do(http.MethodGet, p, nil, "Origin", srv.Config.DomainOrigin)
		if got := resp.Header.Get("Content-Security-Policy"); got != wardenCSP {
			t.Errorf("%s CSP = %q", p, got)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s Cache-Control = %q", p, resp.Header.Get("Cache-Control"))
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "" || resp.Header.Get("Access-Control-Allow-Credentials") != "" {
			t.Errorf("%s has CORS headers", p)
		}
		if resp.Header.Get("X-Frame-Options") != "DENY" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s framing headers: %v", p, resp.Header)
		}
	}
	check("/admin")
	check("/admin/static/admin.css")
	check("/admin/nonexistent")
	b.mustLogin()
	check("/admin/users/overview")
	check("/admin/diagnostics")
	check("/admin/users")
	_, page := b.do(http.MethodGet, "/admin/users/overview", nil)
	for _, bad := range []string{"<script", "onclick", "style=", "http://", "https://"} {
		if strings.Contains(page, bad) {
			t.Errorf("page contains %q", bad)
		}
	}
}

func TestOpenRedirect(t *testing.T) {
	for _, tc := range []struct{ next, want string }{
		{"//evil.example/x", "/admin/users/overview"},
		{"https://evil.example", "/admin/users/overview"},
		{"/\\evil.example", "/admin/users/overview"},
		{"/adminevil", "/admin/users/overview"},
		{"javascript:alert(1)", "/admin/users/overview"},
		{"/api/accounts/profile", "/admin/users/overview"},
		{"/admin/diagnostics", "/admin/diagnostics"},
	} {
		srv := newSrv(t)
		b := newBrowser(t, srv)
		resp, _ := b.loginWith(adminPW, tc.next)
		if loc := resp.Header.Get("Location"); resp.StatusCode != http.StatusSeeOther || loc != tc.want {
			t.Errorf("next=%q -> %d %q, want %q", tc.next, resp.StatusCode, loc, tc.want)
		}
	}
	// Unauthenticated deep link carries a safe next through the login page.
	srv := newSrv(t)
	b := newBrowser(t, srv)
	resp, _ := b.do(http.MethodGet, "/admin/diagnostics", nil)
	loc := resp.Header.Get("Location")
	if loc != "/admin?next=%2Fadmin%2Fdiagnostics" {
		t.Fatalf("deep link redirect = %q", loc)
	}
	_, page := b.do(http.MethodGet, loc, nil)
	if !strings.Contains(page, `name="next" value="/admin/diagnostics"`) {
		t.Fatalf("next not carried: %q", page)
	}
}

func TestDomainPathPrefix(t *testing.T) {
	srv := newSrv(t, func(c *config.Config) {
		c.Domain = "http://localhost:8000/vault"
		c.DomainOrigin = "http://localhost:8000"
		c.DomainURL, _ = url.Parse(c.Domain)
		c.DomainPath = "/vault"
	})
	b := newBrowser(t, srv)
	_, page := b.do(http.MethodGet, "/vault/admin", nil)
	m := csrfRe.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no login page under the prefix: %q", page)
	}
	resp, page := b.do(http.MethodPost, "/vault/admin", url.Values{"csrf": {m[1]}, "token": {adminPW}})
	if loc := resp.Header.Get("Location"); loc != "/vault/admin/users/overview" {
		t.Fatalf("login redirect = %q (%q)", loc, page)
	}
	for _, c := range resp.Cookies() {
		if c.Name == "wardend_admin" && c.Path != "/vault/admin" {
			t.Errorf("cookie path = %q", c.Path)
		}
	}
}

func TestUserActions(t *testing.T) {
	srv := newSrv(t, withMail)
	ctx := context.Background()
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	b := newBrowser(t, srv)
	b.mustLogin()
	csrf := b.pageCSRF()

	// deauth invalidates alice's access and refresh tokens, not bob's.
	if st := alice.GetJSON("/api/accounts/profile", nil); st != 200 {
		t.Fatalf("precondition: %d", st)
	}
	if resp, _ := b.post("/admin/users/"+alice.UserID+"/deauth", csrf, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("deauth: %d", resp.StatusCode)
	}
	if st := alice.GetJSON("/api/accounts/profile", nil); st != 401 {
		t.Errorf("alice's access token still valid after deauth: %d", st)
	}
	if st, _ := alice.Refresh(); st == 200 {
		t.Errorf("alice's refresh token still valid after deauth")
	}
	if st := bob.GetJSON("/api/accounts/profile", nil); st != 200 {
		t.Errorf("bob affected by alice's deauth: %d", st)
	}
	logouts := 0
	for _, n := range srv.Notifier.Recorded() {
		if n.Type == app.LogOut && n.ObjectID == alice.UserID {
			logouts++
		}
	}
	if logouts == 0 {
		t.Error("no logout push for deauthorized user")
	}

	// disable blocks login, enable restores it.
	if resp, _ := b.post("/admin/users/"+bob.UserID+"/disable", csrf, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("disable: %d", resp.StatusCode)
	}
	if st, _ := bob.Login(); st == 200 {
		t.Error("disabled user can log in")
	}
	if st := bob.GetJSON("/api/accounts/profile", nil); st == 200 {
		t.Error("disabled user's old token still works")
	}
	if resp, _ := b.post("/admin/users/"+bob.UserID+"/enable", csrf, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("enable: %d", resp.StatusCode)
	}
	if st, out := bob.Login(); st != 200 {
		t.Errorf("re-enabled user cannot log in: %d %v", st, out)
	}

	// unknown and malformed ids
	for _, id := range []string{crypto.NewUUID(), "not-a-uuid", "' OR 1=1 --"} {
		if resp, _ := b.post("/admin/users/"+url.PathEscape(id)+"/deauth", csrf, nil); resp.StatusCode != http.StatusNotFound {
			t.Errorf("deauth %q: %d, want 404", id, resp.StatusCode)
		}
	}

	// delete goes through confirmation and removes the user.
	resp, page := b.do(http.MethodGet, "/admin/users/"+alice.UserID+"/delete", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, "alice@example.com") {
		t.Fatalf("confirm page: %d", resp.StatusCode)
	}
	if _, err := srv.Deps.Store.GetUser(ctx, alice.UserID); err != nil {
		t.Fatal("GET confirmation page deleted the user")
	}
	if resp, _ := b.post("/admin/users/"+alice.UserID+"/delete", csrf, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	if _, err := srv.Deps.Store.GetUser(ctx, alice.UserID); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("user still exists: %v", err)
	}
	if _, err := srv.Deps.Store.GetUser(ctx, bob.UserID); err != nil {
		t.Errorf("bob deleted too: %v", err)
	}
}

func TestRemoveTwoFactor(t *testing.T) {
	srv := newSrv(t)
	ctx := context.Background()
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	db := srv.Deps.Store.DB()
	for _, u := range []*testutil.Client{alice, bob} {
		if _, err := db.Exec(`INSERT INTO twofactor (uuid, user_uuid, atype, enabled, data) VALUES (?,?,0,1,'{}')`,
			crypto.NewUUID(), u.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`UPDATE users SET totp_recover='h' WHERE uuid=?`, u.UserID); err != nil {
			t.Fatal(err)
		}
	}
	b := newBrowser(t, srv)
	b.mustLogin()
	csrf := b.pageCSRF()
	if resp, _ := b.post("/admin/users/"+alice.UserID+"/remove-2fa", csrf, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("remove-2fa: %d", resp.StatusCode)
	}
	// The user is told, without an address or device of the operator.
	m, ok := srv.Mailer.Last("SecurityChange", alice.Email)
	if !ok || m.Args["event"] != "twofactor-admin" || m.Args["ip"] != "" {
		t.Errorf("mail to the user: %+v %v", m, ok)
	}
	if _, ok := srv.Mailer.Last("SecurityChange", bob.Email); ok {
		t.Error("bob was mailed")
	}
	// Removing again, with nothing left to remove, sends nothing more.
	if resp, _ := b.post("/admin/users/"+alice.UserID+"/remove-2fa", csrf, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("second remove-2fa: %d", resp.StatusCode)
	}
	if n := len(srv.Mailer.Sent()); n != 1 {
		t.Errorf("%d mails after two removals", n)
	}
	count := func(id string) (n int) {
		db.QueryRow(`SELECT COUNT(*) FROM twofactor WHERE user_uuid=?`, id).Scan(&n)
		return
	}
	if count(alice.UserID) != 0 || count(bob.UserID) != 1 {
		t.Errorf("twofactor rows alice=%d bob=%d", count(alice.UserID), count(bob.UserID))
	}
	if u, _ := srv.Deps.Store.GetUser(ctx, alice.UserID); u.TOTPRecover != nil {
		t.Error("recovery code not reset")
	}
	if u, _ := srv.Deps.Store.GetUser(ctx, bob.UserID); u.TOTPRecover == nil {
		t.Error("bob's recovery code was reset")
	}
}

func TestInviteFlow(t *testing.T) {
	srv := newSrv(t, withMail)
	srv.NewUser("alice@example.com")
	b := newBrowser(t, srv)
	b.mustLogin()
	csrf := b.pageCSRF()
	ctx := context.Background()

	if resp, _ := b.post("/admin/invite", csrf, url.Values{"email": {"not an email"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad email: %d", resp.StatusCode)
	}
	if resp, _ := b.post("/admin/invite", csrf, url.Values{"email": {"alice@example.com"}}); resp.StatusCode != http.StatusConflict {
		t.Errorf("existing user: %d", resp.StatusCode)
	}
	resp, _ := b.post("/admin/invite", csrf, url.Values{"email": {"New.Person@Example.com"}})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("invite: %d", resp.StatusCode)
	}
	if ok, _ := srv.Deps.Store.HasInvitation(ctx, "new.person@example.com"); !ok {
		t.Error("invitation not stored")
	}
	m, ok := srv.Mailer.Last("OrgInvite", "new.person@example.com")
	if !ok || m.Args["token"] == "" {
		t.Fatalf("invite mail not sent: %+v", srv.Mailer.Sent())
	}
	// listed as pending, resend works, revoke removes it
	_, page := b.do(http.MethodGet, "/admin/users/overview", nil)
	if !strings.Contains(page, "new.person@example.com") {
		t.Error("pending invitation not listed")
	}
	srv.Mailer.Reset()
	if resp, _ := b.post("/admin/invitations/resend", csrf, url.Values{"email": {"new.person@example.com"}}); resp.StatusCode != http.StatusOK {
		t.Errorf("resend: %d", resp.StatusCode)
	}
	if _, ok := srv.Mailer.Last("OrgInvite", "new.person@example.com"); !ok {
		t.Error("resend sent no mail")
	}
	if resp, _ := b.post("/admin/invitations/revoke", csrf, url.Values{"email": {"new.person@example.com"}}); resp.StatusCode != http.StatusOK {
		t.Errorf("revoke: %d", resp.StatusCode)
	}
	if ok, _ := srv.Deps.Store.HasInvitation(ctx, "new.person@example.com"); ok {
		t.Error("invitation still there after revoke")
	}
	if resp, _ := b.post("/admin/invitations/revoke", csrf, url.Values{"email": {"new.person@example.com"}}); resp.StatusCode != http.StatusNotFound {
		t.Errorf("second revoke: %d", resp.StatusCode)
	}
}

func TestInviteWithoutMail(t *testing.T) {
	srv := newSrv(t)
	b := newBrowser(t, srv)
	b.mustLogin()
	csrf := b.pageCSRF()
	if resp, _ := b.post("/admin/invite", csrf, url.Values{"email": {"x@example.com"}}); resp.StatusCode != http.StatusOK {
		t.Fatalf("invite: %d", resp.StatusCode)
	}
	if ok, _ := srv.Deps.Store.HasInvitation(context.Background(), "x@example.com"); !ok {
		t.Error("invitation not stored")
	}
	if len(srv.Mailer.Sent()) != 0 {
		t.Error("mail sent although mail is disabled")
	}
	if resp, _ := b.post("/admin/test/smtp", csrf, url.Values{"email": {"x@example.com"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("test mail without SMTP: %d", resp.StatusCode)
	}
}

func TestSMTPTest(t *testing.T) {
	srv := newSrv(t, withMail)
	b := newBrowser(t, srv)
	b.mustLogin()
	csrf := b.pageCSRF()
	if resp, _ := b.post("/admin/test/smtp", csrf, url.Values{"email": {"ops@example.com"}}); resp.StatusCode != http.StatusOK {
		t.Fatalf("test smtp: %d", resp.StatusCode)
	}
	if _, ok := srv.Mailer.Last("Test", "ops@example.com"); !ok {
		t.Error("no test mail recorded")
	}
	if resp, _ := b.post("/admin/test/smtp", csrf, url.Values{"email": {"bad"}}); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("bad address: %d", resp.StatusCode)
	}
}

func TestDeleteOrganization(t *testing.T) {
	srv := newSrv(t)
	ctx := context.Background()
	alice := srv.NewUser("alice@example.com")
	db := srv.Deps.Store.DB()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	mkOrg := func(name string) (org, cipher string) {
		org, cipher = crypto.NewUUID(), crypto.NewUUID()
		now := store.FormatTime(srv.Clock.Now())
		exec(`INSERT INTO organizations (uuid, name, billing_email) VALUES (?,?,?)`, org, name, "billing@example.com")
		exec(`INSERT INTO users_organizations (uuid, user_uuid, org_uuid, status, atype) VALUES (?,?,?,2,0)`, crypto.NewUUID(), alice.UserID, org)
		exec(`INSERT INTO ciphers (uuid, created_at, updated_at, organization_uuid, atype, name, data) VALUES (?,?,?,?,1,'n','{}')`, cipher, now, now, org)
		exec(`INSERT INTO attachments (id, cipher_uuid, file_name, file_size) VALUES (?,?,'f',5)`, cipher+"-att", cipher)
		if _, err := srv.Deps.Files.Put(ctx, storage.Attachments, cipher+"/att1", strings.NewReader("hello"), 100); err != nil {
			t.Fatal(err)
		}
		return
	}
	// two orgs; the hostile name must be escaped on the overview and confirm pages
	org1, cipher1 := mkOrg(`<script>alert("org")</script>`)
	org2, cipher2 := mkOrg("Keep me")

	b := newBrowser(t, srv)
	b.mustLogin()
	csrf := b.pageCSRF()
	_, page := b.do(http.MethodGet, "/admin/organizations/overview", nil)
	if strings.Contains(page, "<script>alert") || !strings.Contains(page, "&lt;script&gt;alert(") {
		t.Errorf("org name not escaped: %q", page)
	}
	_, page = b.do(http.MethodGet, "/admin/organizations/"+org1+"/delete", nil)
	if strings.Contains(page, "<script>alert") {
		t.Error("org name not escaped on confirm page")
	}
	before := len(srv.Notifier.Recorded())
	if resp, _ := b.post("/admin/organizations/"+org1+"/delete", csrf, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("delete org: %d", resp.StatusCode)
	}
	// The same delete as the owner's API route (orgs.DeleteOrganization):
	// files of this organization only, members told to sync.
	if _, err := srv.Deps.Files.Size(storage.Attachments, cipher2+"/att1"); err != nil {
		t.Errorf("other organization's attachment file removed: %v", err)
	}
	pushed := false
	for _, n := range srv.Notifier.Recorded()[before:] {
		if n.Type == app.SyncOrgKeys && len(n.UserIDs) == 1 && n.UserIDs[0] == alice.UserID {
			pushed = true
		}
	}
	if !pushed {
		t.Error("member not told to sync after the organization was deleted")
	}
	count := func(q string, args ...any) (n int) { db.QueryRow(q, args...).Scan(&n); return }
	if count(`SELECT COUNT(*) FROM organizations WHERE uuid=?`, org1) != 0 ||
		count(`SELECT COUNT(*) FROM ciphers WHERE uuid=?`, cipher1) != 0 ||
		count(`SELECT COUNT(*) FROM attachments WHERE cipher_uuid=?`, cipher1) != 0 ||
		count(`SELECT COUNT(*) FROM users_organizations WHERE org_uuid=?`, org1) != 0 {
		t.Error("organization data left behind")
	}
	if _, err := srv.Deps.Files.Size(storage.Attachments, cipher1+"/att1"); err == nil {
		t.Error("attachment file left behind")
	}
	if count(`SELECT COUNT(*) FROM organizations WHERE uuid=?`, org2) != 1 {
		t.Error("other organization deleted")
	}
	if _, err := srv.Deps.Store.GetUser(ctx, alice.UserID); err != nil {
		t.Error("member user deleted with the organization")
	}
	if resp, _ := b.post("/admin/organizations/"+org1+"/delete", csrf, nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("second delete: %d", resp.StatusCode)
	}
}

func TestHostileUserDataEscaped(t *testing.T) {
	srv := newSrv(t)
	ctx := context.Background()
	const evil = `<script>alert(1)</script>`
	u := &model.User{ID: crypto.NewUUID(), Enabled: true, CreatedAt: srv.Clock.Now(), UpdatedAt: srv.Clock.Now(),
		Email: `"><img src=x onerror=alert(1)>@example.com`, Name: evil, SecurityStamp: crypto.NewUUID()}
	if err := srv.Deps.Store.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	if err := srv.Deps.Store.AddInvitation(ctx, `inv<script>x</script>@example.com`); err != nil {
		t.Fatal(err)
	}
	b := newBrowser(t, srv)
	b.mustLogin()
	_, page := b.do(http.MethodGet, "/admin/users/overview", nil)
	for _, bad := range []string{"<script>alert(1)", "<img src=x", "<script>x</script>"} {
		if strings.Contains(page, bad) {
			t.Errorf("unescaped %q in users page", bad)
		}
	}
	if !strings.Contains(page, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("escaped name missing")
	}
	_, page = b.do(http.MethodGet, "/admin/users/"+u.ID+"/delete", nil)
	if strings.Contains(page, "<img src=x") {
		t.Error("unescaped email on confirm page")
	}
	_, page = b.do(http.MethodGet, "/admin/users", nil)
	if strings.Contains(page, "<") || !strings.Contains(page, `\u003cscript\u003e`) {
		t.Errorf("JSON list should escape angle brackets: %s", page)
	}
}

func TestUsersJSON(t *testing.T) {
	srv := newSrv(t)
	alice := srv.NewUser("alice@example.com")
	b := newBrowser(t, srv)
	if resp, _ := b.do(http.MethodGet, "/admin/users", nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("unauthenticated JSON list: %d", resp.StatusCode)
	}
	b.mustLogin()
	resp, body := b.do(http.MethodGet, "/admin/users", nil)
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("list: %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	var users []map[string]any
	if err := json.Unmarshal([]byte(body), &users); err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0]["email"] != "alice@example.com" || users[0]["id"] != alice.UserID ||
		users[0]["userEnabled"] != true || users[0]["twoFactorEnabled"] != false {
		t.Fatalf("users = %v", users)
	}
	for _, leak := range []string{"passwordHash", "akey", "securityStamp", "privateKey"} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(leak)) {
			t.Errorf("JSON list exposes %s", leak)
		}
	}
}

func TestDiagnosticsRedaction(t *testing.T) {
	const smtpPass, smtpUser = "smtp-password-s3cret-xyz", "smtp-user-s3cret-xyz"
	srv := newSrv(t, withMail, func(c *config.Config) {
		c.SMTP.Password, c.SMTP.Username = smtpPass, smtpUser
	})
	b := newBrowser(t, srv)
	b.mustLogin()
	resp, page := b.do(http.MethodGet, "/admin/diagnostics", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("diagnostics: %d", resp.StatusCode)
	}
	secrets := []string{smtpPass, smtpUser, phc, adminPW}
	parts := strings.Split(phc, "$")
	secrets = append(secrets, parts[len(parts)-1], parts[len(parts)-2])
	for _, s := range secrets {
		if strings.Contains(page, s) {
			t.Errorf("diagnostics page leaks %q", s)
		}
		if strings.Contains(page, template2html(s)) {
			t.Errorf("diagnostics page leaks escaped %q", s)
		}
	}
	for _, want := range []string{"Go version", "Uptime", "Database size", "Server time", "Trusted proxies", "redacted", "go1."} {
		if !strings.Contains(page, want) {
			t.Errorf("diagnostics missing %q", want)
		}
	}
}

func template2html(s string) string {
	return strings.NewReplacer("+", "&#43;", "$", "$").Replace(s)
}

func TestTrustedProxyDiagnostics(t *testing.T) {
	srv := newSrv(t)
	b := newBrowser(t, srv)
	b.mustLogin()
	_, page := b.do(http.MethodGet, "/admin/diagnostics", nil)
	if !strings.Contains(page, "none (the TCP peer address is the client IP)") {
		t.Error("proxy state missing")
	}
}

// backupStatus is the answer to a backup request: a file on SQLite, a
// pointer to pg_dump on PostgreSQL.
func backupStatus() int {
	if dbtest.Postgres() {
		return http.StatusNotImplemented
	}
	return http.StatusOK
}

func TestBackupPostgres(t *testing.T) {
	if !dbtest.Postgres() {
		t.Skip("PostgreSQL only")
	}
	srv := newSrv(t)
	b := newBrowser(t, srv)
	b.mustLogin()
	_, diag := b.do(http.MethodGet, "/admin/diagnostics", nil)
	if strings.Contains(diag, "backup_db") || !strings.Contains(diag, "pg_dump") || !strings.Contains(diag, "PostgreSQL") {
		t.Error("diagnostics page offers a backup on PostgreSQL or does not point to pg_dump")
	}
	resp, page := b.post("/admin/config/backup_db", b.pageCSRF(), nil)
	if resp.StatusCode != http.StatusNotImplemented || !strings.Contains(page, "pg_dump") {
		t.Fatalf("backup on PostgreSQL: %d", resp.StatusCode)
	}
	if files, _ := filepath.Glob(filepath.Join(srv.Config.DataDir, "backups", "*")); len(files) != 0 {
		t.Fatalf("backup files on PostgreSQL: %v", files)
	}
}

func TestBackup(t *testing.T) {
	if dbtest.Postgres() {
		t.Skip("SQLite only (VACUUM INTO); see TestBackupPostgres")
	}
	srv := newSrv(t)
	srv.NewUser("alice@example.com")
	b := newBrowser(t, srv)
	b.mustLogin()
	csrf := b.pageCSRF()
	resp, page := b.post("/admin/config/backup_db", csrf, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("backup: %d", resp.StatusCode)
	}
	files, _ := filepath.Glob(filepath.Join(srv.Config.DataDir, "backups", "wardend-*.sqlite3"))
	if len(files) != 1 {
		t.Fatalf("backup files = %v", files)
	}
	fi, err := os.Stat(files[0])
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Size() == 0 {
		t.Fatalf("backup file: %v %v", fi, err)
	}
	head := make([]byte, 15)
	f, _ := os.Open(files[0])
	f.Read(head)
	f.Close()
	if string(head) != "SQLite format 3" {
		t.Errorf("not a sqlite file: %q", head)
	}
	if !strings.Contains(page, filepath.Base(files[0])) {
		t.Error("result page does not name the backup")
	}
	// the request cannot influence the name
	b.post("/admin/config/backup_db", csrf, url.Values{"name": {"../../evil"}, "path": {"/tmp/evil"}})
	files, _ = filepath.Glob(filepath.Join(srv.Config.DataDir, "backups", "*"))
	if len(files) != 2 {
		t.Errorf("backups = %v", files)
	}
}

func TestLogout(t *testing.T) {
	srv := newSrv(t)
	b := newBrowser(t, srv)
	b.mustLogin()
	csrf := b.pageCSRF()
	resp, _ := b.post("/admin/logout", csrf, nil)
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	cleared := false
	for _, c := range resp.Cookies() {
		cleared = cleared || (c.Name == "wardend_admin" && c.MaxAge < 0)
	}
	if !cleared {
		t.Error("session cookie not cleared")
	}
	if resp, _ := b.do(http.MethodGet, "/admin/users/overview", nil); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("still logged in after logout: %d", resp.StatusCode)
	}
}

func TestMalformedConfiguredTokenFailsStartup(t *testing.T) {
	cfg := testutil.TestConfig(t)
	cfg.AdminToken = "$argon2id$v=19$garbage"
	// server.New runs Register; it must refuse rather than serve a panel nobody can log in to.
	defer func() { recover() }()
	testutil.NewServer(&fatalCatcher{T: t}, func(c *config.Config) { c.AdminToken = cfg.AdminToken })
	t.Fatal("server started with a malformed admin token")
}

// fatalCatcher turns NewServer's Fatalf into a panic the test recovers from.
type fatalCatcher struct{ *testing.T }

func (f *fatalCatcher) Fatalf(string, ...any) { panic("startup refused") }

// Without mail the operator hands invitation links over: the organization's
// invitations page lists each Invited member with a link whose token the
// invited account (and only it) accepts with. Accepted members are not
// listed, and without a session the page is not served.
func TestOrganizationInvitationsPage(t *testing.T) {
	srv := newSrv(t)
	owner, bob, carol := srv.NewUser("owner@example.com"), srv.NewUser("bob@example.com"), srv.NewUser("carol@example.com")
	db := srv.Deps.Store.DB()
	org, bobM, carolM := crypto.NewUUID(), crypto.NewUUID(), crypto.NewUUID()
	for _, q := range []struct {
		q    string
		args []any
	}{
		{`INSERT INTO organizations (uuid, name, billing_email) VALUES (?,?,?)`, []any{org, "Team & Co", owner.Email}},
		{`INSERT INTO users_organizations (uuid, user_uuid, org_uuid, status, atype) VALUES (?,?,?,2,0)`, []any{crypto.NewUUID(), owner.UserID, org}},
		{`INSERT INTO users_organizations (uuid, user_uuid, org_uuid, status, atype) VALUES (?,?,?,0,2)`, []any{bobM, bob.UserID, org}},
		{`INSERT INTO users_organizations (uuid, user_uuid, org_uuid, status, atype) VALUES (?,?,?,1,2)`, []any{carolM, carol.UserID, org}},
	} {
		if _, err := db.Exec(q.q, q.args...); err != nil {
			t.Fatalf("%s: %v", q.q, err)
		}
	}
	b := newBrowser(t, srv)
	if resp, _ := b.do(http.MethodGet, "/admin/organizations/"+org+"/invitations", nil); resp.StatusCode == http.StatusOK {
		t.Fatal("invitations page served without a session")
	}
	b.mustLogin()
	resp, page := b.do(http.MethodGet, "/admin/organizations/"+org+"/invitations", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("invitations page: %d", resp.StatusCode)
	}
	if strings.Contains(page, carol.Email) || !strings.Contains(page, bob.Email) {
		t.Fatalf("page lists the wrong members: %q", page)
	}
	m := regexp.MustCompile(`value="([^"]*accept-organization[^"]*)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no invitation link: %q", page)
	}
	link, err := url.Parse(html.UnescapeString(m[1]))
	if err != nil {
		t.Fatal(err)
	}
	q, err := url.ParseQuery(strings.TrimPrefix(link.EscapedFragment(), "/accept-organization/?"))
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("organizationUserId") != bobM || q.Get("orgUserHasExistingUser") != "true" || q.Get("organizationName") != "Team & Co" {
		t.Errorf("link parameters: %v", q)
	}
	accept := "/api/organizations/" + org + "/users/" + bobM + "/accept"
	if st := carol.JSON(http.MethodPost, accept, map[string]any{"token": q.Get("token")}, nil); st != http.StatusBadRequest {
		t.Errorf("another account accepted with the link: %d", st)
	}
	if st := bob.JSON(http.MethodPost, accept, map[string]any{"token": q.Get("token")}, nil); st != http.StatusOK {
		t.Fatalf("accept with the link: %d", st)
	}
	if resp, _ := b.do(http.MethodGet, "/admin/organizations/"+crypto.NewUUID()+"/invitations", nil); resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown organization: %d", resp.StatusCode)
	}
}

// The users page shows each account's KDF read-only and marks accounts whose
// stored settings are below the current minimum (legacy low settings).
func TestUsersPageShowsKDFAndMarksWeak(t *testing.T) {
	srv := newSrv(t) // test servers use 5000 PBKDF2 iterations as the minimum
	b := newBrowser(t, srv)
	b.mustLogin()
	srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	carol := srv.NewUser("carol@example.com")
	db := srv.Deps.Store.DB()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE users SET client_kdf_type=0, client_kdf_iter=4000 WHERE uuid=?`, bob.UserID)
	exec(`UPDATE users SET client_kdf_type=1, client_kdf_iter=1, client_kdf_memory=8, client_kdf_parallelism=4 WHERE uuid=?`, carol.UserID)
	_, page := b.do(http.MethodGet, "/admin/users/overview", nil)
	row := func(email string) string {
		i := strings.Index(page, "<td>"+email+"</td>")
		if i < 0 {
			t.Fatalf("no row for %s", email)
		}
		j := strings.Index(page[i:], "</tr>")
		return page[i : i+j]
	}
	const marker = "below the current minimum"
	if r := row("alice@example.com"); !strings.Contains(r, "PBKDF2, 5000 iterations") || strings.Contains(r, marker) {
		t.Errorf("default account: %s", r)
	}
	if r := row("bob@example.com"); !strings.Contains(r, "PBKDF2, 4000 iterations") || !strings.Contains(r, marker) {
		t.Errorf("low PBKDF2 account: %s", r)
	}
	if r := row("carol@example.com"); !strings.Contains(r, "Argon2id, 1 iterations, 8 MiB, parallelism 4") || !strings.Contains(r, marker) {
		t.Errorf("weak Argon2 account: %s", r)
	}
}

// "Sign out all users" ends every session of every user, as Deauthorize does
// for one, after a confirmation page.
func TestSignOutAllUsers(t *testing.T) {
	srv := newSrv(t)
	ctx := context.Background()
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	before, err := srv.Deps.Store.GetUserByEmail(ctx, alice.Email)
	if err != nil {
		t.Fatal(err)
	}
	b := newBrowser(t, srv)
	b.mustLogin()
	csrf := b.pageCSRF()

	resp, page := b.do(http.MethodGet, "/admin/users/sign-out-all", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, `action="/admin/users/sign-out-all"`) || !strings.Contains(page, "Yes, sign out all users") {
		t.Fatalf("confirmation page: %d %s", resp.StatusCode, page)
	}
	for _, c := range []*testutil.Client{alice, bob} {
		if st := c.GetJSON("/api/accounts/profile", nil); st != http.StatusOK {
			t.Fatalf("precondition %s: %d", c.Email, st)
		}
	}
	if resp, body := b.post("/admin/users/sign-out-all", csrf, nil); resp.StatusCode != http.StatusOK || !strings.Contains(body, "2 users") {
		t.Fatalf("sign out all: %d %s", resp.StatusCode, body)
	}
	for _, c := range []*testutil.Client{alice, bob} {
		if st := c.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
			t.Errorf("%s: access token still valid: %d", c.Email, st)
		}
		if st, _ := c.Refresh(); st == http.StatusOK {
			t.Errorf("%s: refresh token still valid", c.Email)
		}
		uid := c.UserID
		if uid == "" {
			u, err := srv.Deps.Store.GetUserByEmail(ctx, c.Email)
			if err != nil {
				t.Fatal(err)
			}
			uid = u.ID
		}
		pushed := false
		for _, n := range srv.Notifier.Recorded() {
			pushed = pushed || (n.Type == app.LogOut && n.ObjectID == uid)
		}
		if !pushed {
			t.Errorf("%s: no logout push", c.Email)
		}
	}
	if err := srv.Deps.Store.UpdateUser(ctx, before); !errors.Is(err, store.ErrStale) {
		t.Errorf("write-back of the user loaded before: %v, want ErrStale", err)
	}
	// They log in again as usual.
	alice.MustLogin()
	if st := alice.GetJSON("/api/accounts/profile", nil); st != http.StatusOK {
		t.Errorf("login after sign-out: %d", st)
	}
}

// A cookie under the unprefixed name (set by an earlier version) is not a
// session: the name is part of what the browser guarantees.
func TestSessionCookieNameIsEnforcedOnHTTPS(t *testing.T) {
	srv := newSrv(t, func(c *config.Config) {
		c.Domain = "https://vault.example.com"
		c.DomainOrigin = c.Domain
		c.DomainURL, _ = url.Parse(c.Domain)
	})
	b := newBrowser(t, srv)
	b.mustLogin()
	tok := b.cookies["__Secure-wardend_admin"]
	if tok == "" {
		t.Fatalf("no prefixed session cookie: %v", b.cookies)
	}
	old := newBrowser(t, srv)
	old.cookies["wardend_admin"] = tok
	if resp, _ := old.do(http.MethodGet, "/admin/users/overview", nil); resp.StatusCode != http.StatusSeeOther {
		t.Errorf("unprefixed cookie accepted over https: %d", resp.StatusCode)
	}
	resp, _ := b.do(http.MethodPost, "/admin/logout", url.Values{"csrf": {b.pageCSRF()}})
	cleared := map[string]bool{}
	for _, c := range resp.Cookies() {
		if c.MaxAge < 0 {
			cleared[c.Name] = true
		}
	}
	if !cleared["__Secure-wardend_admin"] || !cleared["wardend_admin"] {
		t.Errorf("logout clears %v, want both names", cleared)
	}
}

// browserHeaders are what a browser sends for the kinds of request in the
// fetch-metadata matrix.
type fetchCase struct {
	name        string
	method      string
	site, mode  string
	dest        string
	wantAllowed bool
}

func TestFetchMetadataMatrix(t *testing.T) {
	cases := []fetchCase{
		{"no headers (curl)", "GET", "", "", "", true},
		{"no headers POST", "POST", "", "", "", true},
		{"typed URL", "GET", "none", "navigate", "document", true},
		{"same-origin link", "GET", "same-origin", "navigate", "document", true},
		{"same-origin form", "POST", "same-origin", "navigate", "document", true},
		{"cross-site link", "GET", "cross-site", "navigate", "document", true},
		{"same-site link", "GET", "same-site", "navigate", "document", true},
		{"cross-site form post", "POST", "cross-site", "navigate", "document", false},
		{"same-site form post", "POST", "same-site", "navigate", "document", false},
		{"cross-site iframe", "GET", "cross-site", "navigate", "iframe", false},
		{"same-origin iframe", "GET", "same-origin", "navigate", "iframe", false},
		{"same-origin embed", "GET", "same-origin", "navigate", "embed", false},
		{"same-origin fetch", "GET", "same-origin", "cors", "empty", false},
		{"same-origin fetch POST", "POST", "same-origin", "cors", "empty", false},
		{"cross-site fetch", "GET", "cross-site", "cors", "empty", false},
		{"same-origin script", "GET", "same-origin", "no-cors", "script", false},
		{"cross-site stylesheet", "GET", "cross-site", "no-cors", "style", false},
		{"own stylesheet", "GET", "same-origin", "no-cors", "style", true},
		{"websocket", "GET", "same-origin", "websocket", "websocket", false},
		{"unknown site", "GET", "weird", "navigate", "document", false},
	}
	srv := newSrv(t)
	b := newBrowser(t, srv)
	b.mustLogin()
	csrf := b.pageCSRF()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var hdr []string
			for _, kv := range [][2]string{{"Sec-Fetch-Site", c.site}, {"Sec-Fetch-Mode", c.mode}, {"Sec-Fetch-Dest", c.dest}} {
				if kv[1] != "" {
					hdr = append(hdr, kv[0], kv[1])
				}
			}
			path := "/admin/users/overview"
			var form url.Values
			if c.method == "POST" {
				path, form = "/admin/users/sign-out-all", url.Values{"csrf": {csrf}}
			}
			if c.dest == "style" {
				path = "/admin/static/admin.css"
			}
			resp, _ := b.do(c.method, path, form, hdr...)
			refused := resp.StatusCode == http.StatusForbidden
			if refused == c.wantAllowed {
				t.Errorf("%s %s with %v: status %d, allowed want %v", c.method, path, hdr, resp.StatusCode, c.wantAllowed)
			}
			// Without a session the answer is the same: the check comes first.
			resp, _ = newBrowser(t, srv).do(c.method, path, form, hdr...)
			if (resp.StatusCode == http.StatusForbidden) == c.wantAllowed && c.method == "GET" {
				t.Errorf("logged out: status %d, allowed want %v", resp.StatusCode, c.wantAllowed)
			}
		})
	}
}
