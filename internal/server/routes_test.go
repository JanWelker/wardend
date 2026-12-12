package server_test

import (
	"io"
	"net/http"
	"regexp"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// unauthenticatedRoutes is the reviewed list of routes that answer without
// a bearer access token, with the reason each one may. A new route that is
// not here must answer 401 without credentials (TestEveryRouteRequiresAuth):
// registering a handler without d.RequireAuth() by mistake fails the build.
// Adding a route here needs the same review as the handler itself.
var unauthenticatedRoutes = map[string]string{
	"GET /notifications/anonymous-hub":                            "websocket for login-with-device requests, token-scoped",
	"POST /notifications/anonymous-hub/negotiate":                 "SignalR negotiate for the anonymous hub",
	"POST /api/auth-requests":                                     "login with device: create a request (rate limited)",
	"GET /api/auth-requests/{id}/response":                        "login with device: poll with the access code",
	"POST /identity/connect/token":                                "token endpoint (grants authenticate themselves)",
	"POST /identity/accounts/prelogin":                            "KDF parameters before login",
	"POST /identity/accounts/prelogin/password":                   "KDF parameters before login",
	"POST /api/accounts/prelogin":                                 "KDF parameters before login (legacy path)",
	"POST /identity/accounts/register/send-verification-email":    "registration",
	"POST /identity/accounts/register/verification-email-clicked": "registration",
	"POST /identity/accounts/register/finish":                     "registration",
	"POST /identity/accounts/register":                            "registration (legacy clients)",
	"POST /api/accounts/register":                                 "registration (legacy clients)",
	"POST /api/accounts/verify-email-token":                       "email verification link (token in body)",
	"POST /api/accounts/delete-recover":                           "mails a delete link (no account enumeration)",
	"POST /api/accounts/delete-recover-token":                     "delete link (token in body)",
	"POST /api/accounts/password-hint":                            "password hint mail (rate limited)",
	"GET /api/devices/knowndevice":                                "known-device check before login",
	"PUT /api/devices/identifier/{id}/clear-token":                "mobile logout clears the device push token (rate limited per IP); the client has no token left",
	"POST /api/devices/identifier/{id}/clear-token":               "mobile logout clears the device push token (rate limited per IP); the client has no token left",
	"GET /attachments/{cipherId}/{attachmentId}":                  "file download with a short-lived signed token",
	"POST /api/sends/access/{access_id}":                          "anonymous send access (legacy, password in body)",
	"POST /api/sends/{id}/access/file/{file_id}":                  "anonymous send file access (legacy)",
	"GET /api/sends/{id}/{file_id}":                               "send file download with a signed token",
	"GET /api/organizations/{orgId}/policies/token":               "policies for an invite token (token in query)",
	"POST /api/two-factor/recover":                                "2FA recovery code with the master password",
	"POST /api/two-factor/send-email-login":                       "2FA email code during login (password in body)",
	"GET /identity/accounts/webauthn/assertion-options":           "passkey login challenge",
	"GET /icons/{domain}/icon.png":                                "website icons (SSRF-safe client)",
	"GET /alive":                                                  "liveness",
	"GET /api/alive":                                              "liveness",
	"GET /livez":                                                  "orchestrator liveness: empty 200, no database, no work",
	"GET /readyz":                                                 "orchestrator readiness: database ping at most once a second, empty 200 or generic 503",
	"GET /api/now":                                                "server time",
	"GET /api/version":                                            "server version",
	"GET /api/config":                                             "client configuration",
	"GET /identity/sso/prevalidate":                               "SSO: pre-check before login; an opaque token, no account data",
	"GET /identity/connect/authorize":                             "SSO: starts a login in the browser; official clients' redirect URIs only, PKCE required",
	"GET /identity/connect/oidc-signin":                           "SSO: the provider's callback, bound to the state and the browser cookie",
	// The admin panel authenticates with its own session cookie (admin
	// module tests); it is not mounted without WARDEND_ADMIN_TOKEN.
	"GET /admin": "admin session", "POST /admin": "admin session", "PUT /admin": "admin session",
	"PATCH /admin": "admin session", "DELETE /admin": "admin session",
	"GET /admin/{p...}": "admin session", "POST /admin/{p...}": "admin session", "PUT /admin/{p...}": "admin session",
	"PATCH /admin/{p...}": "admin session", "DELETE /admin/{p...}": "admin session",
	// Catch-all of the web module: web vault static files for GET/HEAD, a
	// Bitwarden-shaped 404 for anything else. Any method, so no method prefix.
	"/{path...}": "web vault static files / 404",
	// Registered only when the web vault directory exists.
	"GET /css/vaultwarden.css": "web vault stylesheet",
}

var wildcard = regexp.MustCompile(`\{[^}]+\}`)

// probePath turns a ServeMux pattern path into a concrete path.
func probePath(p string) string {
	return wildcard.ReplaceAllStringFunc(p, func(w string) string {
		if strings.HasSuffix(w, "...}") {
			return "x"
		}
		return "6f1c2b0e-2d1a-4c3b-9a8e-7d6c5b4a3f21"
	})
}

// ssoUnauthenticatedRoutes answer without a bearer token only while SSO is
// enabled (they are authenticated otherwise).
var ssoUnauthenticatedRoutes = map[string]string{
	"POST /api/organizations/domain/sso/verified": "SSO: the clients ask for the organization identifier before login (as upstream); a fixed identifier, no account data",
}

// routeModes are the configurations the route checks run in: the SSO routes
// answer "not available" while SSO is off, so the allowlist is only proven
// for them with SSO on (and SSO-only, which changes more answers).
func routeModes(t *testing.T) map[string]struct {
	srv   *testutil.Server
	allow map[string]string
} {
	t.Helper()
	both := map[string]string{}
	for k, v := range unauthenticatedRoutes {
		both[k] = v
	}
	for k, v := range ssoUnauthenticatedRoutes {
		both[k] = v
	}
	return map[string]struct {
		srv   *testutil.Server
		allow map[string]string
	}{
		"sso off":  {testutil.NewServer(t), unauthenticatedRoutes},
		"sso on":   {testutil.NewSSOServer(t).Server, both},
		"sso only": {testutil.NewSSOServer(t, func(c *config.Config) { c.SSO.Only = true }).Server, both},
	}
}

func TestEveryRouteRequiresAuth(t *testing.T) {
	for name, m := range routeModes(t) {
		t.Run(name, func(t *testing.T) { everyRouteRequiresAuth(t, m.srv, m.allow) })
	}
}

func everyRouteRequiresAuth(t *testing.T, srv *testutil.Server, allow map[string]string) {
	t.Helper()
	routes := srv.App.Router.Routes()
	if len(routes) < 100 {
		t.Fatalf("only %d routes enumerated", len(routes))
	}
	for _, rt := range routes {
		if _, allowed := allow[rt]; allowed {
			continue
		}
		method, path, ok := strings.Cut(rt, " ")
		if !ok || method == "" {
			t.Errorf("route without method: %q", rt)
			continue
		}
		for _, bearer := range []string{"", "Bearer garbage"} {
			req, err := http.NewRequest(method, srv.URL+probePath(path), strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/json")
			if bearer != "" {
				req.Header.Set("Authorization", bearer)
			}
			resp, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s answers %d without valid credentials (%q); add auth or review it into unauthenticatedRoutes",
					rt, resp.StatusCode, bearer)
			}
		}
	}
}

// Stale allowlist entries hide nothing but rot; every entry must still exist
// (the web vault routes only when the directory exists).
func TestUnauthenticatedRoutesExist(t *testing.T) {
	srv := testutil.NewSSOServer(t).Server
	have := map[string]bool{}
	for _, rt := range srv.App.Router.Routes() {
		have[rt] = true
	}
	all := map[string]string{}
	for k, v := range unauthenticatedRoutes {
		all[k] = v
	}
	for k, v := range ssoUnauthenticatedRoutes {
		all[k] = v
	}
	for rt := range all {
		if !have[rt] && rt != "GET /css/vaultwarden.css" {
			t.Errorf("allowlisted route %q is not registered", rt)
		}
	}
}
