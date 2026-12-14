package admin_test

import (
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
	"github.com/JanWelker/wardend/internal/testutil/fakeoidc"
)

func TestUnlinkSSO(t *testing.T) {
	s := testutil.NewSSOServer(t, withAdmin)
	s.Provider.SetUser(fakeoidc.User{Subject: "sub-1", Email: "alice@example.com", EmailVerified: fakeoidc.True})
	alice := s.NewClient("alice@example.com")
	alice.MustSSOLogin()
	bob := s.NewUser("bob@example.com")
	b := newBrowser(t, s.Server)
	b.mustLogin()
	_, page := b.do(http.MethodGet, "/admin/users/overview", nil)
	if !strings.Contains(page, "/users/"+alice.UserID+"/unlink-sso") || strings.Contains(page, "/users/"+bob.UserID+"/unlink-sso") {
		t.Fatal("users page: unlink button")
	}
	_, js := b.do(http.MethodGet, "/admin/users", nil)
	if !strings.Contains(js, `"ssoIdentifier":"`+s.Provider.Issuer()+` sub-1"`) {
		t.Fatalf("users json: %s", js)
	}
	csrf := b.pageCSRF()
	if resp, _ := b.post("/admin/users/"+bob.UserID+"/unlink-sso", csrf, nil); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unlink of an unlinked user: %d", resp.StatusCode)
	}
	pushes := s.LogoutPushes(alice.UserID)
	if resp, _ := b.post("/admin/users/"+alice.UserID+"/unlink-sso", csrf, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("unlink: %d", resp.StatusCode)
	}
	// Every session ends at once: the access token, the refresh chain, and
	// the clients are told to log out.
	if st := alice.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Fatalf("access token after unlink: %d", st)
	}
	if st, _ := alice.Refresh(); st != http.StatusBadRequest {
		t.Fatalf("refresh after unlink: %d", st)
	}
	s.RequireLogoutPush(t, alice.UserID, pushes)
	// Relink: the account has no keys yet (a placeholder), so the identity
	// links again on its next login.
	alice.MustSSOLogin()
	alice.MustSetSSOPassword()
	// With keys and match by email off, an unlinked account is not taken
	// over by its former identity.
	if resp, _ := b.post("/admin/users/"+alice.UserID+"/unlink-sso", csrf, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("unlink: %d", resp.StatusCode)
	}
	l := alice.SSOAuthorize("web")
	if st, _ := alice.SSOToken(alice.SSOTokenForm(l)); st != http.StatusBadRequest {
		t.Fatalf("login after unlink: %d", st)
	}
}

// An account from before SSO, under SSO-only with match by email off, is
// linked by the operator to the subject of its provider identity and then
// logs in through SSO into its existing vault. A subject is linked to one
// account only.
func TestLinkSSO(t *testing.T) {
	s := testutil.NewSSOServer(t, withAdmin, func(c *config.Config) { c.SSO.Only = true; c.SSO.SignupsAllowed = false })
	var logs lockedBuf
	s.Deps.Log = slog.New(slog.NewTextHandler(&logs, nil))
	// The provider's address differs from the account's: linking does not
	// depend on it (and with SSO signups closed, no new account appears).
	s.Provider.SetUser(fakeoidc.User{Subject: "sub-legacy", Email: "legacy@idp.example.com", EmailVerified: fakeoidc.True})
	s.Config.SSO.Only = false
	legacy := s.NewUser("legacy@example.com") // registered with a password before the switch
	bob := s.NewUser("bob@example.com")
	s.Config.SSO.Only = true

	l := legacy.SSOAuthorize("web")
	if st, _ := legacy.SSOToken(legacy.SSOTokenForm(l)); st != http.StatusBadRequest {
		t.Fatalf("SSO login before the link: %d", st)
	}

	b := newBrowser(t, s.Server)
	b.mustLogin()
	_, page := b.do(http.MethodGet, "/admin/users/overview", nil)
	if !strings.Contains(page, "/users/"+legacy.UserID+"/link-sso") {
		t.Fatal("users page: no link form")
	}
	csrf := b.pageCSRF()
	link := func(id, subject string) int {
		t.Helper()
		resp, _ := b.post("/admin/users/"+id+"/link-sso", csrf, url.Values{"subject": {subject}})
		return resp.StatusCode
	}
	for _, bad := range []string{"", "  ", "a\x01b", "a\nb", strings.Repeat("s", 256), "\xff"} {
		if st := link(legacy.UserID, bad); st != http.StatusBadRequest {
			t.Errorf("subject %q: %d", bad, st)
		}
	}
	if st := link("00000000-0000-4000-8000-000000000000", "sub-legacy"); st != http.StatusNotFound {
		t.Fatalf("unknown user: %d", st)
	}
	pushes := s.LogoutPushes(legacy.UserID)
	if st := link(legacy.UserID, " sub-legacy\n"); st != http.StatusOK {
		t.Fatalf("link: %d", st)
	}
	if out := logs.String(); !strings.Contains(out, "action=link-sso target="+legacy.UserID) || strings.Contains(out, "legacy@") {
		t.Fatalf("audit log:\n%s", out)
	}
	_, js := b.do(http.MethodGet, "/admin/users", nil)
	if !strings.Contains(js, `"ssoIdentifier":"`+s.Provider.Issuer()+` sub-legacy"`) {
		t.Fatalf("users json: %s", js)
	}
	// A link adds a way in and takes none away: the sessions stay.
	if st := legacy.GetJSON("/api/accounts/profile", nil); st != http.StatusOK {
		t.Fatalf("access token after the link: %d", st)
	}
	if s.LogoutPushes(legacy.UserID) != pushes {
		t.Fatal("logout push after a link")
	}

	// The subject belongs to legacy now: not to bob, and legacy has one link.
	if st := link(bob.UserID, "sub-legacy"); st != http.StatusConflict {
		t.Fatalf("subject of another account: %d", st)
	}
	if _, err := s.Deps.Store.GetSSOIdentityByUser(t.Context(), bob.UserID); err == nil {
		t.Fatal("bob linked")
	}
	if st := link(legacy.UserID, "sub-other"); st != http.StatusConflict {
		t.Fatalf("second link: %d", st)
	}

	l = legacy.SSOAuthorize("web")
	st, out := legacy.SSOToken(legacy.SSOTokenForm(l))
	if st != http.StatusOK || out["Key"] != legacy.ProtectedKey {
		t.Fatalf("SSO login after the link: %d %v", st, out)
	}

	// Unlinked, the account can be linked to another subject; the former
	// identity no longer gets in.
	if resp, _ := b.post("/admin/users/"+legacy.UserID+"/unlink-sso", csrf, nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("unlink: %d", resp.StatusCode)
	}
	if st := link(legacy.UserID, "sub-new"); st != http.StatusOK {
		t.Fatalf("relink: %d", st)
	}
	l = legacy.SSOAuthorize("web")
	if st, _ := legacy.SSOToken(legacy.SSOTokenForm(l)); st != http.StatusBadRequest {
		t.Fatalf("former identity after the relink: %d", st)
	}
	// The freed subject can go to bob now.
	if st := link(bob.UserID, "sub-legacy"); st != http.StatusOK {
		t.Fatalf("freed subject: %d", st)
	}
}

func TestLinkSSOWithoutSSO(t *testing.T) {
	srv := newSrv(t)
	alice := srv.NewUser("alice@example.com")
	b := newBrowser(t, srv)
	b.mustLogin()
	_, page := b.do(http.MethodGet, "/admin/users/overview", nil)
	if strings.Contains(page, "link-sso") {
		t.Fatal("link form without SSO")
	}
	if resp, _ := b.post("/admin/users/"+alice.UserID+"/link-sso", b.pageCSRF(), url.Values{"subject": {"sub-1"}}); resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("link without SSO: %d", resp.StatusCode)
	}
	if _, err := srv.Deps.Store.GetSSOIdentityByUser(t.Context(), alice.UserID); err == nil {
		t.Fatal("linked without SSO")
	}
}
