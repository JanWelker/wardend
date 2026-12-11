package admin_test

import (
	"net/http"
	"strings"
	"testing"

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
