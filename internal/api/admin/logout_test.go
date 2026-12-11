package admin_test

import (
	"net/http"
	"testing"
	"time"
)

// A copy of the session cookie taken before logout is refused afterwards.
func TestSessionCookieDiesAtLogout(t *testing.T) {
	srv := newSrv(t)
	b := newBrowser(t, srv)
	b.mustLogin()
	stolen := b.cookies["wardend_admin"]
	if stolen == "" {
		t.Fatal("no session cookie")
	}
	csrf := b.pageCSRF()

	copyStatus := func() int {
		thief := newBrowser(t, srv)
		thief.cookies["wardend_admin"] = stolen
		resp, _ := thief.do(http.MethodGet, "/admin/users/overview", nil)
		return resp.StatusCode
	}
	if st := copyStatus(); st != http.StatusOK {
		t.Fatalf("copy before logout: %d", st)
	}
	if resp, _ := b.post("/admin/logout", csrf, nil); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	for i := 0; i < 3; i++ {
		if st := copyStatus(); st == http.StatusOK {
			t.Fatalf("copied cookie still works %d x 10m after logout", i)
		}
		srv.Clock.Advance(10 * time.Minute)
	}
	// Another login is a new session and works.
	b2 := newBrowser(t, srv)
	b2.mustLogin()
	if resp, _ := b2.do(http.MethodGet, "/admin/users/overview", nil); resp.StatusCode != http.StatusOK {
		t.Fatalf("new login: %d", resp.StatusCode)
	}
}
