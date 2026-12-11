package notify_test

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/store"
	"github.com/JanWelker/wardend/internal/testutil"
)

// changePassword rotates the security stamp through the real endpoint.
func changePassword(t *testing.T, c *testutil.Client) {
	t.Helper()
	newPw := "a brand new password"
	mk := testutil.MasterKey(newPw, c.Email, c.KDFIter)
	newKey := testutil.StretchMasterKey(mk).Encrypt(c.UserKey.Bytes())
	kdf := map[string]any{"kdfType": 0, "iterations": c.KDFIter}
	c.MustPostJSON("/api/accounts/password", map[string]any{
		"masterPasswordHash": c.PasswordHash(),
		"authenticationData": map[string]any{"salt": c.Email, "kdf": kdf,
			"masterPasswordAuthenticationHash": testutil.MasterPasswordHash(mk, newPw)},
		"unlockData": map[string]any{"salt": c.Email, "kdf": kdf, "masterKeyWrappedUserKey": newKey},
	}, nil)
}

// An approved request does not log in after the owner changed the master
// password, and the poll no longer hands out the approval.
func TestAuthRequestApprovalEndsWithPasswordChange(t *testing.T) {
	srv := testutil.NewServer(t)
	dev1 := login(t, srv, "alice@example.com")
	dev2 := secondDevice(t, dev1)

	p := request(t, srv, dev1)
	dev2.MustPutJSON("/api/auth-requests/"+p.id, approveBody(dev2, p.priv.pub, t), nil)
	if st, out := p.poll(t, p.code, dev9); st != http.StatusOK || out["requestApproved"] != true {
		t.Fatalf("poll before rotation: %d %v", st, out)
	}

	changePassword(t, dev2)

	if st, _ := p.poll(t, p.code, dev9); st != http.StatusNotFound {
		t.Fatalf("poll after password change: %d, want 404", st)
	}
	if st, _ := dev1.Token(p.loginForm()); st == http.StatusOK {
		t.Fatal("approval made before the password change still logs in")
	}
}

// The stamp binding holds on its own, without the deletion done when the
// stamp is rotated through accounts.SaveWithNewStamp: a rotation by any other
// path still voids an approved request.
func TestAuthRequestApprovalBoundToStamp(t *testing.T) {
	srv := testutil.NewServer(t)
	dev1 := login(t, srv, "alice@example.com")
	dev2 := secondDevice(t, dev1)
	ctx := context.Background()

	p := request(t, srv, dev1)
	dev2.MustPutJSON("/api/auth-requests/"+p.id, approveBody(dev2, p.priv.pub, t), nil)

	u, err := srv.Deps.Store.GetUserByEmail(ctx, dev1.Email)
	if err != nil {
		t.Fatal(err)
	}
	u.SecurityStamp = crypto.NewUUID()
	if err := srv.Deps.Store.UpdateUser(ctx, u); err != nil {
		t.Fatal(err)
	}

	if st, _ := p.poll(t, p.code, dev9); st != http.StatusNotFound {
		t.Fatalf("poll after rotation: %d, want 404", st)
	}
	if st, _ := dev1.Token(p.loginForm()); st == http.StatusOK {
		t.Fatal("approval of an older stamp still logs in")
	}
}

// Rotating the stamp drops pending requests too.
func TestAuthRequestPendingDroppedOnStampRotation(t *testing.T) {
	srv := testutil.NewServer(t)
	dev1 := login(t, srv, "alice@example.com")
	dev2 := secondDevice(t, dev1)

	p := request(t, srv, dev1)
	changePassword(t, dev2)

	if _, err := srv.Deps.Store.GetAuthRequest(context.Background(), p.id); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("pending request after rotation: %v, want ErrNotFound", err)
	}
}

// Only the newest pending request of a device can be approved: an older one
// (for example created by someone who knows the device id) is refused, while
// the newest one still works.
func TestAuthRequestSupersededNotApprovable(t *testing.T) {
	srv := testutil.NewServer(t)
	dev1 := login(t, srv, "alice@example.com")
	dev2 := secondDevice(t, dev1)

	older := request(t, srv, dev1)
	newer := request(t, srv, dev1)

	if st := dev2.PutJSON("/api/auth-requests/"+older.id, approveBody(dev2, older.priv.pub, t), nil); st != http.StatusBadRequest {
		t.Fatalf("approving a superseded request: %d, want 400", st)
	}
	if st := dev2.PutJSON("/api/auth-requests/"+newer.id, approveBody(dev2, newer.priv.pub, t), nil); st != http.StatusOK {
		t.Fatalf("approving the newest request: %d", st)
	}
}
