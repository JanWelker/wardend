package notify_test

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/store"
	"github.com/JanWelker/wardend/internal/testutil"
)

// A session obtained through an approved login-with-device request does not
// depend on the signing key (its refresh token is checked against the
// database), so a new key must end it explicitly; pending requests go too.
func TestSessionFromApprovedRequestEndsWithNewKey(t *testing.T) {
	srv := testutil.NewServer(t)
	ctx := context.Background()
	dev1 := login(t, srv, "alice@example.com")
	dev2 := secondDevice(t, dev1)
	dev3 := secondDevice(t, dev1)
	srv.Clock.Advance(10 * time.Minute) // dev2 and dev3 are no longer sitting at a fresh login

	p := request(t, srv, dev2)
	if st := dev1.PutJSON("/api/auth-requests/"+p.id, approveBody(dev1, p.priv.pub, t), nil); st != http.StatusOK {
		t.Fatalf("approve: %d", st)
	}
	st, tok := dev2.Token(p.loginForm())
	refresh, _ := tok["refresh_token"].(string)
	if st != http.StatusOK || refresh == "" {
		t.Fatalf("login with the approved request: %d %v", st, tok)
	}
	pending := request(t, srv, dev3)

	for _, f := range []string{auth.KeyFile, auth.CodeKeyFile} {
		if err := os.Remove(filepath.Join(srv.Config.DataDir, f)); err != nil {
			t.Fatal(err)
		}
	}
	srv2 := testutil.NewServerWith(t, testutil.Options{}, func(c *config.Config) { *c = *srv.Config })
	dev2.Srv = srv2
	dev2.RefreshToken = refresh
	if st, _ := dev2.Refresh(); st == http.StatusOK {
		t.Error("session from an approved login-with-device request survived the new key")
	}
	if _, err := srv2.Deps.Store.GetAuthRequest(ctx, pending.id); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("pending login-with-device request survived the new key: %v", err)
	}
}
