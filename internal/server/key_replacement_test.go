package server_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/server"
	"github.com/JanWelker/wardend/internal/store"
	"github.com/JanWelker/wardend/internal/testutil"
)

// restart starts a second server on the data directory and database of srv,
// as a restart of the process would, and returns it with what it logged.
func restart(t *testing.T, srv *testutil.Server) (*testutil.Server, *bytes.Buffer) {
	t.Helper()
	return restartWith(t, srv, nil)
}

// restartWith is restart with a changed configuration.
func restartWith(t *testing.T, srv *testutil.Server, change func(*config.Config)) (*testutil.Server, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	cfg := *srv.Config
	if change != nil {
		change(&cfg)
	}
	s, err := server.New(context.Background(), &cfg, server.Options{
		Log: slog.New(slog.NewTextHandler(&buf, nil)), Clock: srv.Clock, Mailer: srv.Mailer, Notifier: srv.Notifier,
	})
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	hs := httptest.NewServer(s.Handler)
	t.Cleanup(func() {
		hs.Close()
		s.Close()
	})
	return &testutil.Server{Server: hs, T: t, Deps: s.Deps, Config: &cfg, Mailer: srv.Mailer, Notifier: srv.Notifier,
		Clock: srv.Clock, App: s}, &buf
}

// moveTo points the clients at srv2, keeping their tokens.
func moveTo(srv2 *testutil.Server, cs ...*testutil.Client) {
	for _, c := range cs {
		c.Srv = srv2
	}
}

const signedOutMsg = "every user was signed out"

// A restart with the same key files keeps every session.
func TestRestartWithSameKeysKeepsSessions(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	srv2, logged := restart(t, srv)
	moveTo(srv2, alice)
	if st := alice.GetJSON("/api/accounts/profile", nil); st != http.StatusOK {
		t.Errorf("access token after a plain restart: %d", st)
	}
	if st, _ := alice.Refresh(); st != http.StatusOK {
		t.Errorf("refresh after a plain restart: %d", st)
	}
	if strings.Contains(logged.String(), signedOutMsg) {
		t.Errorf("plain restart signed users out:\n%s", logged)
	}
}

// Starting with a new signing key or code key (the old files deleted, as
// the operator does after a leak) ends every session: refresh tokens,
// security stamps, remembered two-step login devices. One warning says so.
func TestNewKeyEndsEverySession(t *testing.T) {
	for name, files := range map[string][]string{
		"signing key": {auth.KeyFile},
		"code key":    {auth.CodeKeyFile},
		"both":        {auth.KeyFile, auth.CodeKeyFile},
	} {
		t.Run(name, func(t *testing.T) {
			srv := testutil.NewServer(t)
			ctx := context.Background()
			alice := srv.NewUser("alice@example.com")
			bob := srv.NewUser("bob@example.com")
			before, err := srv.Deps.Store.GetUserByEmail(ctx, alice.Email)
			if err != nil {
				t.Fatal(err)
			}
			remember := "0123456789abcdef"
			if err := srv.Deps.Store.SetTwoFactorRemember(ctx, alice.DeviceID, before.ID, &remember); err != nil {
				t.Fatal(err)
			}
			for _, f := range files {
				if err := os.Remove(filepath.Join(srv.Config.DataDir, f)); err != nil {
					t.Fatal(err)
				}
			}
			srv2, logged := restart(t, srv)
			moveTo(srv2, alice, bob)

			for _, c := range []*testutil.Client{alice, bob} {
				if st, _ := c.Refresh(); st == http.StatusOK {
					t.Errorf("%s: refresh token issued before the new key still works", c.Email)
				}
			}
			after, err := srv2.Deps.Store.GetUserByEmail(ctx, alice.Email)
			if err != nil {
				t.Fatal(err)
			}
			if after.SecurityStamp == before.SecurityStamp || after.RowVersion <= before.RowVersion {
				t.Errorf("security stamp not rotated: %q -> %q, row_version %d -> %d",
					before.SecurityStamp, after.SecurityStamp, before.RowVersion, after.RowVersion)
			}
			if d, err := srv2.Deps.Store.GetDevice(ctx, alice.DeviceID, after.ID); err != nil || d.TwoFactorRemember != nil {
				t.Errorf("remembered two-step login device survived: %v %v", d, err)
			}
			// A stale full-row write of the user loaded before cannot bring the old stamp back.
			if err := srv2.Deps.Store.UpdateUser(ctx, before); !errors.Is(err, store.ErrStale) {
				t.Errorf("write-back of the user loaded before: %v, want ErrStale", err)
			}
			out := logged.String()
			if strings.Count(out, signedOutMsg) != 1 || !strings.Contains(out, "level=WARN") || !strings.Contains(out, "users=2") {
				t.Errorf("want one warning about the signed-out users:\n%s", out)
			}

			// The users log in again and the next restart keeps that session.
			alice.MustLogin()
			srv3, logged3 := restart(t, srv2)
			moveTo(srv3, alice)
			if st, _ := alice.Refresh(); st != http.StatusOK || strings.Contains(logged3.String(), signedOutMsg) {
				t.Errorf("restart after the replacement: refresh %d\n%s", st, logged3)
			}
		})
	}
}

// Links signed with the old key, among them the unauthenticated account
// deletion link, stop working with the new key whatever stamp they carry.
func TestNewKeyEndsLinksSignedWithOldKey(t *testing.T) {
	srv := testutil.NewServer(t)
	ctx := context.Background()
	alice := srv.NewUser("alice@example.com")
	oldAuth := srv.Deps.Auth
	if err := os.Remove(filepath.Join(srv.Config.DataDir, auth.KeyFile)); err != nil {
		t.Fatal(err)
	}
	srv2, _ := restart(t, srv)
	u, err := srv2.Deps.Store.GetUserByEmail(ctx, alice.Email)
	if err != nil {
		t.Fatal(err)
	}
	c := &auth.UserClaims{Stamp: u.SecurityStamp} // the current stamp, after the replacement
	c.Subject = u.ID
	tok, err := oldAuth.Sign(auth.KindDelete, c, srv.Config.EmailTokenLifetime)
	if err != nil {
		t.Fatal(err)
	}
	st := srv2.NewClient("nobody@example.com").PostJSON("/api/accounts/delete-recover-token",
		map[string]any{"userId": u.ID, "token": tok}, nil)
	if st == http.StatusNoContent || st == http.StatusOK {
		t.Errorf("deletion link signed with the old key accepted: %d", st)
	}
	if _, err := srv2.Deps.Store.GetUserByEmail(ctx, alice.Email); err != nil {
		t.Fatalf("account gone: %v", err)
	}
}

// A process that stops after creating the new key but before ending the
// sessions leaves the database marked; the next start ends them.
func TestInterruptedKeyReplacementEndsSessionsAtNextStart(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	if err := os.Remove(filepath.Join(srv.Config.DataDir, auth.KeyFile)); err != nil {
		t.Fatal(err)
	}
	// What the server does at start up to the point of the stop: record the
	// coming key, then create it.
	mark := func(string) error {
		return srv.Deps.Store.SetServerKeyID(context.Background(), store.ServerKeySigning, "", srv.Clock.Now())
	}
	if _, err := auth.LoadOrCreateKeyWith(srv.Config.DataDir, auth.KeyOptions{BeforeCreate: mark}); err != nil {
		t.Fatal(err)
	}
	srv2, logged := restart(t, srv)
	moveTo(srv2, alice)
	if st, _ := alice.Refresh(); st == http.StatusOK {
		t.Error("refresh token survived an interrupted key replacement")
	}
	if !strings.Contains(logged.String(), signedOutMsg) {
		t.Errorf("no warning:\n%s", logged)
	}
}

// A database from before the key record (no rows) adopts the keys in the
// data directory without signing anyone out.
func TestDatabaseWithoutKeyRecordAdoptsKeys(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	if _, err := srv.Deps.Store.DB().ExecContext(context.Background(), `DELETE FROM server_keys`); err != nil {
		t.Fatal(err)
	}
	srv2, logged := restart(t, srv)
	moveTo(srv2, alice)
	if st, _ := alice.Refresh(); st != http.StatusOK || strings.Contains(logged.String(), signedOutMsg) {
		t.Errorf("first start with the key record: refresh %d\n%s", st, logged)
	}
	ids, err := srv2.Deps.Store.ServerKeyIDs(context.Background())
	if err != nil || ids[store.ServerKeySigning] == "" || ids[store.ServerKeyCode] == "" {
		t.Errorf("keys not recorded: %v %v", ids, err)
	}
}
