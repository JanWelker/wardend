package notify_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/testutil"
)

// A device identifier is a capability (login-with-device requests, clearing a
// push token), so ContextId, the "ignore my own change" marker, goes only to
// connections of the user who owns the acting device. Every other recipient
// gets null, which clients treat as "not mine".
func TestContextIDOnlyReachesOwnerOfTheDevice(t *testing.T) {
	srv := testutil.NewServer(t)
	hubOf(t, srv)
	alice := login(t, srv, "alice@example.com")
	bob := login(t, srv, "bob@example.com")

	ctx := context.Background()
	n := srv.Deps.Notifier
	rev := time.Date(2026, 6, 1, 12, 30, 0, 0, time.UTC)
	dev := alice.DeviceID
	both := []string{alice.UserID, bob.UserID}
	calls := []struct {
		name string
		call func()
	}{
		{"user update", func() {
			for _, u := range both {
				n.UserUpdate(ctx, app.SyncVault, u, rev, dev)
			}
		}},
		{"folder", func() {
			for _, u := range both {
				n.FolderUpdate(ctx, app.SyncFolderCreate, "f1", u, rev, dev)
			}
		}},
		{"personal cipher", func() {
			for _, u := range both {
				n.CipherUpdate(ctx, app.SyncCipherUpdate, "c1", []string{u}, "", nil, rev, dev)
			}
		}},
		{"send", func() {
			for _, u := range both {
				n.SendUpdate(ctx, app.SyncSendUpdate, "s1", u, rev, dev)
			}
		}},
		{"auth request", func() {
			for _, u := range both {
				n.AuthRequest(ctx, u, "ar1", dev)
			}
		}},
		{"auth response", func() {
			for _, u := range both {
				n.AuthResponse(ctx, u, "ar2", dev)
			}
		}},
		{"org cipher", func() {
			n.CipherUpdate(ctx, app.SyncCipherUpdate, "c2", both, "org1", []string{"col1"}, rev, dev)
		}},
		{"org cipher without collections", func() {
			n.CipherUpdate(ctx, app.SyncCipherCreate, "c3", []string{bob.UserID, alice.UserID}, "org1", nil, rev, dev)
		}},
		// Logout closes the connections, so it runs last.
		{"logout", func() {
			for _, u := range both {
				n.Logout(ctx, u, dev)
			}
		}},
	}
	for _, tc := range calls {
		t.Run(tc.name, func(t *testing.T) {
			wsAlice := dial(t, srv, alice.AccessToken)
			defer wsAlice.CloseNow()
			wsBob := dial(t, srv, bob.AccessToken)
			defer wsBob.CloseNow()
			tc.call()
			want := any(dev)
			if tc.name == "user update" || tc.name == "send" {
				want = nil // upstream sends these without a context id
			}
			if got := argOf(recv(t, wsAlice, 3*time.Second))["ContextId"]; got != want {
				t.Fatalf("owner got ContextId %v, want her device", got)
			}
			if got := argOf(recv(t, wsBob, 3*time.Second))["ContextId"]; got != nil {
				t.Fatalf("other user got ContextId %v", got)
			}
		})
	}
}

// End to end: an organization member's cipher change reaches a read-only
// member without the acting device identifier.
func TestOrgCipherChangeDoesNotLeakDeviceIdentifier(t *testing.T) {
	srv := testutil.NewServer(t)
	hubOf(t, srv)
	alice := login(t, srv, "alice@example.com")
	bob := login(t, srv, "bob@example.com")

	db := srv.Deps.Store.DB()
	orgID, colID := crypto.NewUUID(), crypto.NewUUID()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO organizations (uuid, name, billing_email) VALUES (?, 'Org', 'org@example.com')`, []any{orgID}},
		{`INSERT INTO users_organizations (uuid, user_uuid, org_uuid, access_all, akey, status, atype) VALUES (?, ?, ?, 1, 'k', 2, 0)`, []any{crypto.NewUUID(), alice.UserID, orgID}},
		{`INSERT INTO users_organizations (uuid, user_uuid, org_uuid, access_all, akey, status, atype) VALUES (?, ?, ?, 0, 'k', 2, 2)`, []any{crypto.NewUUID(), bob.UserID, orgID}},
		{`INSERT INTO collections (uuid, org_uuid, name) VALUES (?, ?, 'c')`, []any{colID, orgID}},
		{`INSERT INTO users_collections (user_uuid, collection_uuid, read_only, hide_passwords, manage) VALUES (?, ?, 1, 0, 0)`, []any{bob.UserID, colID}},
	} {
		if _, err := db.Exec(q.sql, q.args...); err != nil {
			t.Fatalf("%s: %v", q.sql, err)
		}
	}
	ws := dial(t, srv, bob.AccessToken)
	defer ws.CloseNow()

	enc := alice.UserKey.EncryptString("x")
	cipher := map[string]any{"type": 1, "name": enc, "organizationId": orgID, "login": map[string]any{"username": enc}}
	if st := alice.PostJSON("/api/ciphers/create", map[string]any{"cipher": cipher, "collectionIds": []string{colID}}, nil); st != http.StatusOK {
		t.Fatalf("create org cipher: %d", st)
	}
	arg := argOf(recv(t, ws, 3*time.Second))
	if arg["ContextId"] != nil {
		t.Fatalf("bob received ContextId %v", arg["ContextId"])
	}
}
