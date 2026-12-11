package accounts_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// secondDevice logs the same account in from another device.
func secondDevice(t *testing.T, c *testutil.Client) *testutil.Client {
	t.Helper()
	d := *c
	d.DeviceID = crypto.NewUUID()
	d.AccessToken, d.RefreshToken = "", ""
	d.MustLogin()
	return &d
}

// Removing one device ends that session (access and refresh token) and leaves
// the user's other sessions alone; both routes upstream offers work.
func TestRemoveDeviceEndsOnlyThatSession(t *testing.T) {
	for _, route := range []string{"delete", "deactivate"} {
		t.Run(route, func(t *testing.T) {
			srv := testutil.NewServer(t)
			a := srv.NewUser("grace@example.com")
			phone := secondDevice(t, a)

			var st int
			if route == "delete" {
				st = a.Delete("/api/devices/"+phone.DeviceID, nil)
			} else {
				st = a.PostJSON("/api/devices/"+phone.DeviceID+"/deactivate", nil, nil)
			}
			if st != http.StatusOK && st != http.StatusNoContent {
				t.Fatalf("remove: %d", st)
			}
			if st := phone.GetJSON("/api/accounts/profile", nil); st != http.StatusUnauthorized {
				t.Fatalf("removed device's access token: %d", st)
			}
			if st, _ := phone.Refresh(); st == http.StatusOK {
				t.Fatal("removed device's refresh token still works")
			}
			if st := a.GetJSON("/api/accounts/profile", nil); st != http.StatusOK {
				t.Fatalf("other device lost its session: %d", st)
			}
			if st, _ := a.Refresh(); st != http.StatusOK {
				t.Fatalf("other device's refresh token: %d", st)
			}
			var devs struct {
				Data []map[string]any `json:"data"`
			}
			a.MustGetJSON("/api/devices", &devs)
			for _, d := range devs.Data {
				if d["identifier"] == phone.DeviceID {
					t.Fatal("removed device still listed")
				}
			}
			// Removing it again, or an unknown id, is a 404.
			if st := a.Delete("/api/devices/"+phone.DeviceID, nil); st != http.StatusNotFound {
				t.Fatalf("second removal: %d", st)
			}
			// The same device can log in again; it is registered anew.
			phone.MustLogin()
		})
	}
}

// A user cannot remove another user's device, even by knowing its id.
func TestRemoveDeviceCrossUser(t *testing.T) {
	srv := testutil.NewServer(t)
	a := srv.NewUser("heidi@example.com")
	b := srv.NewUser("ivan@example.com")
	if st := b.Delete("/api/devices/"+a.DeviceID, nil); st != http.StatusNotFound {
		t.Fatalf("B removed A's device by DELETE: %d", st)
	}
	if st := b.PostJSON("/api/devices/"+a.DeviceID+"/deactivate", nil, nil); st != http.StatusNotFound {
		t.Fatalf("B removed A's device by deactivate: %d", st)
	}
	if st := a.GetJSON("/api/accounts/profile", nil); st != http.StatusOK {
		t.Fatalf("A's session ended: %d", st)
	}
	// Without a token the routes answer 401.
	anon := srv.NewClient("anon@example.com")
	if st := anon.Delete("/api/devices/"+a.DeviceID, nil); st != http.StatusUnauthorized {
		t.Fatalf("anonymous removal: %d", st)
	}
}

// A pending login-with-device request made by the removed device goes with it;
// requests of the user's other devices stay.
func TestRemoveDeviceDropsItsPendingAuthRequests(t *testing.T) {
	srv := testutil.NewServer(t)
	a := srv.NewUser("judy@example.com")
	phone := secondDevice(t, a)
	mk := func(device string) string {
		id := crypto.NewUUID()
		err := srv.Deps.Store.CreateAuthRequest(context.Background(), &model.AuthRequest{
			ID: id, UserID: a.UserID, RequestDeviceIdentifier: device, DeviceType: 9, RequestIP: "192.0.2.1",
			AccessCodeHash: "x", PublicKey: "pk", CreationDate: srv.Clock.Now(),
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	gone, kept := mk(phone.DeviceID), mk(a.DeviceID)
	if st := a.Delete("/api/devices/"+phone.DeviceID, nil); st != http.StatusOK && st != http.StatusNoContent {
		t.Fatalf("remove: %d", st)
	}
	if _, err := srv.Deps.Store.GetAuthRequest(context.Background(), gone); err == nil {
		t.Fatal("pending request of the removed device survived")
	}
	if _, err := srv.Deps.Store.GetAuthRequest(context.Background(), kept); err != nil {
		t.Fatalf("request of another device removed: %v", err)
	}
}
