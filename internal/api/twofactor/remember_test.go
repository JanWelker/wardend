package twofactor_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/testutil"
)

// rememberLogin logs in with TOTP and "remember this device" and returns the
// remember token the server issued for the client's device.
func rememberLogin(t *testing.T, srv *testutil.Server, c *testutil.Client, key string) string {
	t.Helper()
	srv.Clock.Advance(30 * time.Second)
	extra := twoFA(0, totpCode(t, key, srv.Clock.Now()))
	extra.Set("twoFactorRemember", "1")
	st, out := loginWith(c, extra)
	tok, _ := out["TwoFactorToken"].(string)
	if st != http.StatusOK || tok == "" {
		t.Fatalf("login with remember: %d %v", st, out)
	}
	return tok
}

// Every security-stamp rotation must also end the 2FA remember tokens: a
// device that was remembered before the rotation (a stolen laptop, say) must
// face the second factor again, otherwise changing the password does not
// lock the thief out.
func TestRememberTokenEndsWithStampRotation(t *testing.T) {
	changeBody := func(c *testutil.Client, iter int, pass string) map[string]any {
		mk := testutil.MasterKey(pass, c.Email, iter)
		kdf := map[string]any{"kdfType": 0, "iterations": iter}
		return map[string]any{
			"masterPasswordHash": c.PasswordHash(),
			"authenticationData": map[string]any{"salt": c.Email, "kdf": kdf,
				"masterPasswordAuthenticationHash": testutil.MasterPasswordHash(mk, pass)},
			"unlockData": map[string]any{"salt": c.Email, "kdf": kdf,
				"masterKeyWrappedUserKey": testutil.StretchMasterKey(mk).Encrypt(c.UserKey.Bytes())},
		}
	}
	adopt := func(c *testutil.Client, iter int, pass string) {
		mk := testutil.MasterKey(pass, c.Email, iter)
		c.Password, c.KDFIter, c.MasterKey, c.StretchedKey = pass, iter, mk, testutil.StretchMasterKey(mk)
	}

	cases := []struct {
		name   string
		rotate func(t *testing.T, srv *testutil.Server, c *testutil.Client)
	}{
		{"password change", func(_ *testing.T, _ *testutil.Server, c *testutil.Client) {
			c.MustPostJSON("/api/accounts/password", changeBody(c, c.KDFIter, "a brand new password"), nil)
			adopt(c, c.KDFIter, "a brand new password")
		}},
		{"kdf change", func(_ *testing.T, _ *testutil.Server, c *testutil.Client) {
			iter := testutil.ClientKDFIter * 2
			c.MustPostJSON("/api/accounts/kdf", changeBody(c, iter, c.Password), nil)
			adopt(c, iter, c.Password)
		}},
		{"deauthorize sessions", func(_ *testing.T, _ *testutil.Server, c *testutil.Client) {
			c.MustPostJSON("/api/accounts/security-stamp", pw(c), nil)
		}},
		{"admin deauthorize", func(t *testing.T, srv *testutil.Server, c *testutil.Client) {
			t.Helper()
			// The admin panel's deauthorize and disable actions call exactly
			// this on the loaded user, without deleting the devices.
			u, err := srv.Deps.Store.GetUser(t.Context(), c.UserID)
			if err != nil {
				t.Fatal(err)
			}
			if err := accounts.SaveWithNewStamp(t.Context(), srv.Deps, u); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := testutil.NewServer(t)
			alice := srv.NewUser("alice@example.com")
			key := enableTOTP(t, srv, alice)
			remember := rememberLogin(t, srv, alice, key)

			// Control: before the rotation the token skips the second factor.
			if st, out := loginWith(alice, twoFA(5, remember)); st != http.StatusOK {
				t.Fatalf("remember token not accepted before rotation: %d %v", st, out)
			}

			tc.rotate(t, srv, alice)

			if st, out := loginWith(alice, twoFA(5, remember)); st == http.StatusOK {
				t.Fatalf("remember token still skips 2FA after %s (status %d, %v)", tc.name, st, out["error_description"])
			}
			// The normal second factor still works.
			srv.Clock.Advance(30 * time.Second)
			if st, out := loginWith(alice, twoFA(0, totpCode(t, key, srv.Clock.Now()))); st != http.StatusOK {
				t.Fatalf("TOTP login after %s: %d %v", tc.name, st, out)
			}
		})
	}
}
