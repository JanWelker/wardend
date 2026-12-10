package identity_test

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/testutil"
)

// fakeTwoFactor requires provider 0 with token "123456".
type fakeTwoFactor struct{}

func (fakeTwoFactor) Login(_ context.Context, in app.TwoFactorLogin) (app.TwoFactorResult, error) {
	if in.Token == "" {
		return app.TwoFactorResult{}, &app.TwoFactorRequiredError{Providers: []int{0}}
	}
	if in.Token != "123456" {
		return app.TwoFactorResult{}, httpx.IdentityError(http.StatusBadRequest, "invalid_grant", "Two-step token is invalid. Try again.")
	}
	if in.Remember {
		return app.TwoFactorResult{RememberToken: "remember-me"}, nil
	}
	return app.TwoFactorResult{}, nil
}

func (fakeTwoFactor) Enabled(context.Context, string) (bool, error) { return true, nil }

func TestTwoFactorHook(t *testing.T) {
	srv := testutil.NewServerWith(t, testutil.Options{SkipModules: []string{"twofactor"}})
	srv.Deps.Hooks.SetTwoFactor(fakeTwoFactor{})
	c := srv.NewClient("tf@example.com")
	c.MustRegister()
	usr, err := srv.Deps.Store.GetUserByEmail(t.Context(), c.Email)
	if err != nil {
		t.Fatal(err)
	}

	st, out := c.Token(c.LoginForm())
	if st != http.StatusBadRequest || out["error"] != "invalid_grant" || out["error_description"] != "Two factor required." {
		t.Fatalf("no 2FA challenge: %d %v", st, out)
	}
	if p, ok := out["TwoFactorProviders"].([]any); !ok || len(p) != 1 || p[0] != "0" {
		t.Fatalf("providers = %v", out["TwoFactorProviders"])
	}
	if p2, ok := out["TwoFactorProviders2"].(map[string]any); !ok || len(p2) != 1 {
		t.Fatalf("providers2 = %v", out["TwoFactorProviders2"])
	}
	if _, ok := out["MasterPasswordPolicy"]; !ok {
		t.Fatal("MasterPasswordPolicy missing")
	}
	if _, ok := out["access_token"]; ok {
		t.Fatal("token issued without 2FA")
	}
	// Nothing is stored for a login that has not passed 2FA.
	if devs, _ := srv.Deps.Store.ListDevices(t.Context(), usr.ID); len(devs) != 0 {
		t.Fatalf("device stored before 2FA: %d", len(devs))
	}

	f := c.LoginForm()
	f.Set("twoFactorProvider", "0")
	f.Set("twoFactorToken", "000000")
	if st, _ := c.Token(f); st != http.StatusBadRequest {
		t.Fatalf("wrong 2FA token: %d", st)
	}
	f.Set("twoFactorToken", "123456")
	f.Set("twoFactorRemember", "1")
	st, out = c.Token(f)
	if st != http.StatusOK || out["TwoFactorToken"] != "remember-me" {
		t.Fatalf("2FA login: %d %v", st, out)
	}
	dev, err := srv.Deps.Store.GetDevice(t.Context(), c.DeviceID, usr.ID)
	if err != nil || dev.TwoFactorRemember == nil || *dev.TwoFactorRemember == "remember-me" {
		t.Fatalf("remember token not stored hashed: %v", err)
	}
	var p map[string]any
	c.AccessToken = out["access_token"].(string)
	c.MustGetJSON("/api/accounts/profile", &p)
	if p["twoFactorEnabled"] != true {
		t.Fatal("twoFactorEnabled not from hook")
	}
}

func TestAuthRequestLoginDefaultRejected(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewClient("ar@example.com")
	c.MustRegister()
	f := c.LoginForm()
	f.Set("authRequest", "00000000-0000-4000-8000-000000000000")
	f.Set("password", "access-code")
	if st, _ := c.Token(f); st != http.StatusBadRequest {
		t.Fatalf("auth request login without provider: %d", st)
	}
}

func TestExtraGrant(t *testing.T) {
	srv := testutil.NewServerWith(t, testutil.Options{SkipModules: []string{"sends"}})
	srv.Deps.Hooks.RegisterGrant("send_access", func(w http.ResponseWriter, _ *http.Request, f httpx.Form) error {
		return httpx.JSON(w, map[string]any{"send": f.Get("send_id")})
	})
	c := srv.NewClient("g@example.com")
	st, out := c.Token(url.Values{"grant_type": {"send_access"}, "send_id": {"abc"}})
	if st != http.StatusOK || out["send"] != "abc" {
		t.Fatalf("grant: %d %v", st, out)
	}
}

// A refresh chain issued under an older security stamp is refused even if
// nobody revoked it (e.g. a module that rotates the stamp but forgets
// RevokeRefreshTokens, or a login that finished after a password change).
func TestRefreshBoundToStamp(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewClient("stamp@example.com")
	c.MustRegister()
	c.MustLogin()
	u, err := srv.Deps.Store.GetUser(t.Context(), c.UserID)
	if err != nil {
		t.Fatal(err)
	}
	u.SecurityStamp = "rotated-without-revoke"
	if err := srv.Deps.Store.UpdateUser(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	if st, _ := c.Refresh(); st != http.StatusBadRequest {
		t.Fatalf("refresh under old stamp: %d", st)
	}
}

// With every module registered, the real providers own the hooks and a
// second provider is refused at startup.
func TestHookInstalledTwicePanics(t *testing.T) {
	srv := testutil.NewServer(t)
	for name, install := range map[string]func(){
		"twofactor": func() { srv.Deps.Hooks.SetTwoFactor(fakeTwoFactor{}) },
		"grant": func() {
			srv.Deps.Hooks.RegisterGrant("send_access", func(http.ResponseWriter, *http.Request, httpx.Form) error { return nil })
		},
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s: second install did not panic", name)
				}
			}()
			install()
		}()
	}
}
