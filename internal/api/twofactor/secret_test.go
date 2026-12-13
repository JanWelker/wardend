package twofactor_test

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/twofactor"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/server"
	"github.com/JanWelker/wardend/internal/testutil"
)

const sealedPrefix = "sealed:v1:"

// restartServer starts a second server on the data directory and database
// of srv, as a restart of the process would, and returns it with its log.
func restartServer(t *testing.T, srv *testutil.Server, cs ...*testutil.Client) (*testutil.Server, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	cfg := *srv.Config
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
	srv2 := &testutil.Server{Server: hs, T: t, Deps: s.Deps, Config: &cfg, Mailer: srv.Mailer, Notifier: srv.Notifier,
		Clock: srv.Clock, App: s}
	for _, c := range cs {
		c.Srv = srv2
	}
	return srv2, &buf
}

func storedData(t *testing.T, srv *testutil.Server, userID string, typ int) string {
	t.Helper()
	tf, err := srv.Deps.Store.GetTwoFactor(t.Context(), userID, typ)
	if err != nil {
		t.Fatal(err)
	}
	return tf.Data
}

func setData(t *testing.T, srv *testutil.Server, userID string, typ int, data string) {
	t.Helper()
	if err := srv.Deps.Store.UpsertTwoFactor(t.Context(), &model.TwoFactor{ID: crypto.NewUUID(), UserID: userID,
		Type: typ, Enabled: true, Data: data}); err != nil {
		t.Fatal(err)
	}
}

// The authenticator key and a user's own Duo keys are stored encrypted, and
// logins with them work.
func TestSecretsStoredEncrypted(t *testing.T) {
	fake := newFakeDuo(t)
	srv := testutil.NewServer(t) // no global Duo keys
	fake.now = srv.Clock.Now
	alice := srv.NewUser("alice@example.com")

	key := enableTOTP(t, srv, alice)
	if d := storedData(t, srv, alice.UserID, twofactor.TypeAuthenticator); !strings.HasPrefix(d, sealedPrefix) ||
		strings.Contains(strings.ToUpper(d), key) {
		t.Fatalf("authenticator key stored as %q", d)
	}
	enableDuo(t, alice, "https://"+duoHost2, duoIK2, duoSK2)
	if d := storedData(t, srv, alice.UserID, twofactor.TypeDuo); !strings.HasPrefix(d, sealedPrefix) ||
		strings.Contains(d, duoSK2) || strings.Contains(d, duoIK2) {
		t.Fatalf("duo keys stored as %q", d)
	}
	// The masked secret sent back unchanged still keeps the stored one.
	enableDuo(t, alice, "", "", "")

	srv.Clock.Advance(30 * time.Second)
	if st, out := loginWith(alice, twoFA(0, totpCode(t, key, srv.Clock.Now()))); st != http.StatusOK {
		t.Fatalf("authenticator login: %d %v", st, out)
	}
	tok, _ := fake.authorize(t, duoPrompt(t, alice))
	if st, out := loginWith(alice, twoFA(2, tok)); st != http.StatusOK {
		t.Fatalf("duo login: %d %v", st, out)
	}
	// get-authenticator shows the enrolled key, and turning it off with it works.
	var got struct {
		Authenticator struct {
			Enabled bool
			Key     string
		}
		UserVerificationToken string
	}
	alice.MustPostJSON("/api/two-factor/get-authenticator", pw(alice), &got)
	if !got.Authenticator.Enabled || got.Authenticator.Key != key {
		t.Fatalf("get-authenticator: %+v", got)
	}
	if st := alice.Delete("/api/two-factor/authenticator", map[string]any{"key": key,
		"userVerificationToken": got.UserVerificationToken}); st/100 != 2 {
		t.Fatalf("disable: %d", st)
	}
}

// Rows written in clear before encryption are encrypted at the next start,
// once: a further start changes nothing.
func TestStartUpEncryptsClearRows(t *testing.T) {
	fake := newFakeDuo(t)
	srv := testutil.NewServer(t)
	fake.now = srv.Clock.Now
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	key := "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	duoJSON := fmt.Sprintf(`{"host":%q,"ik":%q,"sk":%q}`, duoHost2, duoIK2, duoSK2)
	setData(t, srv, alice.UserID, twofactor.TypeAuthenticator, key)
	setData(t, srv, bob.UserID, twofactor.TypeDuo, duoJSON)
	// A Duo row that uses the global keys has no secret and stays empty.
	setData(t, srv, alice.UserID, twofactor.TypeDuo, "")

	srv2, logged := restartServer(t, srv, alice, bob)
	a := storedData(t, srv2, alice.UserID, twofactor.TypeAuthenticator)
	b := storedData(t, srv2, bob.UserID, twofactor.TypeDuo)
	if !strings.HasPrefix(a, sealedPrefix) || !strings.HasPrefix(b, sealedPrefix) || strings.Contains(b, duoSK2) {
		t.Fatalf("not encrypted at start-up: %q %q", a, b)
	}
	if d := storedData(t, srv2, alice.UserID, twofactor.TypeDuo); d != "" {
		t.Fatalf("global-key duo row changed: %q", d)
	}
	if !strings.Contains(logged.String(), "rows=2") {
		t.Errorf("want the number of encrypted rows in the log:\n%s", logged)
	}

	srv3, logged3 := restartServer(t, srv2, alice, bob)
	if storedData(t, srv3, alice.UserID, twofactor.TypeAuthenticator) != a ||
		storedData(t, srv3, bob.UserID, twofactor.TypeDuo) != b {
		t.Fatal("a second start changed the encrypted rows")
	}
	if strings.Contains(logged3.String(), "two-step login secrets") {
		t.Errorf("second start logged a conversion:\n%s", logged3)
	}

	// The converted secrets still work.
	if st, out := loginWith(alice, twoFA(0, totpCode(t, key, srv.Clock.Now()))); st != http.StatusOK {
		t.Fatalf("authenticator login after conversion: %d %v", st, out)
	}
	tok, _ := fake.authorize(t, duoPrompt(t, bob))
	if st, out := loginWith(bob, twoFA(2, tok)); st != http.StatusOK {
		t.Fatalf("duo login after conversion: %d %v", st, out)
	}
}

// An encrypted secret copied into another user's row, or into another
// method's row of the same user, does not decrypt there; the method is
// refused, never skipped.
func TestMovedSecretRefused(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	key := enableTOTP(t, srv, alice)
	enableTOTP(t, srv, bob)
	setData(t, srv, bob.UserID, twofactor.TypeAuthenticator, storedData(t, srv, alice.UserID, twofactor.TypeAuthenticator))

	srv.Clock.Advance(30 * time.Second)
	st, out := loginWith(bob, twoFA(0, totpCode(t, key, srv.Clock.Now())))
	if st != http.StatusBadRequest || out["error"] != "invalid_grant" || !strings.Contains(fmt.Sprint(out), "recovery code") {
		t.Fatalf("bob with alice's moved key: %d %v", st, out)
	}
	if st, _ := bob.Login(); st != http.StatusBadRequest {
		t.Fatalf("bob without a second factor: %d", st)
	}

	// The same value in alice's Duo row is not a set of Duo keys.
	setData(t, srv, alice.UserID, twofactor.TypeDuo, storedData(t, srv, alice.UserID, twofactor.TypeAuthenticator))
	var duo duoResp
	alice.MustPostJSON("/api/two-factor/get-duo", pw(alice), &duo)
	if !duo.Duo.Enabled || duo.Duo.ClientSecret == nil || *duo.Duo.ClientSecret != "" {
		t.Fatalf("get-duo with a moved value: %+v", duo)
	}
}

// After code.key is replaced the encrypted secrets do not decrypt: the
// methods stay enrolled, the user gets a clear answer and logs in with the
// recovery code or another method, and can turn the method off or set it
// up again.
func TestReplacedCodeKey(t *testing.T) {
	newKey := func(t *testing.T, srv *testutil.Server, cs ...*testutil.Client) (*testutil.Server, string) {
		t.Helper()
		if err := os.Remove(filepath.Join(srv.Config.DataDir, auth.CodeKeyFile)); err != nil {
			t.Fatal(err)
		}
		srv2, logged := restartServer(t, srv, cs...)
		return srv2, logged.String()
	}

	t.Run("authenticator", func(t *testing.T) {
		srv := testutil.NewServer(t, emailOn)
		alice := srv.NewUser("alice@example.com")
		old := enableTOTP(t, srv, alice)
		var rec struct{ Code string }
		alice.MustPostJSON("/api/two-factor/get-recover", pw(alice), &rec)

		srv2, logged := newKey(t, srv, alice)
		if !strings.Contains(logged, "do not decrypt") || !strings.Contains(logged, "rows=1") {
			t.Errorf("want a warning with the number of unreadable rows:\n%s", logged)
		}
		// Still enrolled: the password alone does not log in.
		st, out := alice.Login()
		if st != http.StatusBadRequest || fmt.Sprint(out["TwoFactorProviders"]) != "[0]" {
			t.Fatalf("password only: %d %v", st, out)
		}
		srv2.Clock.Advance(30 * time.Second)
		st, out = loginWith(alice, twoFA(0, totpCode(t, old, srv2.Clock.Now())))
		if st != http.StatusBadRequest || !strings.Contains(fmt.Sprint(out), "recovery code") {
			t.Fatalf("code of the unreadable key: %d %v", st, out)
		}
		// Not counted as a wrong guess: the persistent lockout never starts.
		for range 6 {
			loginWith(alice, twoFA(0, "123456"))
		}
		if _, ok := srv2.Mailer.Last("TwoFactorLockout", alice.Email); ok {
			t.Fatal("attempts against an unreadable key started a lockout")
		}
		if st, out := loginWith(alice, twoFA(8, rec.Code)); st != http.StatusOK {
			t.Fatalf("recovery code: %d %v", st, out)
		}
		// Set up again with a new key.
		enableTOTP(t, srv2, alice)
		srv2.Clock.Advance(30 * time.Second)
		if st, _ := loginWith(alice, twoFA(0, totpCode(t, old, srv2.Clock.Now()))); st == http.StatusOK {
			t.Fatal("old key works after setting up again")
		}
	})

	t.Run("settings page and turning off", func(t *testing.T) {
		fake := newFakeDuo(t)
		srv := testutil.NewServer(t, emailOn)
		fake.now = srv.Clock.Now
		alice := srv.NewUser("alice@example.com")
		old := enableTOTP(t, srv, alice)
		enableEmail(t, srv, alice)
		enableDuo(t, alice, "https://"+duoHost2, duoIK2, duoSK2)
		srv2, _ := newKey(t, srv, alice)

		// Another method still logs in.
		code := sendLoginMail(t, srv2, alice)
		if st, out := loginWith(alice, twoFA(1, code)); st != http.StatusOK {
			t.Fatalf("email login: %d %v", st, out)
		}
		var list struct{ Data []map[string]any }
		alice.MustGetJSON("/api/two-factor", &list)
		if len(list.Data) != 2 || list.Data[0]["type"] != float64(0) || list.Data[0]["enabled"] != true {
			t.Fatalf("providers: %v", list.Data)
		}
		var got struct {
			Authenticator struct {
				Enabled bool
				Key     string
			}
			UserVerificationToken string
		}
		alice.MustPostJSON("/api/two-factor/get-authenticator", pw(alice), &got)
		if !got.Authenticator.Enabled || got.Authenticator.Key == old || len(got.Authenticator.Key) != 32 ||
			strings.HasPrefix(got.Authenticator.Key, sealedPrefix) {
			t.Fatalf("get-authenticator of an unreadable key: %+v", got.Authenticator)
		}
		if st := alice.Delete("/api/two-factor/authenticator", map[string]any{"key": got.Authenticator.Key,
			"userVerificationToken": got.UserVerificationToken}); st/100 != 2 {
			t.Fatalf("turn off: %d", st)
		}
		alice.MustGetJSON("/api/two-factor", &list)
		if len(list.Data) != 1 || list.Data[0]["type"] != float64(1) {
			t.Fatalf("providers after turning off: %v", list.Data)
		}

		// Duo keys that do not decrypt are not shown; Duo can be turned off.
		duo := getDuo(t, alice)
		if !duo.Duo.Enabled || duo.Duo.ClientSecret == nil || *duo.Duo.ClientSecret != "" || *duo.Duo.ClientID != "" {
			t.Fatalf("get-duo of unreadable keys: %+v", duo)
		}
		if st := alice.Delete("/api/two-factor/duo", map[string]any{"userVerificationToken": duo.UserVerificationToken}); st/100 != 2 {
			t.Fatalf("turn off duo: %d", st)
		}
	})

	t.Run("duo only", func(t *testing.T) {
		fake := newFakeDuo(t)
		srv := testutil.NewServer(t)
		fake.now = srv.Clock.Now
		alice := srv.NewUser("alice@example.com")
		enableDuo(t, alice, "https://"+duoHost2, duoIK2, duoSK2)
		var rec struct{ Code string }
		alice.MustPostJSON("/api/two-factor/get-recover", pw(alice), &rec)
		newKey(t, srv, alice)

		// Not off: the password alone does not log in.
		if st, out := alice.Login(); st != http.StatusBadRequest || out["access_token"] != nil {
			t.Fatalf("password only: %d %v", st, out)
		}
		if st, out := loginWith(alice, twoFA(8, rec.Code)); st != http.StatusOK {
			t.Fatalf("recovery code with no usable method: %d %v", st, out)
		}
	})
}
