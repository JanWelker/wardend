package twofactor_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/testutil"
)

func securityEvents(srv *testutil.Server, to string) []string {
	var out []string
	for _, m := range srv.Mailer.Sent() {
		if m.Kind == "SecurityChange" && m.To == to {
			out = append(out, m.Args["event"].(string))
		}
	}
	return out
}

func wantSecurity(t *testing.T, srv *testutil.Server, to string, want ...string) {
	t.Helper()
	got := securityEvents(srv, to)
	if len(got) != len(want) {
		t.Fatalf("security mails: %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("security mails: %v, want %v", got, want)
		}
	}
}

func TestSecurityMailTwoFactorMethods(t *testing.T) {
	srv := testutil.NewServer(t, emailOn)
	c := srv.NewUser("alice@example.com")

	key := enableTOTP(t, srv, c)
	wantSecurity(t, srv, c.Email, app.SecurityTwoFactorEnabled)

	enableEmail(t, srv, c)
	wantSecurity(t, srv, c.Email, app.SecurityTwoFactorEnabled, app.SecurityTwoFactorAdded)

	// Removing something that is not there, or with the wrong password, sends nothing.
	if st := c.PutJSON("/api/two-factor/disable", map[string]any{"masterPasswordHash": "x", "type": 1}, nil); st != http.StatusBadRequest {
		t.Fatalf("wrong password: %d", st)
	}
	if st := c.PutJSON("/api/two-factor/disable", map[string]any{"masterPasswordHash": c.PasswordHash(), "type": 3}, nil); st != http.StatusOK {
		t.Fatalf("disable absent: %d", st)
	}
	wantSecurity(t, srv, c.Email, app.SecurityTwoFactorEnabled, app.SecurityTwoFactorAdded)

	// One method goes, one stays: removed. The last one: turned off.
	if st := c.PutJSON("/api/two-factor/disable", map[string]any{"masterPasswordHash": c.PasswordHash(), "type": 1}, nil); st != http.StatusOK {
		t.Fatalf("disable email: %d", st)
	}
	wantSecurity(t, srv, c.Email, app.SecurityTwoFactorEnabled, app.SecurityTwoFactorAdded, app.SecurityTwoFactorRemoved)

	var got struct{ UserVerificationToken string }
	c.MustPostJSON("/api/two-factor/get-authenticator", pw(c), &got)
	if st := c.Delete("/api/two-factor/authenticator", map[string]any{"key": key, "userVerificationToken": got.UserVerificationToken}); st/100 != 2 {
		t.Fatalf("disable authenticator: %d", st)
	}
	wantSecurity(t, srv, c.Email, app.SecurityTwoFactorEnabled, app.SecurityTwoFactorAdded, app.SecurityTwoFactorRemoved, app.SecurityTwoFactorDisabled)

	// Nothing went to anyone else, and no mail carries a code or key.
	for _, m := range srv.Mailer.Sent() {
		if m.Kind == "SecurityChange" {
			for k, v := range m.Args {
				if v == key {
					t.Fatalf("secret in %s: %v", k, m.Args)
				}
			}
		}
	}
}

func TestSecurityMailRecoveryCode(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("alice@example.com")
	if st := c.PostJSON("/api/two-factor/get-recover", map[string]any{"masterPasswordHash": "x"}, nil); st != http.StatusBadRequest {
		t.Fatalf("wrong password: %d", st)
	}
	wantSecurity(t, srv, c.Email)
	var rec struct{ Code string }
	c.MustPostJSON("/api/two-factor/get-recover", pw(c), &rec)
	wantSecurity(t, srv, c.Email, app.SecurityRecoveryCode)
	for _, m := range srv.Mailer.Sent() {
		for _, v := range m.Args {
			if v == rec.Code {
				t.Fatalf("recovery code in mail args: %v", m.Args)
			}
		}
	}
}

func TestSecurityMailSecurityKeyAndPasskey(t *testing.T) {
	srv := testutil.NewServer(t)
	c := srv.NewUser("alice@example.com")
	other := srv.NewUser("bob@example.com")

	registerSecurityKey(t, srv, c, 1)
	wantSecurity(t, srv, c.Email, app.SecurityTwoFactorEnabled)

	_, created := registerPasskey(t, srv, c, "laptop")
	wantSecurity(t, srv, c.Email, app.SecurityTwoFactorEnabled, app.SecurityPasskeyAdded)
	id := created["id"].(string)

	// Another user cannot delete it, a wrong password does not either: no mail.
	if st := other.PostJSON("/api/webauthn/"+id+"/delete", pw(other), nil); st != http.StatusNotFound {
		t.Fatalf("other user: %d", st)
	}
	if st := c.PostJSON("/api/webauthn/"+id+"/delete", map[string]any{"masterPasswordHash": "x"}, nil); st != http.StatusBadRequest {
		t.Fatalf("wrong password: %d", st)
	}
	wantSecurity(t, srv, c.Email, app.SecurityTwoFactorEnabled, app.SecurityPasskeyAdded)
	wantSecurity(t, srv, other.Email)

	if st := c.PostJSON("/api/webauthn/"+id+"/delete", pw(c), nil); st/100 != 2 {
		t.Fatalf("delete: %d", st)
	}
	wantSecurity(t, srv, c.Email, app.SecurityTwoFactorEnabled, app.SecurityPasskeyAdded, app.SecurityPasskeyRemoved)
}
