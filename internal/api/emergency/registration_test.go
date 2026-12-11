package emergency_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// inviteOnClosedServer starts a server with mail on and signups closed, and
// has alice invite victim@example.com (no account yet). It returns the
// emergency access id and the token of the invite mail.
func inviteOnClosedServer(t *testing.T, verify bool) (srv *testutil.Server, alice *testutil.Client, id, token string) {
	t.Helper()
	srv = testutil.NewServer(t, func(c *config.Config) {
		c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com"
	})
	alice = srv.NewUser("alice@example.com")
	srv.Config.SignupsAllowed = false
	srv.Config.SignupsVerify = verify
	if st := alice.PostJSON("/api/emergency-access/invite",
		map[string]any{"email": "victim@example.com", "type": "Takeover", "waitTimeDays": 7}, nil); st/100 != 2 {
		t.Fatalf("invite: %d", st)
	}
	m, ok := srv.Mailer.Last("EmergencyInvite", "victim@example.com")
	if !ok {
		t.Fatal("no invite mail")
	}
	return srv, alice, m.Args["emergencyID"].(string), m.Args["token"].(string)
}

// A pending emergency invitation opens a closed server only for whoever
// proves the address, like an organization invitation: nobody who merely
// knows the invited address can register it first.
func TestInviteDoesNotLetAnyoneRegisterTheAddress(t *testing.T) {
	srv, _, _, _ := inviteOnClosedServer(t, false)

	// Without a token (legacy clients) the address stays unproven.
	legacy := srv.NewClient("victim@example.com")
	body := legacy.RegisterBody("")
	delete(body, "emailVerificationToken")
	if st := legacy.PostJSON("/identity/accounts/register", body, nil); st != http.StatusBadRequest {
		t.Fatalf("legacy registration of an invited address: %d", st)
	}
	// With verification off, send-verification-email hands the token to
	// whoever asks; it proves nothing.
	attacker := srv.NewClient("victim@example.com")
	if st, _ := attacker.Register(); st != http.StatusBadRequest {
		t.Fatalf("registration with an unverified token: %d", st)
	}
	if st, _ := attacker.Login(); st == http.StatusOK {
		t.Fatal("the attacker logs in as the invited address")
	}
}

// What official clients send from an emergency invite link, the id and the
// token of the mail, still registers the invitee and links the grant.
func TestInviteLinkRegistersInvitee(t *testing.T) {
	srv, _, id, token := inviteOnClosedServer(t, false)
	victim := srv.NewClient("victim@example.com")
	body := victim.RegisterBody("")
	delete(body, "emailVerificationToken")
	body["acceptEmergencyAccessId"], body["acceptEmergencyAccessInviteToken"] = id, token
	if st := victim.PostJSON("/identity/accounts/register/finish", body, nil); st != http.StatusOK {
		t.Fatalf("registration from the invite link: %d", st)
	}
	victim.MustLogin()
	var l struct{ Data []struct{ Status int } }
	victim.MustGetJSON("/api/emergency-access/granted", &l)
	if len(l.Data) != 1 || l.Data[0].Status != 1 {
		t.Fatalf("granted: %+v", l)
	}

	// A token for another address does not carry over.
	other := srv.NewClient("other@example.com")
	body = other.RegisterBody("")
	delete(body, "emailVerificationToken")
	body["acceptEmergencyAccessId"], body["acceptEmergencyAccessInviteToken"] = id, token
	if st := other.PostJSON("/identity/accounts/register/finish", body, nil); st != http.StatusBadRequest {
		t.Fatalf("token of another address: %d", st)
	}
}

// The mailed verification flow proves the address as well.
func TestMailVerifiedRegistrationOfInvitee(t *testing.T) {
	srv, _, _, _ := inviteOnClosedServer(t, true)
	victim := srv.NewClient("victim@example.com")
	if st := victim.PostJSON("/identity/accounts/register/send-verification-email",
		map[string]any{"email": victim.Email}, nil); st != http.StatusNoContent {
		t.Fatalf("send-verification-email: %d", st)
	}
	m, ok := srv.Mailer.Last("RegisterVerifyEmail", "victim@example.com")
	if !ok {
		t.Fatal("no verification mail")
	}
	if st := victim.PostJSON("/identity/accounts/register/finish", victim.RegisterBody(m.Args["token"].(string)), nil); st != http.StatusOK {
		t.Fatalf("registration with the mailed token: %d", st)
	}
	victim.MustLogin()
}

// An invite link that was revoked no longer opens a closed server.
func TestRevokedInviteLinkDoesNotRegister(t *testing.T) {
	srv, alice, id, token := inviteOnClosedServer(t, false)
	if st := alice.PostJSON("/api/emergency-access/"+id+"/delete", nil, nil); st/100 != 2 {
		t.Fatalf("revoke: %d", st)
	}
	victim := srv.NewClient("victim@example.com")
	body := victim.RegisterBody("")
	delete(body, "emailVerificationToken")
	body["acceptEmergencyAccessId"], body["acceptEmergencyAccessInviteToken"] = id, token
	if st := victim.PostJSON("/identity/accounts/register/finish", body, nil); st != http.StatusBadRequest {
		t.Fatalf("revoked invite registered: %d", st)
	}
}
