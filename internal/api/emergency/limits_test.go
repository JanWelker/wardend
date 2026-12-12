package emergency_test

import (
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// Until the invitation is accepted the grantor sees only the address they
// typed, not whether an account exists for it nor its name or avatar colour.
func TestInvitedGranteeDetailsOnlyEmail(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	srv.NewUser("dave@example.com")
	id := invited(t, srv, alice, "dave@example.com", 0, 2)
	var got map[string]any
	alice.MustGetJSON("/api/emergency-access/"+id, &got)
	if got["email"] != "dave@example.com" || got["name"] != nil || got["avatarColor"] != nil || got["granteeId"] != nil {
		t.Fatalf("invited details leak account data: %v", got)
	}
	var list struct{ Data []map[string]any }
	alice.MustGetJSON("/api/emergency-access/trusted", &list)
	if len(list.Data) != 1 || list.Data[0]["name"] != nil {
		t.Fatalf("trusted list leaks account data: %v", list.Data)
	}
}

// Once accepted the grantee's account details are shown.
func TestAcceptedGranteeDetails(t *testing.T) {
	f := newFixture(t, 0)
	f.acceptAndConfirm()
	var got map[string]any
	f.alice.MustGetJSON("/api/emergency-access/"+f.id, &got)
	if got["email"] != "bob@example.com" || got["granteeId"] != f.bob.UserID || got["name"] == nil {
		t.Fatalf("accepted details: %v", got)
	}
}

// Invite and reinvite share a per-user hourly budget
// (WARDEND_INVITE_RATE_LIMIT_PER_HOUR).
func TestEmergencyInviteRateLimit(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) {
		c.InvitationsAllowed = true
		c.Lookup = config.MapLookup(map[string]string{"WARDEND_INVITE_RATE_LIMIT_PER_HOUR": "2"})
	})
	alice := srv.NewUser("alice@example.com")
	invite := func(email string) int {
		return alice.PostJSON("/api/emergency-access/invite", map[string]any{"email": email, "type": 0, "waitTimeDays": 2}, nil)
	}
	if st := invite("x@example.com"); st != http.StatusOK && st != http.StatusNoContent {
		t.Fatalf("invite: %d", st)
	}
	var list struct{ Data []struct{ ID string } }
	alice.MustGetJSON("/api/emergency-access/trusted", &list)
	id := list.Data[0].ID
	if st := alice.PostJSON("/api/emergency-access/"+id+"/reinvite", nil, nil); st != http.StatusOK && st != http.StatusNoContent {
		t.Fatalf("reinvite within budget: %d", st)
	}
	if st := alice.PostJSON("/api/emergency-access/"+id+"/reinvite", nil, nil); st != http.StatusTooManyRequests {
		t.Fatalf("reinvite over budget: %d, want 429", st)
	}
	if st := invite("y@example.com"); st != http.StatusTooManyRequests {
		t.Fatalf("invite over budget: %d, want 429", st)
	}
	// Other users are not affected.
	bob := srv.NewUser("bob@example.com")
	if st := bob.PostJSON("/api/emergency-access/invite", map[string]any{"email": "z@example.com", "type": 0, "waitTimeDays": 2}, nil); st != http.StatusOK && st != http.StatusNoContent {
		t.Fatalf("other user's invite: %d", st)
	}
	srv.Clock.Advance(time.Hour)
	alice.MustLogin()
	if st := invite("y@example.com"); st != http.StatusOK && st != http.StatusNoContent {
		t.Fatalf("invite after an hour: %d", st)
	}
}

// With mail enabled the invitation link travels by mail only: the grantor
// gets 400 from the invite-link route and the token is in no answer.
func TestInviteLinkOnlyByMailWhenMailEnabled(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com" })
	alice := srv.NewUser("alice@example.com")
	resp := alice.Do("POST", "/api/emergency-access/invite", map[string]any{"email": "dave@example.com", "type": 0, "waitTimeDays": 2})
	answer, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("invite: %d", resp.StatusCode)
	}
	m, ok := srv.Mailer.Last("EmergencyInvite", "dave@example.com")
	if !ok {
		t.Fatal("no invite mail")
	}
	id, token := m.Args["emergencyID"].(string), m.Args["token"].(string)
	answers := [][]byte{answer}
	for _, path := range []string{"/api/emergency-access/" + id + "/invite-link", "/api/emergency-access/" + id, "/api/emergency-access/trusted"} {
		resp := alice.Do("GET", path, nil)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.HasSuffix(path, "/invite-link") && resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invite link with mail enabled: %d", resp.StatusCode)
		}
		answers = append(answers, b)
	}
	for _, b := range answers {
		if strings.Contains(string(b), token) {
			t.Fatalf("an answer to the grantor carries the invitation token: %s", b)
		}
	}
}
