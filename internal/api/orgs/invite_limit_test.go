package orgs_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
)

// Invitations send mail to any address: one user gets a limited budget per
// hour across invite and reinvite (WARDEND_INVITE_RATE_LIMIT_PER_HOUR).
func TestInviteRateLimitPerUser(t *testing.T) {
	e := newEnv(t, withMail, func(c *config.Config) {
		c.InvitationsAllowed = true
		c.Lookup = config.MapLookup(map[string]string{"WARDEND_INVITE_RATE_LIMIT_PER_HOUR": "3"})
	})
	alice := e.NewUser("alice@example.com")
	o := e.newOrg(alice)
	invite := func(emails ...string) int {
		return status(alice, "POST", o.path("/users/invite"), map[string]any{
			"emails": emails, "type": 2, "collections": []any{}, "groups": []any{}})
	}
	if st := invite("a@example.com", "b@example.com"); st != http.StatusOK {
		t.Fatalf("invite: %d", st)
	}
	id := e.memberID(o, "a@example.com")
	if st := status(alice, "POST", o.path("/users/"+id+"/reinvite"), nil); st != http.StatusOK {
		t.Fatalf("reinvite within budget: %d", st)
	}
	if st := status(alice, "POST", o.path("/users/"+id+"/reinvite"), nil); st != http.StatusTooManyRequests {
		t.Fatalf("reinvite over budget: %d, want 429", st)
	}
	if st := invite("c@example.com"); st != http.StatusTooManyRequests {
		t.Fatalf("invite over budget: %d, want 429", st)
	}
	// Another user has a budget of their own.
	bob := e.NewUser("bob@example.com")
	ob := e.newOrg(bob)
	if st := status(bob, "POST", ob.path("/users/invite"), map[string]any{
		"emails": []string{"d@example.com"}, "type": 2, "collections": []any{}, "groups": []any{}}); st != http.StatusOK {
		t.Fatalf("other user's invite: %d", st)
	}
	// The budget refills over time.
	e.Clock.Advance(time.Hour)
	alice.MustLogin()
	if st := invite("c@example.com"); st != http.StatusOK {
		t.Fatalf("invite after an hour: %d", st)
	}
}
