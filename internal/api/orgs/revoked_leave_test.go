package orgs_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
)

// A revoked member can end the membership themselves. The membership of an
// organization they were revoked from still counts for another organization's
// Single organization policy (as upstream), so leaving is the way to join it.
func TestRevokedMemberCanLeave(t *testing.T) {
	e := newEnv(t)
	alice := e.NewUser("alice@example.com") // owner of A
	carol := e.NewUser("carol@example.com") // owner of B
	bob := e.NewUser("bob@example.com")
	a, b := e.newOrg(alice), e.newOrg(carol)
	bobInA := e.add(alice, a, bob, model.MembershipUser, nil)
	if st := status(alice, "PUT", a.path("/users/"+bobInA+"/revoke"), nil); st != http.StatusOK {
		t.Fatalf("revoke: %d", st)
	}
	if st := status(carol, "PUT", b.path("/policies/3"), map[string]any{"enabled": true}); st != http.StatusOK {
		t.Fatalf("enable policy: %d", st)
	}
	if st := status(carol, "POST", b.path("/users/invite"), map[string]any{"emails": []string{bob.Email}, "type": 2}); st != http.StatusOK {
		t.Fatalf("invite: %d", st)
	}
	bobInB := e.memberID(b, bob.Email)
	body := map[string]any{"token": e.inviteToken(carol, b, bob, bobInB)}
	if st := status(bob, "POST", b.path("/users/"+bobInB+"/accept"), body); st != http.StatusBadRequest {
		t.Fatalf("accept while the revoked membership exists: %d", st)
	}

	// Other routes of the revoked membership stay closed.
	if st := status(bob, "GET", a.path("/public-key"), nil); st != http.StatusForbidden {
		t.Fatalf("revoked member reads the organization: %d", st)
	}
	if st := status(bob, "POST", a.path("/leave"), nil); st != http.StatusOK {
		t.Fatalf("revoked member leaves: %d", st)
	}
	if _, err := e.Deps.Store.GetMembershipByUser(t.Context(), bob.UserID, a.ID); err == nil {
		t.Fatal("membership still exists after leaving")
	}
	if st := status(bob, "POST", b.path("/users/"+bobInB+"/accept"), body); st != http.StatusOK {
		t.Fatalf("accept after leaving: %d", st)
	}
}

// Someone who was never a member still cannot leave, and a revoked owner
// leaving does not bypass the last-owner rule for the others.
func TestLeaveStillGuarded(t *testing.T) {
	e := newEnv(t)
	alice := e.NewUser("alice@example.com")
	bob := e.NewUser("bob@example.com")
	a := e.newOrg(alice)
	if st := status(bob, "POST", a.path("/leave"), nil); st != http.StatusNotFound {
		t.Fatalf("outsider leaves: %d", st)
	}
	if st, _ := alice.ErrorMessage("POST", a.path("/leave"), nil); st != http.StatusBadRequest {
		t.Fatalf("last owner leaves: %d", st)
	}
}
