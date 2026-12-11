package orgs_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
)

// A plain member of an organization with the single organization
// policy must not join another organization, whatever role the other
// organization offers: the exemption of Owners and Admins covers only the
// policies of the organization they join. The join is the accept; the
// invite itself stays possible and reveals nothing.
func TestSingleOrgOfOtherOrgAppliesToAdminInvite(t *testing.T) {
	for _, typ := range []int{model.MembershipUser, model.MembershipAdmin, model.MembershipOwner} {
		e := newEnv(t)
		owner := e.NewUser("owner@example.com")
		other := e.NewUser("other@example.com")
		v := e.NewUser("v@example.com")
		o, o2 := e.newOrg(owner), e.newOrg(other)
		if st := status(owner, "PUT", o.path("/policies/3"), map[string]any{"enabled": true}); st != 200 {
			t.Fatalf("enable: %d", st)
		}
		e.add(owner, o, v, model.MembershipUser, nil)

		if st := status(other, "POST", o2.path("/users/invite"), map[string]any{"emails": []string{v.Email}, "type": typ}); st != 200 {
			t.Fatalf("type %d: invite: %d", typ, st)
		}
		id := e.memberID(o2, v.Email)
		if st := status(v, "POST", o2.path("/users/"+id+"/accept"), map[string]any{"token": e.inviteToken(other, o2, v, id)}); st != http.StatusBadRequest {
			t.Errorf("type %d: user under org A's single-org policy accepted org B's invitation: %d", typ, st)
		}
	}
}

// The policy of org A does not bind a user who is Admin there, so such a user
// may still join org B.
func TestSingleOrgOfOtherOrgExemptsAdmins(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	other := e.NewUser("other@example.com")
	v := e.NewUser("v@example.com")
	o, o2 := e.newOrg(owner), e.newOrg(other)
	if st := status(owner, "PUT", o.path("/policies/3"), map[string]any{"enabled": true}); st != 200 {
		t.Fatalf("enable: %d", st)
	}
	e.add(owner, o, v, model.MembershipAdmin, nil)
	e.add(other, o2, v, model.MembershipUser, nil)
}
