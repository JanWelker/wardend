package orgs_test

import (
	"testing"

	"github.com/JanWelker/wardend/internal/model"
)

// A plain member of an organization with the single organization
// policy must not join another organization, whatever role the other
// organization offers: the exemption of Owners and Admins covers only the
// policies of the organization they join.
func TestSingleOrgOfOtherOrgAppliesToAdminInvite(t *testing.T) {
	for _, typ := range []int{model.MembershipAdmin, model.MembershipOwner} {
		e := newEnv(t)
		owner := e.NewUser("owner@example.com")
		other := e.NewUser("other@example.com")
		v := e.NewUser("v@example.com")
		o, o2 := e.newOrg(owner), e.newOrg(other)
		if st := status(owner, "PUT", o.path("/policies/3"), map[string]any{"enabled": true}); st != 200 {
			t.Fatalf("enable: %d", st)
		}
		e.add(owner, o, v, model.MembershipUser, nil)

		// Control: as a plain User the invite is refused (existing behaviour).
		if st := status(other, "POST", o2.path("/users/invite"), map[string]any{"emails": []string{v.Email}, "type": model.MembershipUser}); st != 400 {
			t.Fatalf("control: plain user joined: %d", st)
		}
		// Same user, offered Admin/Owner in the other organization.
		st := status(other, "POST", o2.path("/users/invite"), map[string]any{"emails": []string{v.Email}, "type": typ})
		if st == 200 {
			id := e.memberID(o2, v.Email)
			e.confirm(other, o2, v, id)
			m := e.membership(o2, v.Email)
			t.Errorf("type %d: user under org A's single-org policy joined org B (status %d) while still confirmed in A (status %d)",
				typ, m.Status, e.membership(o, v.Email).Status)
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
	if st := status(other, "POST", o2.path("/users/invite"), map[string]any{"emails": []string{v.Email}, "type": model.MembershipUser}); st != 200 {
		t.Fatalf("admin of the policy org refused elsewhere: %d", st)
	}
}
