package orgs_test

import (
	"errors"
	"testing"

	"github.com/JanWelker/wardend/internal/api/orgs"
	"github.com/JanWelker/wardend/internal/model"
)

// Members are revoked for a newly enabled two-step login policy only once
// the policy is saved: a save that fails revokes nobody and mails nobody.
func TestTwoFactorPolicySaveFailureRevokesNobody(t *testing.T) {
	e := newEnv(t, withMail)
	owner := e.NewUser("owner@example.com")
	without := e.NewUser("without@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, without, model.MembershipUser, nil)
	e.Mailer.Reset()

	orgs.SetBeforePolicySave(t, func() error { return errors.New("injected") })
	if st := status(owner, "PUT", o.path("/policies/0"), map[string]any{"enabled": true, "data": nil}); st/100 == 2 {
		t.Fatalf("policy saved despite the injected failure: %d", st)
	}
	if m := e.membership(o, without.Email); m.Status != model.MembershipConfirmed {
		t.Fatalf("member revoked for a policy that was not saved: status %d", m.Status)
	}
	if _, ok := e.Mailer.Last("TwoFactorRemovedFromOrg", without.Email); ok {
		t.Fatal("removal mail sent for a policy that was not saved")
	}

	orgs.SetBeforePolicySave(t, func() error { return nil })
	if st := status(owner, "PUT", o.path("/policies/0"), map[string]any{"enabled": true, "data": nil}); st != 200 {
		t.Fatalf("enable policy: %d", st)
	}
	if m := e.membership(o, without.Email); m.Status != model.MembershipRevoked {
		t.Fatalf("non-compliant member status %d", m.Status)
	}
	if _, ok := e.Mailer.Last("TwoFactorRemovedFromOrg", without.Email); !ok {
		t.Fatal("no removal mail after the policy was saved")
	}
}
