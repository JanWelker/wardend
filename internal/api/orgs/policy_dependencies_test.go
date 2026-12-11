package orgs_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

func putPolicy(c *testutil.Client, o *org, typ string, enabled bool) (code int, msg string) {
	resp := c.Do("PUT", o.path("/policies/"+typ), map[string]any{"enabled": enabled, "data": map[string]any{}})
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	msg, _ = out["message"].(string)
	return resp.StatusCode, msg
}

// Policies that depend on Single organization: it must be on before they can
// be turned on and cannot be turned off while one of them is on.
func TestPolicyDependencies(t *testing.T) {
	deps := []struct{ typ, name string }{
		{"8", "Account recovery administration"},
		{"9", "Session timeout"},
		{"16", "Default URI match detection"},
		{"20", "Vault banner"},
		{"22", "Activate fill assist"},
	}
	for _, d := range deps {
		t.Run(d.typ, func(t *testing.T) {
			e := newEnv(t, withMail)
			owner := e.NewUser("owner@example.com")
			o := e.newOrg(owner)
			st, msg := putPolicy(owner, o, d.typ, true)
			if want := "Turn on the Single organization policy because it is required for the " + d.name + " policy."; st != 400 || msg != want {
				t.Fatalf("enable without single org: %d %q, want 400 %q", st, msg, want)
			}
			if st, _ := putPolicy(owner, o, "3", true); st != 200 {
				t.Fatalf("single org on: %d", st)
			}
			if st, msg := putPolicy(owner, o, d.typ, true); st != 200 {
				t.Fatalf("enable with single org: %d %q", st, msg)
			}
			st, msg = putPolicy(owner, o, "3", false)
			if want := "Turn off the " + d.name + " policy because it requires the Single organization policy."; st != 400 || msg != want {
				t.Fatalf("disable single org: %d %q, want 400 %q", st, msg, want)
			}
			// Saving the dependent policy again (new data) stays possible.
			if st, _ := putPolicy(owner, o, d.typ, true); st != 200 {
				t.Fatalf("resave dependent: %d", st)
			}
			if st, _ := putPolicy(owner, o, d.typ, false); st != 200 {
				t.Fatalf("dependent off: %d", st)
			}
			if st, _ := putPolicy(owner, o, "3", false); st != 200 {
				t.Fatalf("single org off after dependent: %d", st)
			}
		})
	}
}

func TestPolicyDependenciesSeveralDependents(t *testing.T) {
	e := newEnv(t, withMail)
	owner := e.NewUser("owner@example.com")
	o := e.newOrg(owner)
	for _, typ := range []string{"3", "8", "9"} {
		if st, _ := putPolicy(owner, o, typ, true); st != 200 {
			t.Fatalf("policy %s on: %d", typ, st)
		}
	}
	st, msg := putPolicy(owner, o, "3", false)
	if want := "Turn off all of the policies that require the Single organization policy."; st != 400 || msg != want {
		t.Fatalf("disable single org: %d %q, want 400 %q", st, msg, want)
	}
	// Policies without a dependency are not affected.
	if st, _ := putPolicy(owner, o, "0", true); st != 200 {
		t.Fatalf("two-step login policy: %d", st)
	}
}

// Installations that stored Account recovery without Single organization
// before the dependency was enforced keep working and can be repaired, but
// the recovery path no longer lets an admin into the member's other
// organizations.
func TestPolicyDependenciesLegacyStateAndRecovery(t *testing.T) {
	e := newEnv(t, withMail)
	ownerA := e.NewUser("owner-a@example.com")
	adminA := e.NewUser("admin-a@example.com")
	victim := e.NewUser("victim@example.com")
	a := e.newOrg(ownerA)
	victimID := e.add(ownerA, a, victim, model.MembershipUser, nil)
	e.add(ownerA, a, adminA, model.MembershipAdmin, nil)
	b := e.newOrg(victim) // the victim owns a second organization

	// The inconsistent state older versions allowed.
	err := e.Deps.Store.UpsertPolicy(context.Background(), &model.OrgPolicy{ID: crypto.NewUUID(), OrgID: a.ID,
		Type: 8, Enabled: true, Data: `{"autoEnrollEnabled":false}`, RevisionDate: e.Clock.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := putPolicy(ownerA, a, "8", true); st != 200 {
		t.Fatalf("editing the legacy policy: %d", st)
	}
	if st := status(victim, "PUT", a.path("/users/"+victim.UserID+"/reset-password-enrollment"),
		map[string]any{"resetPasswordKey": testutil.EncRSA, "masterPasswordHash": victim.PasswordHash()}); st != 200 {
		t.Fatalf("enrol: %d", st)
	}
	// Account recovery re-checks at reset time: the member also belongs to
	// organization B, so org A's admin gets neither the details nor the reset.
	if st := status(adminA, "GET", a.path("/users/"+victimID+"/reset-password-details"), nil); st != 400 {
		t.Errorf("reset details of a multi-organization member: %d", st)
	}
	if st := status(adminA, "PUT", a.path("/users/"+victimID+"/reset-password"),
		map[string]any{"newMasterPasswordHash": "attacker-hash", "key": "2.a|b|c"}); st != 400 {
		t.Errorf("reset of a multi-organization member: %d", st)
	}
	if m := e.membership(b, victim.Email); m.Type != model.MembershipOwner || m.Status != model.MembershipConfirmed {
		t.Errorf("membership in B changed: %+v", m)
	}
	// Repair: turn Single organization on, which is what upstream requires.
	if st, _ := putPolicy(ownerA, a, "3", true); st != 200 {
		t.Fatalf("single org on: %d", st)
	}
	if st, _ := putPolicy(ownerA, a, "3", false); st != 400 {
		t.Errorf("single org off while recovery is on: %d", st)
	}
}
