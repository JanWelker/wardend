package orgs_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
)

// The account recovery policy's automatic enrolment only exists on instances
// with mail (enrolment itself is refused without it, as in vaultwarden), so
// the no-mail joins are not held to it. A joining path that outlives a
// mail-less period still must not skip it: an invitation taken without mail
// is accepted at registration, and that must wait for the interactive accept
// (which asks for the recovery key) once mail and the policy are on.
func TestRegistrationDoesNotSkipAutoEnrolment(t *testing.T) {
	cases := []struct {
		name       string
		mailOnLate bool
		autoEnroll bool
		want       int
	}{
		{"no mail, policy on: inert, accepted at registration", false, true, model.MembershipAccepted},
		{"mail turned on later, policy off: accepted", true, false, model.MembershipAccepted},
		{"mail turned on later, auto-enrol on: stays invited for the accept flow", true, true, model.MembershipInvited},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t) // mail disabled
			owner := e.NewUser("owner@example.com")
			o := e.newOrg(owner)
			if st := status(owner, "PUT", o.path("/policies/3"), map[string]any{"enabled": true}); st != http.StatusOK {
				t.Fatalf("single organization policy: %d", st)
			}
			if st := status(owner, "PUT", o.path("/policies/8"), map[string]any{"enabled": true,
				"data": map[string]any{"autoEnrollEnabled": tc.autoEnroll}}); st != http.StatusOK {
				t.Fatalf("account recovery policy: %d", st)
			}
			const email = "newbie@example.com"
			if st := status(owner, "POST", o.path("/users/invite"), map[string]any{"emails": []string{email}, "type": 2}); st != http.StatusOK {
				t.Fatalf("invite: %d", st)
			}
			if tc.mailOnLate {
				e.Config.SMTP.Host, e.Config.SMTP.From = "smtp.invalid", "w@example.com"
			}
			e.NewUser(email)
			if m := e.membership(o, email); m.Status != tc.want {
				t.Errorf("status after registration = %d, want %d", m.Status, tc.want)
			}
		})
	}
}
