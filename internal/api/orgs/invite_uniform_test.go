package orgs_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/model"
)

// With invitations of new addresses off, inviting an address without an
// account answers like inviting one with an account (status, body, member
// list, reinvite), sends no mail to it and does not let it register.
func TestInviteAnswerSameWithoutAccountWhenInvitationsOff(t *testing.T) {
	for _, tc := range []struct {
		name string
		mail bool
	}{{"without mail", false}, {"with mail", true}} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []func(*config.Config){func(c *config.Config) {
				c.InvitationsAllowed = false
				c.SignupsAllowed = false
			}}
			if tc.mail {
				opts = append(opts, withMail)
			}
			e := newEnv(t, opts...)
			e.Config.SignupsAllowed = true
			owner := e.NewUser("owner@example.com")
			bob := e.NewUser("bob@other.example")
			e.Config.SignupsAllowed = false
			// The domain rule is a registration rule: it must not answer
			// for an address that has no account either.
			e.Config.SignupsDomainsAllowed = []string{"example.com"}
			o := e.newOrg(owner)

			for _, email := range []string{bob.Email, "nobody@other.example"} {
				st, msg := owner.ErrorMessage("POST", o.path("/users/invite"), inviteBody(email, 2))
				if st != http.StatusOK || msg != "" {
					t.Fatalf("invite %s: %d %q", email, st, msg)
				}
				if m := e.membership(o, email); m.Status != model.MembershipInvited {
					t.Fatalf("%s: status %d", email, m.Status)
				}
				if st := status(owner, "POST", o.path("/users/"+e.memberID(o, email)+"/reinvite"), nil); st != http.StatusOK {
					t.Fatalf("reinvite %s: %d", email, st)
				}
			}
			var l struct {
				Data []map[string]any
			}
			owner.MustGetJSON(o.path("/users"), &l)
			shape := map[string]map[string]any{}
			for _, m := range l.Data {
				shape[m["email"].(string)] = m
			}
			for _, k := range []string{"userId", "name", "avatarColor", "status", "twoFactorEnabled", "hasMasterPassword"} {
				if a, b := shape[bob.Email][k], shape["nobody@other.example"][k]; a != b {
					t.Errorf("member field %s differs: %v and %v", k, a, b)
				}
			}
			if tc.mail {
				if _, ok := e.Mailer.Last("OrgInvite", bob.Email); !ok {
					t.Error("no invite mail to the account")
				}
				if _, ok := e.Mailer.Last("OrgInvite", "nobody@other.example"); ok {
					t.Error("invite mail to an address that may not register")
				}
				return
			}
			// The handed-over link does not open the closed server.
			nu := e.NewClient("nobody@other.example")
			id := e.memberID(o, nu.Email)
			body := nu.RegisterBody("")
			delete(body, "emailVerificationToken")
			body["orgInviteToken"], body["organizationUserId"] = e.inviteToken(owner, o, nu, id), id
			if st := status(nu, "POST", "/identity/accounts/register/finish", body); st != http.StatusBadRequest {
				t.Fatalf("register with the invitation: %d", st)
			}
		})
	}
}
