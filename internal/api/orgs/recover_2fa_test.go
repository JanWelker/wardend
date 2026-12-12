package orgs_test

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// recoveryEnv is an organization with account recovery on and a member u
// (enrolled) who has two-step login, a recovery code and a remember token.
type recoveryEnv struct {
	*env
	owner, admin, u, user2 *testutil.Client
	o                      *org
	uID, ownerID           string
}

func newRecoveryEnv(t *testing.T) *recoveryEnv {
	t.Helper()
	e := newEnv(t, withMail)
	r := &recoveryEnv{env: e}
	r.owner = e.NewUser("owner@example.com")
	r.admin = e.NewUser("admin@example.com")
	r.u = e.NewUser("u@example.com")
	r.user2 = e.NewUser("user2@example.com")
	r.o = e.newOrg(r.owner)
	r.uID = e.add(r.owner, r.o, r.u, model.MembershipUser, nil)
	e.add(r.owner, r.o, r.admin, model.MembershipAdmin, nil)
	e.add(r.owner, r.o, r.user2, model.MembershipUser, nil)
	r.ownerID = e.memberID(r.o, r.owner.Email)
	if st := status(r.owner, "PUT", r.o.path("/policies/3"), map[string]any{"enabled": true}); st != 200 {
		t.Fatalf("single org policy: %d", st)
	}
	if st := status(r.owner, "PUT", r.o.path("/policies/8"), map[string]any{"enabled": true, "data": map[string]any{"autoEnrollEnabled": false}}); st != 200 {
		t.Fatalf("policy: %d", st)
	}
	for _, c := range []*testutil.Client{r.u, r.owner} {
		if st := status(c, "PUT", r.o.path("/users/"+c.UserID+"/reset-password-enrollment"),
			map[string]any{"resetPasswordKey": testutil.EncRSA, "masterPasswordHash": c.PasswordHash()}); st != 200 {
			t.Fatalf("enrol: %d", st)
		}
	}
	return r
}

// give2FA gives the user a provider, a recovery code and a remember token.
func (r *recoveryEnv) give2FA(c *testutil.Client) {
	r.t.Helper()
	r.enable2FA(c.UserID)
	r.exec(`UPDATE users SET totp_recover='abc' WHERE uuid=?`, c.UserID)
	r.exec(`UPDATE devices SET twofactor_remember='tok' WHERE user_uuid=?`, c.UserID)
}

func (r *recoveryEnv) twoFactorState(c *testutil.Client) (providers int, recoveryCode string, remember int) {
	r.t.Helper()
	db := r.Deps.Store.DB()
	var rec *string
	if err := db.QueryRow(`SELECT COUNT(*) FROM twofactor WHERE user_uuid=?`, c.UserID).Scan(&providers); err != nil {
		r.t.Fatal(err)
	}
	if err := db.QueryRow(`SELECT totp_recover FROM users WHERE uuid=?`, c.UserID).Scan(&rec); err != nil {
		r.t.Fatal(err)
	}
	if rec != nil {
		recoveryCode = *rec
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM devices WHERE user_uuid=? AND twofactor_remember IS NOT NULL`, c.UserID).Scan(&remember); err != nil {
		r.t.Fatal(err)
	}
	return
}

func (r *recoveryEnv) eventTypes(c *testutil.Client) map[float64]bool {
	var evs map[string]any
	c.MustGetJSON(r.o.path("/events"+evRange), &evs)
	types := map[float64]bool{}
	for _, ev := range evs["data"].([]any) {
		types[ev.(map[string]any)["type"].(float64)] = true
	}
	return types
}

func TestAdminRecoverResetsTwoFactor(t *testing.T) {
	r := newRecoveryEnv(t)
	r.give2FA(r.u)
	u0, err := r.Deps.Store.GetUser(t.Context(), r.u.UserID)
	if err != nil {
		t.Fatal(err)
	}
	path := r.o.path("/users/" + r.uID + "/recover-account")

	// Nothing requested.
	if st := status(r.admin, "PUT", path, map[string]any{"resetMasterPassword": false, "resetTwoFactor": false}); st != http.StatusBadRequest {
		t.Errorf("no action: %d", st)
	}
	if p, _, _ := r.twoFactorState(r.u); p != 1 {
		t.Fatal("2FA removed without a request")
	}
	// Two-factor only: the password stays.
	if st := status(r.admin, "PUT", path, map[string]any{"resetMasterPassword": false, "resetTwoFactor": true}); st != http.StatusOK {
		t.Fatalf("reset 2FA: %d", st)
	}
	p, rec, rem := r.twoFactorState(r.u)
	if p != 0 || rec != "" || rem != 0 {
		t.Errorf("2FA left: providers=%d recover=%q remember=%d", p, rec, rem)
	}
	u1, err := r.Deps.Store.GetUser(t.Context(), r.u.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if u1.SecurityStamp == u0.SecurityStamp {
		t.Error("security stamp not rotated")
	}
	if !bytes.Equal(u1.PasswordHash, u0.PasswordHash) || u1.AKey != u0.AKey {
		t.Error("password or key changed by a 2FA-only reset")
	}
	mail, ok := r.Mailer.Last("AdminResetPassword", r.u.Email)
	if !ok || mail.Args["resetTwoFactor"] != true || mail.Args["resetMasterPassword"] != false {
		t.Errorf("mail: %v %v", ok, mail)
	}
	r.RequireLogoutPush(t, r.u.UserID, 0)
	if st := status(r.u, "GET", "/api/accounts/profile", nil); st != http.StatusUnauthorized {
		t.Errorf("old token after reset: %d", st)
	}
	types := r.eventTypes(r.owner)
	if !types[1519] || types[1508] {
		t.Errorf("events: %v", types)
	}
	// The member can log in with the unchanged password and without 2FA.
	r.u.MustLogin()

	// Both at once.
	r.give2FA(r.u)
	if st := status(r.owner, "PUT", path, map[string]any{"resetMasterPassword": true, "resetTwoFactor": true,
		"newMasterPasswordHash": "new-hash", "key": testutil.EncSym}); st != http.StatusOK {
		t.Fatalf("reset both: %d", st)
	}
	u2, _ := r.Deps.Store.GetUser(t.Context(), r.u.UserID)
	if bytes.Equal(u2.PasswordHash, u1.PasswordHash) || u2.AKey != testutil.EncSym {
		t.Error("password not reset")
	}
	if p, rec, _ := r.twoFactorState(r.u); p != 0 || rec != "" {
		t.Error("2FA left after combined reset")
	}
	if !r.eventTypes(r.owner)[1508] {
		t.Error("no password reset event")
	}
	if mail, _ := r.Mailer.Last("AdminResetPassword", r.u.Email); mail.Args["resetMasterPassword"] != true || mail.Args["resetTwoFactor"] != true {
		t.Errorf("mail: %v", mail)
	}

	// Legacy clients send only the password: 2FA is kept.
	r.give2FA(r.u)
	if st := status(r.owner, "PUT", path, map[string]any{"newMasterPasswordHash": "h2", "key": testutil.EncSym}); st != http.StatusOK {
		t.Fatalf("legacy reset: %d", st)
	}
	if p, _, _ := r.twoFactorState(r.u); p != 1 {
		t.Error("legacy password reset removed 2FA")
	}
	// A password reset without the payload is still rejected.
	if st := status(r.owner, "PUT", path, map[string]any{"resetMasterPassword": true}); st != http.StatusUnprocessableEntity {
		t.Errorf("reset without password: %d", st)
	}
}

func TestAdminRecoverTwoFactorAuthorization(t *testing.T) {
	r := newRecoveryEnv(t)
	r.give2FA(r.owner)
	r.give2FA(r.u)
	body := map[string]any{"resetMasterPassword": false, "resetTwoFactor": true}

	// An admin cannot touch an owner; a plain user cannot touch anyone.
	if st := status(r.admin, "PUT", r.o.path("/users/"+r.ownerID+"/recover-account"), body); st != http.StatusBadRequest {
		t.Errorf("admin on owner: %d", st)
	}
	if st := status(r.user2, "PUT", r.o.path("/users/"+r.uID+"/recover-account"), body); st != http.StatusForbidden {
		t.Errorf("user on user: %d", st)
	}
	if p, _, _ := r.twoFactorState(r.owner); p != 1 {
		t.Error("owner's 2FA removed")
	}
	if p, _, _ := r.twoFactorState(r.u); p != 1 {
		t.Error("member's 2FA removed by a plain user")
	}

	// Cross-org: another organization's owner (account recovery on there too)
	// can neither use this organization's path nor reach the member through
	// its own.
	owner2 := r.NewUser("owner2@example.com")
	o2 := r.newOrg(owner2)
	if st := status(owner2, "PUT", r.o.path("/users/"+r.uID+"/recover-account"), body); st != http.StatusNotFound {
		t.Errorf("foreign org path: %d", st)
	}
	if st := status(owner2, "PUT", o2.path("/users/"+r.uID+"/recover-account"), body); st != http.StatusNotFound && st != http.StatusBadRequest {
		t.Errorf("foreign member id: %d", st)
	}
	if p, _, _ := r.twoFactorState(r.u); p != 1 {
		t.Error("member's 2FA removed across organizations")
	}

	// Without the account recovery policy nothing is possible.
	if st := status(r.owner, "PUT", r.o.path("/policies/8"), map[string]any{"enabled": false}); st != 200 {
		t.Fatalf("disable policy: %d", st)
	}
	if st := status(r.owner, "PUT", r.o.path("/users/"+r.uID+"/recover-account"), body); st != http.StatusBadRequest {
		t.Errorf("without policy: %d", st)
	}
	if p, _, _ := r.twoFactorState(r.u); p != 1 {
		t.Error("2FA removed without the policy")
	}
}

// A 2FA reset leaves the member without a second factor, so organizations
// requiring two-step login revoke them, as after disabling the last provider.
func TestAdminRecoverTwoFactorEnforcesPolicy(t *testing.T) {
	r := newRecoveryEnv(t)
	r.give2FA(r.u)
	if st := status(r.owner, "PUT", r.o.path("/policies/0"), map[string]any{"enabled": true}); st != 200 {
		t.Fatalf("2FA policy: %d", st)
	}
	if st := status(r.owner, "PUT", r.o.path("/users/"+r.uID+"/recover-account"),
		map[string]any{"resetMasterPassword": false, "resetTwoFactor": true}); st != http.StatusOK {
		t.Fatalf("reset: %d", st)
	}
	if m := r.membership(r.o, r.u.Email); m.Status != model.MembershipRevoked {
		t.Errorf("member status = %d, want revoked", m.Status)
	}
}
