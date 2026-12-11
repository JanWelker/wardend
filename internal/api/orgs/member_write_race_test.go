package orgs_test

import (
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/JanWelker/wardend/internal/api/orgs"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// interleave runs request in a goroutine, holds it at the hook point just
// before it writes membership memberID, runs between, then lets it finish
// and returns its status. Deterministic: no timing involved.
func interleave(t *testing.T, point, memberID string, request func() int, between func()) int {
	t.Helper()
	reached, proceed := make(chan struct{}), make(chan struct{})
	var fired atomic.Bool
	orgs.SetBeforeMemberWrite(t, func(p, id string) {
		if p != point || id != memberID || !fired.CompareAndSwap(false, true) {
			return
		}
		close(reached)
		<-proceed
	})
	res := make(chan int, 1)
	go func() { res <- request() }()
	select {
	case <-reached:
	case st := <-res:
		t.Fatalf("request answered %d without reaching %q", st, point)
	}
	func() {
		defer close(proceed)
		between()
	}()
	return <-res
}

// A member's own recovery enrolment that is still in its password check when
// an Owner revokes them must not write the old status back.
func TestEnrollmentDoesNotUndoRevoke(t *testing.T) {
	e := newEnv(t, withMail)
	owner, adm := e.NewUser("owner@example.com"), e.NewUser("admin@example.com")
	o := e.newOrg(owner)
	aid := e.add(owner, o, adm, model.MembershipAdmin, nil)
	if st := status(owner, "PUT", o.path("/policies/3"), map[string]any{"enabled": true}); st != http.StatusOK {
		t.Fatalf("enable single org policy: %d", st)
	}
	if st := status(owner, "PUT", o.path("/policies/8"), map[string]any{"enabled": true,
		"data": map[string]any{"autoEnrollEnabled": false}}); st != http.StatusOK {
		t.Fatalf("enable reset policy: %d", st)
	}
	enroll := map[string]any{"resetPasswordKey": testutil.EncRSA, "masterPasswordHash": adm.PasswordHash()}
	st := interleave(t, "reset-password-enrollment", aid,
		func() int {
			return status(adm, "PUT", o.path("/users/"+adm.UserID+"/reset-password-enrollment"), enroll)
		},
		func() {
			if st := status(owner, "PUT", o.path("/users/"+aid+"/revoke"), nil); st != http.StatusOK {
				t.Errorf("revoke: %d", st)
			}
		})
	if st != http.StatusConflict {
		t.Errorf("enrolment after revoke = %d, want 409", st)
	}
	m := e.membership(o, adm.Email)
	if m.Status != model.MembershipRevoked || m.Type != model.MembershipAdmin {
		t.Errorf("member status %d type %d, want revoked admin", m.Status, m.Type)
	}
	if m.ResetPasswordKey != nil {
		t.Errorf("recovery key stored for a revoked member")
	}

	// Without interference the enrolment still works.
	if st := status(owner, "PUT", o.path("/users/"+aid+"/restore"), nil); st != http.StatusOK {
		t.Fatalf("restore: %d", st)
	}
	if st := status(adm, "PUT", o.path("/users/"+adm.UserID+"/reset-password-enrollment"), enroll); st != http.StatusOK {
		t.Fatalf("enrolment: %d", st)
	}
	if m := e.membership(o, adm.Email); m.ResetPasswordKey == nil || *m.ResetPasswordKey != testutil.EncRSA ||
		m.Status != model.MembershipConfirmed {
		t.Errorf("after enrolment: status %d key %v", m.Status, m.ResetPasswordKey)
	}
}

// An Admin editing their own membership while an Owner demotes them must not
// restore the Admin role; nor may the edit undo a revoke.
func TestSelfEditDoesNotUndoDemotionOrRevoke(t *testing.T) {
	e := newEnv(t)
	owner, adm := e.NewUser("owner@example.com"), e.NewUser("admin@example.com")
	o := e.newOrg(owner)
	aid := e.add(owner, o, adm, model.MembershipAdmin, nil)
	edit := func(typ int) map[string]any {
		return map[string]any{"type": typ, "collections": []any{}, "groups": []any{}}
	}

	st := interleave(t, "edit", aid,
		func() int { return status(adm, "PUT", o.path("/users/"+aid), edit(model.MembershipAdmin)) },
		func() {
			if st := status(owner, "PUT", o.path("/users/"+aid), edit(model.MembershipUser)); st != http.StatusOK {
				t.Errorf("demote: %d", st)
			}
		})
	if st != http.StatusConflict {
		t.Errorf("self-edit after demotion = %d, want 409", st)
	}
	if m := e.membership(o, adm.Email); m.Type != model.MembershipUser {
		t.Errorf("type = %d, want User", m.Type)
	}

	bob := e.NewUser("bob@example.com")
	bid := e.add(owner, o, bob, model.MembershipUser, nil)
	st = interleave(t, "edit", bid,
		func() int { return status(owner, "PUT", o.path("/users/"+bid), edit(model.MembershipManager)) },
		func() {
			// A second owner request revoking bob while the edit is held.
			if st := status(owner, "PUT", o.path("/users/"+bid+"/revoke"), nil); st != http.StatusOK {
				t.Errorf("revoke: %d", st)
			}
		})
	if st != http.StatusConflict {
		t.Errorf("edit after revoke = %d, want 409", st)
	}
	if m := e.membership(o, bob.Email); m.Status != model.MembershipRevoked || m.Type != model.MembershipUser {
		t.Errorf("bob: status %d type %d, want revoked User", m.Status, m.Type)
	}
}

// Accept and confirm move a membership forward only from the status they
// checked: a revoke in between stays.
func TestAcceptAndConfirmDoNotUndoRevoke(t *testing.T) {
	t.Run("accept", func(t *testing.T) {
		e := newEnv(t, withMail)
		owner, bob := e.NewUser("owner@example.com"), e.NewUser("bob@example.com")
		o := e.newOrg(owner)
		if st, msg := owner.ErrorMessage("POST", o.path("/users/invite"), map[string]any{"emails": []string{bob.Email},
			"type": model.MembershipUser, "collections": []any{}, "groups": []any{}}); st != http.StatusOK {
			t.Fatalf("invite: %d %s", st, msg)
		}
		id := e.memberID(o, bob.Email)
		mail, ok := e.Mailer.Last("OrgInvite", bob.Email)
		if !ok {
			t.Fatal("no invite mail")
		}
		st := interleave(t, "accept", id,
			func() int {
				return status(bob, "POST", o.path("/users/"+id+"/accept"), map[string]any{"token": mail.Args["token"]})
			},
			func() {
				if st := status(owner, "PUT", o.path("/users/"+id+"/revoke"), nil); st != http.StatusOK {
					t.Errorf("revoke: %d", st)
				}
			})
		if st != http.StatusConflict {
			t.Errorf("accept after revoke = %d, want 409", st)
		}
		if m := e.membership(o, bob.Email); m.Status != model.MembershipRevoked {
			t.Errorf("status = %d, want revoked", m.Status)
		}
	})
	t.Run("confirm", func(t *testing.T) {
		e := newEnv(t)
		owner, bob := e.NewUser("owner@example.com"), e.NewUser("bob@example.com")
		o := e.newOrg(owner)
		// Mail disabled: an existing account is accepted at once.
		if st, msg := owner.ErrorMessage("POST", o.path("/users/invite"), map[string]any{"emails": []string{bob.Email},
			"type": model.MembershipUser, "collections": []any{}, "groups": []any{}}); st != http.StatusOK {
			t.Fatalf("invite: %d %s", st, msg)
		}
		id := e.memberID(o, bob.Email)
		st := interleave(t, "confirm", id,
			func() int {
				return status(owner, "POST", o.path("/users/"+id+"/confirm"), map[string]any{"key": o.Key.EncryptString("k")})
			},
			func() {
				if st := status(owner, "PUT", o.path("/users/"+id+"/revoke"), nil); st != http.StatusOK {
					t.Errorf("revoke: %d", st)
				}
			})
		if st != http.StatusConflict {
			t.Errorf("confirm after revoke = %d, want 409", st)
		}
		if m := e.membership(o, bob.Email); m.Status != model.MembershipRevoked || m.AKey != "" {
			t.Errorf("status %d key %q, want revoked without key", m.Status, m.AKey)
		}
	})
}
