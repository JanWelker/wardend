package orgs_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// accepted invites u and lets them accept, without confirming.
func (e *env) accepted(owner *testutil.Client, o *org, u *testutil.Client, typ int) string {
	e.t.Helper()
	body := map[string]any{"emails": []string{u.Email}, "type": typ, "collections": []any{}, "groups": []any{}}
	if st, msg := owner.ErrorMessage("POST", o.path("/users/invite"), body); st != http.StatusOK {
		e.t.Fatalf("invite %s: %d %s", u.Email, st, msg)
	}
	id := e.memberID(o, u.Email)
	e.accept(owner, o, u, id, nil)
	return id
}

func (e *env) confirmBody(o *org, u *testutil.Client) map[string]any {
	e.t.Helper()
	key, err := testutil.RSAEncrypt(u.PublicKey, o.Key.Bytes())
	if err != nil {
		e.t.Fatal(err)
	}
	return map[string]any{"key": key}
}

// myItems returns the My Items collection of the user in the organization.
func (e *env) myItems(o *org, userID string) *model.Collection {
	e.t.Helper()
	cs, err := e.Deps.Store.ListOrgCollections(context.Background(), o.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	var found *model.Collection
	for _, c := range cs {
		if c.DefaultUserID != nil && *c.DefaultUserID == userID {
			if found != nil {
				e.t.Fatalf("two My Items collections for %s", userID)
			}
			found = c
		}
	}
	return found
}

func (e *env) dataOwnership(owner *testutil.Client, o *org, enabled bool, name string) {
	e.t.Helper()
	body := map[string]any{"policy": map[string]any{"enabled": enabled}}
	if name != "" {
		body["metadata"] = map[string]any{"defaultUserCollectionName": name}
	}
	if st := status(owner, "PUT", o.path("/policies/5"), body); st != http.StatusOK {
		e.t.Fatalf("policy 5: %d", st)
	}
}

func syncCollectionIDs(t *testing.T, c *testutil.Client) map[string]bool {
	t.Helper()
	var out struct {
		Collections []struct {
			ID string `json:"id"`
		} `json:"collections"`
	}
	if st := c.GetJSON("/api/sync", &out); st != http.StatusOK {
		t.Fatalf("sync: %d", st)
	}
	ids := map[string]bool{}
	for _, c := range out.Collections {
		ids[c.ID] = true
	}
	return ids
}

// Turning the data ownership policy on gives every confirmed member below
// Admin their My Items collection, once, and nobody else's.
func TestDataOwnershipPolicyCreatesMyItems(t *testing.T) {
	e := newEnv(t)
	owner, admin := e.NewUser("owner@example.com"), e.NewUser("admin@example.com")
	alice, bob := e.NewUser("alice@example.com"), e.NewUser("bob@example.com")
	carol := e.NewUser("carol@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, admin, model.MembershipAdmin, nil)
	e.add(owner, o, alice, model.MembershipUser, nil)
	e.add(owner, o, bob, model.MembershipUser, nil)
	e.accepted(owner, o, carol, model.MembershipUser)

	name := o.Key.EncryptString("My Items")
	e.dataOwnership(owner, o, true, name)
	for _, c := range []*testutil.Client{alice, bob} {
		col := e.myItems(o, c.UserID)
		if col == nil || col.Name != name {
			t.Fatalf("%s has no My Items collection: %+v", c.Email, col)
		}
	}
	for _, c := range []*testutil.Client{owner, admin, carol} {
		if col := e.myItems(o, c.UserID); col != nil {
			t.Fatalf("%s got a My Items collection", c.Email)
		}
	}

	// Each member sees their own, never another member's.
	aliceCol, bobCol := e.myItems(o, alice.UserID), e.myItems(o, bob.UserID)
	ids := syncCollectionIDs(t, alice)
	if !ids[aliceCol.ID] || ids[bobCol.ID] {
		t.Fatalf("alice's sync: own %v, bob's %v", ids[aliceCol.ID], ids[bobCol.ID])
	}
	if ids := syncCollectionIDs(t, bob); !ids[bobCol.ID] || ids[aliceCol.ID] {
		t.Fatalf("bob's sync lists alice's My Items or lacks his own")
	}
	if st := bob.GetJSON(o.path("/collections/"+aliceCol.ID), nil); st == http.StatusOK {
		t.Fatalf("bob read alice's My Items collection: %d", st)
	}

	// Turning it off and on again, or saving it again, adds none.
	e.dataOwnership(owner, o, false, name)
	e.dataOwnership(owner, o, true, name)
	e.dataOwnership(owner, o, true, name)
	if e.myItems(o, alice.UserID).ID != aliceCol.ID {
		t.Fatal("alice's collection was replaced")
	}
}

// Without a name nothing is created, and a name that is no EncString is refused.
func TestDataOwnershipPolicyName(t *testing.T) {
	e := newEnv(t)
	owner, alice := e.NewUser("owner@example.com"), e.NewUser("alice@example.com")
	o := e.newOrg(owner)
	e.add(owner, o, alice, model.MembershipUser, nil)

	e.dataOwnership(owner, o, true, "")
	if e.myItems(o, alice.UserID) != nil {
		t.Fatal("a My Items collection without a name")
	}
	e.dataOwnership(owner, o, false, "")
	body := map[string]any{"policy": map[string]any{"enabled": true}, "metadata": map[string]any{"defaultUserCollectionName": "2.abc"}}
	if st := status(owner, "PUT", o.path("/policies/5"), body); st != http.StatusBadRequest {
		t.Fatalf("placeholder name: %d", st)
	}
	if p, err := e.Deps.Store.GetPolicy(context.Background(), o.ID, 5); err == nil && p.Enabled {
		t.Fatal("the policy was saved with a refused name")
	}
	// Members cannot set it.
	if st := status(alice, "PUT", o.path("/policies/5"), map[string]any{"enabled": true}); st == http.StatusOK {
		t.Fatalf("a member saved the policy: %d", st)
	}
}

// Confirming a member creates their My Items collection only while the policy
// is on and the name is valid, and only for roles below Admin.
func TestConfirmCreatesMyItems(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	alice, bob, carol := e.NewUser("alice@example.com"), e.NewUser("bob@example.com"), e.NewUser("carol@example.com")
	dave, erin := e.NewUser("dave@example.com"), e.NewUser("erin@example.com")
	admin := e.NewUser("admin@example.com")
	o := e.newOrg(owner)
	name := o.Key.EncryptString("My Items")

	// Policy off: the name is ignored.
	aliceID := e.accepted(owner, o, alice, model.MembershipUser)
	body := e.confirmBody(o, alice)
	body["defaultUserCollectionName"] = name
	if st := status(owner, "POST", o.path("/users/"+aliceID+"/confirm"), body); st != http.StatusOK {
		t.Fatalf("confirm: %d", st)
	}
	if e.myItems(o, alice.UserID) != nil {
		t.Fatal("a My Items collection while the policy is off")
	}

	e.dataOwnership(owner, o, true, "")

	// A refused name leaves the member accepted.
	bobID := e.accepted(owner, o, bob, model.MembershipUser)
	body = e.confirmBody(o, bob)
	body["defaultUserCollectionName"] = "2.abc"
	if st := status(owner, "POST", o.path("/users/"+bobID+"/confirm"), body); st != http.StatusBadRequest {
		t.Fatalf("placeholder name: %d", st)
	}
	if m := e.membership(o, bob.Email); m.Status != model.MembershipAccepted {
		t.Fatalf("status %d after a refused confirm", m.Status)
	}

	// Policy on, valid name: created with the confirmation.
	body = e.confirmBody(o, bob)
	body["defaultUserCollectionName"] = name
	if st := status(owner, "POST", o.path("/users/"+bobID+"/confirm"), body); st != http.StatusOK {
		t.Fatalf("confirm: %d", st)
	}
	col := e.myItems(o, bob.UserID)
	if col == nil || col.Name != name || !syncCollectionIDs(t, bob)[col.ID] {
		t.Fatalf("bob's My Items: %+v", col)
	}
	if syncCollectionIDs(t, alice)[col.ID] {
		t.Fatal("alice sees bob's My Items collection")
	}

	// No name: none. An Admin: none.
	carolID := e.accepted(owner, o, carol, model.MembershipUser)
	if st := status(owner, "POST", o.path("/users/"+carolID+"/confirm"), e.confirmBody(o, carol)); st != http.StatusOK {
		t.Fatalf("confirm: %d", st)
	}
	adminID := e.accepted(owner, o, admin, model.MembershipAdmin)
	body = e.confirmBody(o, admin)
	body["defaultUserCollectionName"] = name
	if st := status(owner, "POST", o.path("/users/"+adminID+"/confirm"), body); st != http.StatusOK {
		t.Fatalf("confirm: %d", st)
	}
	if e.myItems(o, carol.UserID) != nil || e.myItems(o, admin.UserID) != nil {
		t.Fatal("a My Items collection for a member without a name or an Admin")
	}

	// Bulk: the name of the request applies to every entry.
	daveID, erinID := e.accepted(owner, o, dave, model.MembershipUser), e.accepted(owner, o, erin, model.MembershipUser)
	entry := func(id string, u *testutil.Client) map[string]any {
		b := e.confirmBody(o, u)
		b["id"] = id
		return b
	}
	var out map[string]any
	if st := owner.PostJSON(o.path("/users/confirm"), map[string]any{
		"keys": []any{entry(daveID, dave), entry(erinID, erin)}, "defaultUserCollectionName": name}, &out); st != http.StatusOK {
		t.Fatalf("bulk confirm: %d %v", st, out)
	}
	for _, u := range []*testutil.Client{dave, erin} {
		if e.myItems(o, u.UserID) == nil {
			t.Fatalf("bulk confirm: %s has none", u.Email)
		}
	}

	// A member cannot confirm, so cannot create one for themselves.
	if st := status(dave, "POST", o.path("/users/"+aliceID+"/confirm"), e.confirmBody(o, alice)); st == http.StatusOK {
		t.Fatalf("a member confirmed: %d", st)
	}
}

// Revoked and unconfirmed members get none when the policy is turned on later.
func TestDataOwnershipPolicySkipsRevoked(t *testing.T) {
	e := newEnv(t)
	owner, alice := e.NewUser("owner@example.com"), e.NewUser("alice@example.com")
	o := e.newOrg(owner)
	id := e.add(owner, o, alice, model.MembershipUser, nil)
	if st := status(owner, "PUT", o.path("/users/"+id+"/revoke"), nil); st != http.StatusOK {
		t.Fatalf("revoke: %d", st)
	}
	e.dataOwnership(owner, o, true, o.Key.EncryptString("My Items"))
	if e.myItems(o, alice.UserID) != nil {
		t.Fatal("a revoked member got a My Items collection")
	}
}
