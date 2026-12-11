package orgs_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

type exportResp struct {
	Object      string           `json:"object"`
	Collections []map[string]any `json:"collections"`
	Ciphers     []map[string]any `json:"ciphers"`
}

func exportIDs(r exportResp) (cols, items map[string]bool) {
	cols, items = map[string]bool{}, map[string]bool{}
	for _, c := range r.Collections {
		cols[c["id"].(string)] = true
	}
	for _, c := range r.Ciphers {
		items[c["id"].(string)] = true
	}
	return
}

func TestOrgExportRoles(t *testing.T) {
	e := newEnv(t, customRoles)
	owner := e.NewUser("owner@example.com")
	o := e.newOrg(owner)
	admin, user, mgr, hidden, custom, plain, ie, outsider := e.NewUser("admin@example.com"), e.NewUser("user@example.com"),
		e.NewUser("mgr@example.com"), e.NewUser("hidden@example.com"), e.NewUser("custom@example.com"),
		e.NewUser("plain@example.com"), e.NewUser("ie@example.com"), e.NewUser("outsider@example.com")
	e.add(owner, o, admin, model.MembershipAdmin, nil)
	userM := e.add(owner, o, user, model.MembershipUser, nil)
	hiddenM := e.add(owner, o, hidden, model.MembershipUser, nil)
	e.add(owner, o, custom, model.MembershipCustom, map[string]any{"permissions": map[string]any{"manageUsers": true}})
	e.add(owner, o, plain, model.MembershipUser, nil)
	e.add(owner, o, ie, model.MembershipCustom, map[string]any{"permissions": map[string]any{"accessImportExport": true}})
	_ = mgr

	managed := e.newCollection(owner, o, []map[string]any{{"id": userM, "manage": true}})
	other := e.newCollection(owner, o, []map[string]any{{"id": userM}})
	// The API refuses manage with hidePasswords; rows stored before that rule
	// can still hold the combination, so write it directly.
	hiddenCol := e.newCollection(owner, o, []map[string]any{{"id": hiddenM, "manage": true}})
	hm, err := e.Deps.Store.GetMembership(t.Context(), hiddenM, o.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.Deps.Store.UpsertCollectionUser(t.Context(), &model.CollectionUser{UserID: hm.UserID,
		CollectionID: hiddenCol, Manage: true, HidePasswords: true}); err != nil {
		t.Fatal(err)
	}
	iManaged := e.orgItem(owner, o, managed)
	iOther := e.orgItem(owner, o, other)
	iHidden := e.orgItem(owner, o, hiddenCol)
	iLoose := e.orgItem(owner, o)
	iBoth := e.orgItem(owner, o, managed, other)

	// A second organization must never leak into the first one's export.
	owner2 := e.NewUser("owner2@example.com")
	o2 := e.newOrg(owner2)
	col2 := e.newCollection(owner2, o2, nil)
	item2 := e.orgItem(owner2, o2, col2)

	get := func(c *testutil.Client, org *org) (int, exportResp) {
		var r exportResp
		st := c.GetJSON(org.path("/export"), &r)
		return st, r
	}

	t.Run("whole vault roles", func(t *testing.T) {
		for name, c := range map[string]*testutil.Client{"owner": owner, "admin": admin, "custom import/export": ie} {
			st, r := get(c, o)
			if st != http.StatusOK || r.Object != "organizationExport" {
				t.Fatalf("%s: %d %+v", name, st, r)
			}
			cols, items := exportIDs(r)
			for _, id := range []string{managed, other, hiddenCol} {
				if !cols[id] {
					t.Errorf("%s: collection %s missing", name, id)
				}
			}
			for _, id := range []string{iManaged, iOther, iHidden, iLoose, iBoth} {
				if !items[id] {
					t.Errorf("%s: item %s missing", name, id)
				}
			}
			if items[item2] || cols[col2] {
				t.Errorf("%s: other organization leaked", name)
			}
		}
	})

	t.Run("manager of one collection", func(t *testing.T) {
		st, r := get(user, o)
		if st != http.StatusOK {
			t.Fatalf("status %d", st)
		}
		cols, items := exportIDs(r)
		if len(cols) != 1 || !cols[managed] {
			t.Errorf("collections = %v", cols)
		}
		if len(items) != 2 || !items[iManaged] || !items[iBoth] {
			t.Errorf("items = %v", items)
		}
		for _, c := range r.Ciphers {
			if c["id"] == iBoth {
				ids, _ := c["collectionIds"].([]any)
				if len(ids) != 1 || ids[0] != managed {
					t.Errorf("collectionIds leak non-exported collections: %v", ids)
				}
			}
		}
	})

	t.Run("hide passwords collection is not exported", func(t *testing.T) {
		st, r := get(hidden, o)
		if st != http.StatusOK || len(r.Collections) != 0 || len(r.Ciphers) != 0 {
			t.Errorf("hidden: %d %+v", st, r)
		}
	})

	t.Run("members without manage and non-members", func(t *testing.T) {
		for name, c := range map[string]*testutil.Client{"plain": plain, "custom manageUsers": custom} {
			st, r := get(c, o)
			if st != http.StatusOK || len(r.Collections) != 0 || len(r.Ciphers) != 0 {
				t.Errorf("%s: %d %+v", name, st, r)
			}
		}
		if st, _ := get(outsider, o); st != http.StatusNotFound {
			t.Errorf("outsider: %d", st)
		}
		// Cross-org: owner of org 2 asks for org 1 and vice versa.
		if st, _ := get(owner2, o); st != http.StatusNotFound {
			t.Errorf("owner2 on org 1: %d", st)
		}
		if st, _ := get(owner, o2); st != http.StatusNotFound {
			t.Errorf("owner on org 2: %d", st)
		}
		if st := status(owner, "GET", "/api/organizations/not-a-uuid/export", nil); st != http.StatusNotFound {
			t.Errorf("bad id: %d", st)
		}
	})

	t.Run("revoked member", func(t *testing.T) {
		if st := status(owner, "PUT", o.path("/users/"+userM+"/revoke"), nil); st/100 != 2 {
			t.Fatalf("revoke: %d", st)
		}
		if st, _ := get(user, o); st != http.StatusNotFound {
			t.Errorf("revoked: %d", st)
		}
	})

	t.Run("unauthenticated", func(t *testing.T) {
		if st := status(e.NewClient("anon@example.com"), "GET", o.path("/export"), nil); st != http.StatusUnauthorized {
			t.Errorf("anon: %d", st)
		}
	})
}

func TestRevokeSelf(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	o := e.newOrg(owner)
	admin, user, outsider := e.NewUser("admin@example.com"), e.NewUser("user@example.com"), e.NewUser("outsider@example.com")
	e.add(owner, o, admin, model.MembershipAdmin, nil)
	userM := e.add(owner, o, user, model.MembershipUser, nil)
	o2 := e.newOrg(outsider)

	// Without the data ownership policy nobody is eligible.
	for name, c := range map[string]*testutil.Client{"user": user, "admin": admin, "owner": owner} {
		if st := status(c, "PUT", o.path("/users/revoke-self"), nil); st != http.StatusBadRequest {
			t.Errorf("%s without policy: %d", name, st)
		}
	}
	if st := status(owner, "PUT", o.path("/policies/5"), map[string]any{"enabled": true, "data": nil}); st != 200 {
		t.Fatalf("enable policy: %d", st)
	}
	// Owners and Admins are exempt from the policy and so not eligible.
	for name, c := range map[string]*testutil.Client{"admin": admin, "owner": owner} {
		if st := status(c, "PUT", o.path("/users/revoke-self"), nil); st != http.StatusBadRequest {
			t.Errorf("%s with policy: %d", name, st)
		}
	}
	// A non-member and a member of another organization get 404.
	if st := status(outsider, "PUT", o.path("/users/revoke-self"), nil); st != http.StatusNotFound {
		t.Errorf("outsider: %d", st)
	}
	if st := status(user, "PUT", o2.path("/users/revoke-self"), nil); st != http.StatusNotFound {
		t.Errorf("user on foreign org: %d", st)
	}
	if st := status(e.NewClient("anon@example.com"), "PUT", o.path("/users/revoke-self"), nil); st != http.StatusUnauthorized {
		t.Errorf("anon: %d", st)
	}
	if st := status(user, "PUT", o.path("/users/revoke-self"), nil); st/100 != 2 {
		t.Fatalf("user revoke-self: %d", st)
	}
	if m := e.membership(o, "user@example.com"); m.Status != model.MembershipRevoked || m.ID != userM {
		t.Errorf("membership after revoke-self = %+v", m)
	}
	// Only the caller was touched.
	if m := e.membership(o, "admin@example.com"); m.Status != model.MembershipConfirmed {
		t.Errorf("admin status = %d", m.Status)
	}
	// Revoked now: a repeat is refused by the guard.
	if st := status(user, "PUT", o.path("/users/revoke-self"), nil); st != http.StatusForbidden {
		t.Errorf("repeat: %d", st)
	}
	// The owner can restore the member.
	if st := status(owner, "PUT", o.path("/users/"+userM+"/restore"), nil); st/100 != 2 {
		t.Errorf("restore: %d", st)
	}
}
