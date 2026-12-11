package orgs_test

import (
	"testing"

	"github.com/JanWelker/wardend/internal/model"
)

// An access selection with manage together with read only or hide passwords
// is refused with 400 on every path that takes one: the manage flag lets the
// member lift both restrictions on themselves.
func TestManageExcludesReadOnlyAndHidePasswords(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	u := e.NewUser("u@example.com")
	o := e.newOrg(owner)
	uid := e.add(owner, o, u, model.MembershipUser, nil)

	var col map[string]any
	if st := owner.PostJSON(o.path("/collections"), map[string]any{"name": o.Key.EncryptString("c"), "users": []any{}, "groups": []any{}}, &col); st != 200 {
		t.Fatalf("create collection: %d", st)
	}
	colID := col["id"].(string)
	var grp map[string]any
	if st := owner.PostJSON(o.path("/groups"), map[string]any{"name": "g", "collections": []any{}, "users": []any{}}, &grp); st != 200 {
		t.Fatalf("create group: %d", st)
	}
	grpID := grp["id"].(string)

	for _, flags := range []map[string]bool{{"readOnly": true}, {"hidePasswords": true}, {"readOnly": true, "hidePasswords": true}} {
		bad := func(id string) map[string]any {
			a := map[string]any{"id": id, "readOnly": false, "hidePasswords": false, "manage": true}
			for k, v := range flags {
				a[k] = v
			}
			return a
		}
		cases := []struct {
			name, method, path string
			body               map[string]any
		}{
			{"collection create (user)", "POST", "/collections", map[string]any{"name": o.Key.EncryptString("c2"), "users": []any{bad(uid)}, "groups": []any{}}},
			{"collection create (group)", "POST", "/collections", map[string]any{"name": o.Key.EncryptString("c2"), "users": []any{}, "groups": []any{bad(grpID)}}},
			{"collection update", "PUT", "/collections/" + colID, map[string]any{"name": o.Key.EncryptString("c"), "users": []any{bad(uid)}, "groups": []any{}}},
			{"bulk access", "POST", "/collections/bulk-access", map[string]any{"collectionIds": []string{colID}, "users": []any{bad(uid)}, "groups": []any{}}},
			{"member edit", "PUT", "/users/" + uid, map[string]any{"type": model.MembershipUser, "collections": []any{bad(colID)}, "groups": []any{}}},
			{"member invite", "POST", "/users/invite", map[string]any{"emails": []string{"new@example.com"}, "type": model.MembershipUser, "collections": []any{bad(colID)}, "groups": []any{}}},
			{"group create", "POST", "/groups", map[string]any{"name": "g2", "collections": []any{bad(colID)}, "users": []any{}}},
			{"group update", "PUT", "/groups/" + grpID, map[string]any{"name": "g", "collections": []any{bad(colID)}, "users": []any{}}},
		}
		for _, c := range cases {
			if st := status(owner, c.method, o.path(c.path), c.body); st != 400 {
				t.Errorf("%s with %v: status %d, want 400", c.name, flags, st)
			}
		}
	}

	// Manage alone, and read only alone, stay valid.
	ok := []map[string]any{{"id": uid, "manage": true}, {"id": uid, "readOnly": true, "hidePasswords": true}}
	for _, a := range ok {
		if st := status(owner, "PUT", o.path("/collections/"+colID), map[string]any{"name": o.Key.EncryptString("c"), "users": []any{a}, "groups": []any{}}); st != 200 {
			t.Errorf("valid access %v: status %d", a, st)
		}
	}
}
