package orgs_test

import (
	"testing"

	"github.com/JanWelker/wardend/internal/model"
)

// TestCustomPermsDoNotReadItemsThroughAdminRoutes: a Custom member whose permissions do not include "edit any
// collection" (delete any collection, reports, import/export, event logs)
// must not read or change an unassigned organization item through the
// single-item admin routes.
func TestCustomPermsDoNotReadItemsThroughAdminRoutes(t *testing.T) {
	e := newEnv(t, customRoles)
	owner := e.NewUser("owner@example.com")
	o := e.newOrg(owner)
	col := e.newCollection(owner, o, nil)
	item := e.orgItem(owner, o, col)
	for _, p := range []string{"deleteAnyCollection", "accessReports", "accessImportExport", "accessEventLogs", "createNewCollections"} {
		c := e.NewUser(p + "@example.com")
		e.add(owner, o, c, model.MembershipCustom, map[string]any{"permissions": map[string]any{p: true}})
		for _, r := range []struct{ method, path string }{
			{"GET", "/api/ciphers/" + item + "/admin"},
			{"GET", "/api/ciphers/" + item + "/attachment/00000000-0000-4000-8000-000000000000/admin"},
			{"PUT", "/api/ciphers/" + item + "/collections-admin"},
			{"PUT", "/api/ciphers/" + item + "/delete-admin"},
		} {
			var body any
			if r.method == "PUT" && r.path[len(r.path)-1] == 'n' {
				body = map[string]any{"collectionIds": []string{}}
			}
			if st := status(c, r.method, r.path, body); st >= 200 && st < 300 {
				t.Errorf("custom %s: %s %s answered %d", p, r.method, r.path, st)
			}
		}
	}
	// Control: edit any collection does reach it.
	c := e.NewUser("edit@example.com")
	e.add(owner, o, c, model.MembershipCustom, map[string]any{"permissions": map[string]any{"editAnyCollection": true}})
	if st := status(c, "GET", "/api/ciphers/"+item+"/admin", nil); st != 200 {
		t.Errorf("control: edit any collection: %d", st)
	}
}
