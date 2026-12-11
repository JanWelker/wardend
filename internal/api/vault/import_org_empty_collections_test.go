package vault_test

import (
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// import-organization with an empty collections array must not let
// a non-member, or a plain member, write ciphers into the organization.
// Both are refused and nothing is written.
func TestImportOrganizationEmptyCollectionsRefused(t *testing.T) {
	srv := testutil.NewServer(t)
	owner := srv.NewUser("owner@example.com")
	user := srv.NewUser("user@example.com")
	outsider := srv.NewUser("outsider@example.com")
	o := newOrg(t, srv)
	o.member(t, owner, 0, 2, false)
	o.member(t, user, 2, 2, false)
	path := "/api/ciphers/import-organization?organizationId=" + o.ID
	for _, c := range []*testutil.Client{outsider, user} {
		cb := loginBody(c, "planted")
		body := map[string]any{"ciphers": []any{cb}, "collections": []any{}, "collectionRelationships": []any{}}
		if st := c.PostJSON(path, body, nil); is2xx(st) {
			t.Fatalf("%s imported into the organization without collections: %d", c.Email, st)
		}
	}
	var out struct{ Data []map[string]any }
	owner.MustGetJSON("/api/ciphers/organization-details?organizationId="+o.ID, &out)
	if len(out.Data) != 0 {
		t.Fatalf("ciphers planted: %d", len(out.Data))
	}
}
