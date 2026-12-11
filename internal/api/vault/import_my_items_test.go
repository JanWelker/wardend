package vault_test

import (
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// The organization import must not put items into another member's My Items
// collection, not even for an Owner (creating there is refused too); a My
// Items collection stays a valid import target for its own owner.
func TestImportIntoMyItems(t *testing.T) {
	srv := testutil.NewServer(t)
	owner := srv.NewUser("owner@example.com")
	member := srv.NewUser("member@example.com")
	o := newOrg(t, srv)
	o.member(t, owner, 0, 2, false)
	o.member(t, member, 2, 2, false)
	mine := o.collection(t, member.UserID)
	o.grant(t, member, mine, false, false, true)
	ownersOwn := o.collection(t, owner.UserID)
	o.grant(t, owner, ownersOwn, false, false, true)

	imp := func(c *testutil.Client, col, name string) int {
		body := map[string]any{
			"ciphers":                 []any{loginBody(c, name)},
			"collections":             []any{map[string]any{"name": "2.a|b|c", "id": col}},
			"collectionRelationships": []any{map[string]any{"key": 0, "value": 0}},
		}
		return c.PostJSON("/api/ciphers/import-organization?organizationId="+o.ID, body, nil)
	}

	before := len(syncCiphers(t, member))
	if st := imp(owner, mine, "injected"); is2xx(st) {
		t.Fatalf("owner imported into member's My Items: %d", st)
	}
	if after := len(syncCiphers(t, member)); after != before {
		t.Fatalf("member's items %d -> %d", before, after)
	}
	if st := imp(owner, ownersOwn, "mine"); !is2xx(st) {
		t.Fatalf("owner import into own My Items: %d", st)
	}
}
