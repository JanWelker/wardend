package vault_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// Regression tests for flaws that were published against other password
// managers' vault code (vaultwarden security advisories). Each test replays
// the advisory's request sequence.

func count(t *testing.T, srv *testutil.Server, q string, args ...any) int {
	t.Helper()
	var n int
	if err := srv.Deps.Store.DB().QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func orgBody(c *testutil.Client, orgID, name string) map[string]any {
	b := loginBody(c, name)
	b["organizationId"] = orgID
	return b
}

// GHSA-69q9-v8p6-xvx3 (CVE-2026-95814): the list queries required a confirmed
// membership but the per-item access queries did not, and assignment rows
// survive a revocation. Revoked and not yet confirmed members kept reading,
// changing and deleting items, and deleting their attachments, by id.
func TestAdvisoryUnconfirmedMembersKeepNoItemAccess(t *testing.T) {
	const (
		revoked  = -1
		invited  = 0
		accepted = 1
	)
	for _, status := range []struct {
		name string
		v    int
	}{{"revoked", revoked}, {"invited", invited}, {"accepted", accepted}} {
		for _, grant := range []string{"collection", "group collection", "access all", "access-all group"} {
			t.Run(status.name+"/"+grant, func(t *testing.T) {
				srv := testutil.NewServer(t)
				owner := srv.NewUser("owner@example.com")
				mallory := srv.NewUser("mallory@example.com")
				o := newOrg(t, srv)
				o.member(t, owner, 0, 2, true)
				col := o.collection(t, "")
				id := orgCipher(t, owner, o.ID, col)
				var att map[string]any
				owner.MustPostJSON("/api/ciphers/"+id+"/attachment/v2", map[string]any{
					"key": owner.UserKey.EncryptString("k"), "fileName": owner.UserKey.EncryptString("f"), "fileSize": "3"}, &att)
				aid := att["attachmentId"].(string)

				mid := o.member(t, mallory, 2, status.v, grant == "access all")
				switch grant {
				case "collection":
					o.grant(t, mallory, col, false, false, true)
				case "group collection":
					o.groupGrant(t, o.group(t, false, mid), col, false, false)
				case "access-all group":
					o.group(t, true, mid)
				}

				reqs := []struct {
					method, path string
					body         any
				}{
					{"GET", "/api/ciphers/" + id, nil},
					{"GET", "/api/ciphers/" + id + "/details", nil},
					{"GET", "/api/ciphers/" + id + "/admin", nil},
					{"PUT", "/api/ciphers/" + id, orgBody(owner, o.ID, "x")},
					{"PUT", "/api/ciphers/" + id + "/admin", orgBody(owner, o.ID, "x")},
					{"PUT", "/api/ciphers/" + id + "/partial", map[string]any{"favorite": true}},
					{"PUT", "/api/ciphers/" + id + "/delete", nil},
					{"PUT", "/api/ciphers/" + id + "/delete-admin", nil},
					{"DELETE", "/api/ciphers/" + id, nil},
					{"DELETE", "/api/ciphers/" + id + "/admin", nil},
					{"PUT", "/api/ciphers/" + id + "/restore", nil},
					{"PUT", "/api/ciphers/delete", map[string]any{"ids": []string{id}}},
					{"DELETE", "/api/ciphers", map[string]any{"ids": []string{id}}},
					{"PUT", "/api/ciphers/" + id + "/collections", map[string]any{"collectionIds": []string{col}}},
					{"PUT", "/api/ciphers/" + id + "/collections_v2", map[string]any{"collectionIds": []string{col}}},
					{"PUT", "/api/ciphers/" + id + "/collections-admin", map[string]any{"collectionIds": []string{}}},
					{"GET", "/api/ciphers/" + id + "/attachment/" + aid, nil},
					{"GET", "/api/ciphers/" + id + "/attachment/" + aid + "/renew", nil},
					{"DELETE", "/api/ciphers/" + id + "/attachment/" + aid, nil},
					{"DELETE", "/api/ciphers/" + id + "/attachment/" + aid + "/admin", nil},
					{"POST", "/api/ciphers/" + id + "/attachment/v2", map[string]any{"key": "2.x", "fileName": "2.x", "fileSize": "1"}},
					{"GET", "/api/ciphers/organization-details?organizationId=" + o.ID, nil},
					{"GET", "/api/organizations/" + o.ID + "/export", nil},
				}
				for _, rq := range reqs {
					if st := mallory.JSON(rq.method, rq.path, rq.body, nil); is2xx(st) {
						t.Errorf("%s %s: %d", rq.method, rq.path, st)
					}
				}
				if _, ok := syncCiphers(t, mallory)[id]; ok {
					t.Error("the item is in the sync of a member that is not confirmed")
				}
				// Nothing changed.
				var got map[string]any
				owner.MustGetJSON("/api/ciphers/"+id, &got)
				if got["deletedDate"] != nil || got["favorite"] != false || len(got["attachments"].([]any)) != 1 {
					t.Fatalf("the item changed: %v", got)
				}
				if n, _ := owner.UserKey.DecryptString(got["name"].(string)); n != "org item" {
					t.Fatalf("the item was renamed to %q", n)
				}
			})
		}
	}
}

// GHSA-455c-vgg9-jxw8: sharing wrote the collection links before the cipher
// update that could fail (the cipher already belonged to another
// organization), leaving an orphan link that gave the members of the second
// organization's collection access to the first organization's item. The
// attacker is in both organizations with write access to a collection of each.
func TestAdvisoryShareOfOrgCipherToOtherOrgLeavesNoLink(t *testing.T) {
	srv := testutil.NewServer(t)
	mallory := srv.NewUser("mallory@example.com")
	victim := srv.NewUser("victim@example.com") // only in org B
	a, b := newOrg(t, srv), newOrg(t, srv)
	a.member(t, mallory, 2, 2, false)
	b.member(t, mallory, 2, 2, false)
	b.member(t, victim, 2, 2, false)
	colA, colB := a.collection(t, ""), b.collection(t, "")
	a.grant(t, mallory, colA, false, false, false)
	b.grant(t, mallory, colB, false, false, false)
	b.grant(t, victim, colB, false, false, false)
	id := orgCipher(t, mallory, a.ID, colA)

	body := orgBody(mallory, b.ID, "moved")
	reqs := []struct {
		method, path string
		body         any
	}{
		{"PUT", "/api/ciphers/" + id + "/share", map[string]any{"cipher": body, "collectionIds": []string{colB}}},
		{"POST", "/api/ciphers/" + id + "/share", map[string]any{"cipher": body, "collectionIds": []string{colB}}},
		{"PUT", "/api/ciphers/share", map[string]any{"ciphers": []any{withID(body, id)}, "collectionIds": []string{colB}}},
		{"PUT", "/api/ciphers/" + id + "/collections", map[string]any{"collectionIds": []string{colA, colB}}},
		{"PUT", "/api/ciphers/" + id + "/collections_v2", map[string]any{"collectionIds": []string{colA, colB}}},
		{"PUT", "/api/ciphers/" + id + "/collections-admin", map[string]any{"collectionIds": []string{colA, colB}}},
	}
	for _, rq := range reqs {
		mallory.JSON(rq.method, rq.path, rq.body, nil)
		if n := count(t, srv, `SELECT COUNT(*) FROM ciphers_collections WHERE collection_uuid=?`, colB); n != 0 {
			t.Fatalf("%s %s left org A's item linked into org B's collection", rq.method, rq.path)
		}
	}
	if org := count(t, srv, `SELECT COUNT(*) FROM ciphers WHERE uuid=? AND organization_uuid=?`, id, a.ID); org != 1 {
		t.Fatal("the item left its organization")
	}
	if st := victim.GetJSON("/api/ciphers/"+id, nil); st == http.StatusOK {
		t.Fatal("a member of org B reads org A's item")
	}
	if _, ok := syncCiphers(t, victim)[id]; ok {
		t.Fatal("org A's item is in the sync of a member of org B")
	}
}

func withID(body map[string]any, id string) map[string]any {
	out := map[string]any{"id": id}
	for k, v := range body {
		out[k] = v
	}
	return out
}

// GHSA-7ccc-c43j-4p36: the write check was short-circuited because the owner
// of a personal item can always write it, so a plain member could move a
// personal item into the organization with no collection, creating an item
// outside every collection rule.
func TestAdvisoryPersonalItemCannotJoinOrgWithoutCollection(t *testing.T) {
	srv := testutil.NewServer(t)
	member := srv.NewUser("member@example.com")
	o := newOrg(t, srv)
	o.member(t, member, 2, 2, false)
	col := o.collection(t, "")
	o.grant(t, member, col, false, false, false)
	pid := createCipher(t, member, "personal")["id"].(string)
	body := orgBody(member, o.ID, "x")

	reqs := []struct {
		method, path string
		body         any
	}{
		{"POST", "/api/ciphers", body},
		{"POST", "/api/ciphers/create", map[string]any{"cipher": body, "collectionIds": []string{}}},
		{"POST", "/api/ciphers/create", map[string]any{"cipher": body}},
		{"POST", "/api/ciphers/admin", map[string]any{"cipher": body, "collectionIds": []string{}}},
		{"PUT", "/api/ciphers/" + pid + "/share", map[string]any{"cipher": body, "collectionIds": []string{}}},
		{"PUT", "/api/ciphers/" + pid + "/share", map[string]any{"cipher": body}},
		{"PUT", "/api/ciphers/share", map[string]any{"ciphers": []any{withID(body, pid)}, "collectionIds": []string{}}},
		{"PUT", "/api/ciphers/" + pid, body},
		{"PUT", "/api/ciphers/" + pid + "/admin", body},
		{"POST", "/api/ciphers/import-organization?organizationId=" + o.ID, map[string]any{"ciphers": []any{body}, "collections": []any{}, "collectionRelationships": []any{}}},
	}
	for _, rq := range reqs {
		if st := member.JSON(rq.method, rq.path, rq.body, nil); is2xx(st) {
			t.Errorf("%s %s: %d", rq.method, rq.path, st)
		}
	}
	if n := count(t, srv, `SELECT COUNT(*) FROM ciphers WHERE organization_uuid=?`, o.ID); n != 0 {
		t.Fatalf("%d items ended up in the organization", n)
	}
	if n := count(t, srv, `SELECT COUNT(*) FROM ciphers WHERE uuid=? AND user_uuid=?`, pid, member.UserID); n != 1 {
		t.Fatal("the personal item moved")
	}
	// The same requests with a writable collection are accepted, so the
	// refusals above are about the missing collection.
	var out map[string]any
	if st := member.PutJSON("/api/ciphers/"+pid+"/share", map[string]any{"cipher": body, "collectionIds": []string{col}}, &out); !is2xx(st) {
		t.Fatalf("share into a writable collection: %d", st)
	}
}

// GHSA-q5x6-grh5-fqgc: the declared attachment size was only checked for
// being non-negative. A huge size made the serialisation of the cipher fail
// for everyone who sees it, so /sync and /ciphers answered 500 for every
// member of a shared item for good.
func TestAdvisoryHugeAttachmentSizeCannotBreakSync(t *testing.T) {
	srv := testutil.NewServer(t)
	writer := srv.NewUser("writer@example.com")
	reader := srv.NewUser("reader@example.com")
	o := newOrg(t, srv)
	o.member(t, writer, 2, 2, false)
	o.member(t, reader, 2, 2, false)
	col := o.collection(t, "")
	o.grant(t, writer, col, false, false, false)
	o.grant(t, reader, col, true, false, false)
	id := orgCipher(t, writer, o.ID, col)
	own := createCipher(t, writer, "own")["id"].(string)
	for _, size := range []string{"4611686018427387904", "1152921504606846976", "1099511627777", "999999999999999999",
		"9223372036854775807", "9223372036854775808", "18446744073709551616", "1e18", "-1", "abc", ""} {
		for _, cid := range []string{id, own} {
			st := writer.PostJSON("/api/ciphers/"+cid+"/attachment/v2", map[string]any{"key": writer.UserKey.EncryptString("k"),
				"fileName": writer.UserKey.EncryptString("f"), "fileSize": size}, nil)
			if is2xx(st) {
				t.Errorf("size %q accepted: %d", size, st)
			}
		}
		for _, c := range []*testutil.Client{writer, reader} {
			if st := c.GetJSON("/api/sync?excludeDomains=true", nil); st != http.StatusOK {
				t.Fatalf("after size %q: sync of %s answers %d", size, c.Email, st)
			}
			if st := c.GetJSON("/api/ciphers/"+id, nil); st != http.StatusOK {
				t.Fatalf("after size %q: cipher of %s answers %d", size, c.Email, st)
			}
		}
	}
	if n := count(t, srv, `SELECT COUNT(*) FROM attachments`); n != 0 {
		t.Fatalf("%d attachments were reserved", n)
	}
}

// GHSA-jq2g-h4xr-4mcr: the organization import trusted the organizationId of
// each imported item (null or another organization) and swallowed errors, so
// items were saved as personal or foreign items but linked to the
// organization's collection.
func TestAdvisoryOrgImportForcesOwnership(t *testing.T) {
	srv := testutil.NewServer(t)
	owner := srv.NewUser("owner@example.com")
	other := srv.NewUser("other@example.com")
	o, p := newOrg(t, srv), newOrg(t, srv)
	o.member(t, owner, 0, 2, false)
	p.member(t, other, 0, 2, false)
	mk := func(name string, org any) map[string]any {
		b := loginBody(owner, name)
		b["organizationId"] = org
		return b
	}
	path := "/api/ciphers/import-organization?organizationId=" + o.ID
	for _, org := range []any{nil, p.ID, "not-a-uuid", o.ID} {
		body := map[string]any{"ciphers": []any{mk("x", org)}, "collections": []any{map[string]any{"name": "2.a|b|c"}},
			"collectionRelationships": []any{map[string]any{"key": 0, "value": 0}}}
		st := owner.PostJSON(path, body, nil)
		if org == o.ID && !is2xx(st) {
			t.Fatalf("the plain import was refused: %d", st)
		}
		if n := count(t, srv, `SELECT COUNT(*) FROM ciphers WHERE user_uuid=?`, owner.UserID); n != 0 {
			t.Fatalf("organizationId %v: %d personal items created by an organization import (status %d)", org, n, st)
		}
		if n := count(t, srv, `SELECT COUNT(*) FROM ciphers WHERE organization_uuid=?`, p.ID); n != 0 {
			t.Fatalf("organizationId %v: %d items created in a foreign organization (status %d)", org, n, st)
		}
		if n := count(t, srv, `SELECT COUNT(*) FROM ciphers_collections cc JOIN ciphers c ON c.uuid=cc.cipher_uuid
			WHERE c.organization_uuid IS NOT ?`, o.ID); n != 0 {
			t.Fatalf("organizationId %v: %d links between a collection and an item of another owner", org, n)
		}
	}
	// Bad relationship indices are refused and store nothing.
	before := count(t, srv, `SELECT COUNT(*) FROM ciphers`)
	bad := map[string]any{"ciphers": []any{mk("a", o.ID)}, "collections": []any{map[string]any{"name": "2.a|b|c"}},
		"collectionRelationships": []any{map[string]any{"key": 5, "value": 0}}}
	if st := owner.PostJSON("/api/ciphers/import-organization?organizationId="+o.ID, bad, nil); is2xx(st) {
		t.Errorf("relationship out of range: %d", st)
	}
	bad["collectionRelationships"] = []any{map[string]any{"key": 0, "value": 7}}
	if st := owner.PostJSON("/api/ciphers/import-organization?organizationId="+o.ID, bad, nil); is2xx(st) {
		t.Errorf("collection index out of range: %d", st)
	}
	if after := count(t, srv, `SELECT COUNT(*) FROM ciphers`); after != before {
		t.Errorf("a refused import stored %d items", after-before)
	}
}
