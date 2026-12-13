package vault_test

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	neturl "net/url"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/testutil"
)

// ---- helpers ----

func loginBody(c *testutil.Client, name string) map[string]any {
	return map[string]any{
		"type": 1,
		"name": c.UserKey.EncryptString(name),
		"login": map[string]any{
			"username": c.UserKey.EncryptString("user"),
			"password": c.UserKey.EncryptString("secret"),
			"uris":     []any{map[string]any{"uri": c.UserKey.EncryptString("https://example.com"), "match": nil}},
		},
	}
}

func createCipher(t *testing.T, c *testutil.Client, name string) map[string]any {
	t.Helper()
	var out map[string]any
	c.MustPostJSON("/api/ciphers", loginBody(c, name), &out)
	return out
}

func syncCiphers(t *testing.T, c *testutil.Client) map[string]map[string]any {
	t.Helper()
	var out struct {
		Ciphers []map[string]any `json:"ciphers"`
	}
	c.MustGetJSON("/api/sync?excludeDomains=true", &out)
	m := map[string]map[string]any{}
	for _, x := range out.Ciphers {
		m[x["id"].(string)] = x
	}
	return m
}

func exec(t *testing.T, srv *testutil.Server, q string, args ...any) {
	t.Helper()
	if _, err := srv.Deps.Store.DB().Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

type org struct {
	srv *testutil.Server
	ID  string
}

func newOrg(t *testing.T, srv *testutil.Server) *org {
	t.Helper()
	id := crypto.NewUUID()
	exec(t, srv, `INSERT INTO organizations (uuid, name, billing_email) VALUES (?, 'Org', 'org@example.com')`, id)
	return &org{srv, id}
}

// member inserts a membership and returns its id.
func (o *org) member(t *testing.T, c *testutil.Client, typ, status int, accessAll bool) string {
	t.Helper()
	id := crypto.NewUUID()
	exec(t, o.srv, `INSERT INTO users_organizations (uuid, user_uuid, org_uuid, access_all, akey, status, atype) VALUES (?, ?, ?, ?, 'k', ?, ?)`,
		id, c.UserID, o.ID, accessAll, status, typ)
	return id
}

func (o *org) collection(t *testing.T, defaultUser string) string {
	t.Helper()
	id := crypto.NewUUID()
	var du any
	if defaultUser != "" {
		du = defaultUser
	}
	exec(t, o.srv, `INSERT INTO collections (uuid, org_uuid, name, default_user_uuid) VALUES (?, ?, 'c', ?)`, id, o.ID, du)
	return id
}

func (o *org) grant(t *testing.T, c *testutil.Client, col string, ro, hide, manage bool) {
	t.Helper()
	exec(t, o.srv, `INSERT INTO users_collections (user_uuid, collection_uuid, read_only, hide_passwords, manage) VALUES (?, ?, ?, ?, ?)`,
		c.UserID, col, ro, hide, manage)
}

func (o *org) group(t *testing.T, accessAll bool, memberIDs ...string) string {
	t.Helper()
	id := crypto.NewUUID()
	now := "2026-01-01T00:00:00.000000Z"
	exec(t, o.srv, `INSERT INTO groups (uuid, organizations_uuid, name, access_all, creation_date, revision_date) VALUES (?, ?, 'g', ?, ?, ?)`,
		id, o.ID, accessAll, now, now)
	for _, m := range memberIDs {
		exec(t, o.srv, `INSERT INTO groups_users (groups_uuid, users_organizations_uuid) VALUES (?, ?)`, id, m)
	}
	return id
}

func (o *org) groupGrant(t *testing.T, group, col string, ro, hide bool) {
	t.Helper()
	exec(t, o.srv, `INSERT INTO collections_groups (collections_uuid, groups_uuid, read_only, hide_passwords) VALUES (?, ?, ?, ?)`,
		col, group, ro, hide)
}

func orgCipher(t *testing.T, c *testutil.Client, orgID string, cols ...string) string {
	t.Helper()
	body := loginBody(c, "org item")
	body["organizationId"] = orgID
	var out map[string]any
	if st := c.PostJSON("/api/ciphers/create", map[string]any{"cipher": body, "collectionIds": cols}, &out); st != http.StatusOK {
		t.Fatalf("create org cipher: %d", st)
	}
	return out["id"].(string)
}

func is2xx(st int) bool { return st/100 == 2 }

// ---- folders ----

func TestFolders(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")

	var f map[string]any
	alice.MustPostJSON("/api/folders", map[string]any{"name": alice.UserKey.EncryptString("work")}, &f)
	id := f["id"].(string)
	if f["object"] != "folder" {
		t.Fatalf("folder: %v", f)
	}
	if st := alice.PostJSON("/api/folders", map[string]any{"name": ""}, nil); st != http.StatusBadRequest {
		t.Fatalf("empty name: %d", st)
	}
	// Cross-user: bob cannot see, rename or delete alice's folder.
	if st := bob.GetJSON("/api/folders/"+id, nil); st != http.StatusNotFound {
		t.Fatalf("bob get: %d", st)
	}
	if st := bob.PutJSON("/api/folders/"+id, map[string]any{"name": bob.UserKey.EncryptString("x")}, nil); st != http.StatusNotFound {
		t.Fatalf("bob put: %d", st)
	}
	if st := bob.Delete("/api/folders/"+id, nil); st != http.StatusNotFound {
		t.Fatalf("bob delete: %d", st)
	}
	bob.Delete("/api/folders", map[string]any{"ids": []string{id}})
	bob.Delete("/api/folders/all", nil)
	var list struct{ Data []map[string]any }
	alice.MustGetJSON("/api/folders", &list)
	if len(list.Data) != 1 {
		t.Fatalf("alice lost her folder: %v", list.Data)
	}
	// Bob cannot file a cipher into alice's folder.
	body := loginBody(bob, "b")
	body["folderId"] = id
	if st := bob.PostJSON("/api/ciphers", body, nil); st != http.StatusBadRequest {
		t.Fatalf("bob cipher into alice folder: %d", st)
	}

	alice.MustPutJSON("/api/folders/"+id, map[string]any{"name": alice.UserKey.EncryptString("home")}, nil)
	if st := alice.Delete("/api/folders/"+id, nil); st != http.StatusOK && st != http.StatusNoContent {
		t.Fatalf("delete: %d", st)
	}
	for i := 0; i < 3; i++ {
		alice.MustPostJSON("/api/folders", map[string]any{"name": alice.UserKey.EncryptString("f")}, nil)
	}
	alice.Delete("/api/folders/all", nil)
	alice.MustGetJSON("/api/folders", &list)
	if len(list.Data) != 0 {
		t.Fatalf("delete all: %v", list.Data)
	}
}

// ---- personal ciphers ----

func TestPersonalCipherLifecycle(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")

	c := createCipher(t, alice, "github")
	id := c["id"].(string)
	if c["object"] != "cipherDetails" || c["edit"] != true || c["viewPassword"] != true {
		t.Fatalf("create response: %v", c)
	}
	name, err := alice.UserKey.DecryptString(c["name"].(string))
	if err != nil || name != "github" {
		t.Fatalf("name round trip: %q %v", name, err)
	}

	// Stale write protection.
	upd := loginBody(alice, "github2")
	upd["lastKnownRevisionDate"] = "2020-01-01T00:00:00.000Z"
	if st := alice.PutJSON("/api/ciphers/"+id, upd, nil); st != http.StatusBadRequest {
		t.Fatalf("stale update: %d", st)
	}
	upd["lastKnownRevisionDate"] = c["revisionDate"]
	var u map[string]any
	alice.MustPutJSON("/api/ciphers/"+id, upd, &u)

	// Favorite and folder through partial.
	var f map[string]any
	alice.MustPostJSON("/api/folders", map[string]any{"name": alice.UserKey.EncryptString("x")}, &f)
	alice.MustPutJSON("/api/ciphers/"+id+"/partial", map[string]any{"favorite": true, "folderId": f["id"]}, &u)
	if u["favorite"] != true || u["folderId"] != f["id"] {
		t.Fatalf("partial: %v", u)
	}

	// Archive, soft delete, restore, hard delete.
	alice.MustPutJSON("/api/ciphers/"+id+"/archive", nil, &u)
	if u["archivedDate"] == nil {
		t.Fatalf("archive: %v", u)
	}
	alice.MustPutJSON("/api/ciphers/"+id+"/unarchive", nil, &u)
	if u["archivedDate"] != nil {
		t.Fatalf("unarchive: %v", u)
	}
	if st := alice.PutJSON("/api/ciphers/"+id+"/delete", nil, nil); !is2xx(st) {
		t.Fatalf("soft delete: %d", st)
	}
	if s := syncCiphers(t, alice)[id]; s == nil || s["deletedDate"] == nil {
		t.Fatalf("soft deleted: %v", s)
	}
	alice.MustPutJSON("/api/ciphers/"+id+"/restore", nil, &u)
	if u["deletedDate"] != nil {
		t.Fatalf("restore: %v", u)
	}
	if st := alice.Delete("/api/ciphers/"+id, nil); !is2xx(st) {
		t.Fatalf("delete: %d", st)
	}
	if st := alice.GetJSON("/api/ciphers/"+id, nil); st != http.StatusNotFound {
		t.Fatalf("after delete: %d", st)
	}
}

func TestCipherValidation(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	cases := []struct {
		name string
		body map[string]any
	}{
		{"no name", map[string]any{"type": 1, "login": map[string]any{}}},
		{"bad type", map[string]any{"type": 99, "name": alice.UserKey.EncryptString("x")}},
		{"plain name", map[string]any{"type": 2, "name": "not encrypted", "secureNote": map[string]any{"type": 0}}},
		{"huge notes", map[string]any{"type": 2, "name": alice.UserKey.EncryptString("x"), "notes": "2." + strings.Repeat("A", 20000), "secureNote": map[string]any{"type": 0}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if st := alice.PostJSON("/api/ciphers", tc.body, nil); st != http.StatusBadRequest {
				t.Fatalf("status %d", st)
			}
		})
	}
}

// Every cipher endpoint answers user B's request for user A's cipher with
// an error and leaves the cipher unchanged.
func TestCrossUserCipherEndpoints(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	id := createCipher(t, alice, "mine")["id"].(string)
	var att map[string]any
	alice.MustPostJSON("/api/ciphers/"+id+"/attachment/v2", map[string]any{"key": alice.UserKey.EncryptString("k"), "fileName": alice.UserKey.EncryptString("f"), "fileSize": "3"}, &att)
	aid := att["attachmentId"].(string)
	bobOrg := newOrg(t, srv)
	bobOrg.member(t, bob, 0, 2, true)
	col := bobOrg.collection(t, "")

	upd := loginBody(bob, "hijack")
	share := upd
	share["organizationId"] = bobOrg.ID
	ids := map[string]any{"ids": []string{id}}
	reqs := []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/ciphers/" + id, nil},
		{"GET", "/api/ciphers/" + id + "/details", nil},
		{"GET", "/api/ciphers/" + id + "/admin", nil},
		{"PUT", "/api/ciphers/" + id, loginBody(bob, "x")},
		{"PUT", "/api/ciphers/" + id + "/admin", loginBody(bob, "x")},
		{"PUT", "/api/ciphers/" + id + "/partial", map[string]any{"favorite": true}},
		{"PUT", "/api/ciphers/" + id + "/share", map[string]any{"cipher": share, "collectionIds": []string{col}}},
		{"PUT", "/api/ciphers/share", map[string]any{"ciphers": []any{map[string]any{"id": id, "type": 1, "name": bob.UserKey.EncryptString("x"), "organizationId": bobOrg.ID, "login": map[string]any{}}}, "collectionIds": []string{col}}},
		{"PUT", "/api/ciphers/" + id + "/collections", map[string]any{"collectionIds": []string{col}}},
		{"PUT", "/api/ciphers/" + id + "/collections_v2", map[string]any{"collectionIds": []string{col}}},
		{"PUT", "/api/ciphers/" + id + "/collections-admin", map[string]any{"collectionIds": []string{col}}},
		{"PUT", "/api/ciphers/" + id + "/delete", nil},
		{"PUT", "/api/ciphers/" + id + "/delete-admin", nil},
		{"PUT", "/api/ciphers/delete", ids},
		{"DELETE", "/api/ciphers/" + id, nil},
		{"DELETE", "/api/ciphers/" + id + "/admin", nil},
		{"DELETE", "/api/ciphers", ids},
		{"PUT", "/api/ciphers/" + id + "/restore", nil},
		{"PUT", "/api/ciphers/restore", ids},
		{"PUT", "/api/ciphers/move", map[string]any{"ids": []string{id}, "folderId": nil}},
		{"PUT", "/api/ciphers/" + id + "/archive", nil},
		{"PUT", "/api/ciphers/archive", ids},
		{"POST", "/api/ciphers/" + id + "/attachment/v2", map[string]any{"key": "2.x", "fileName": "2.x", "fileSize": "1"}},
		{"GET", "/api/ciphers/" + id + "/attachment/" + aid, nil},
		{"GET", "/api/ciphers/" + id + "/attachment/" + aid + "/admin", nil},
		{"GET", "/api/ciphers/" + id + "/attachment/" + aid + "/renew", nil},
		{"DELETE", "/api/ciphers/" + id + "/attachment/" + aid, nil},
		{"DELETE", "/api/ciphers/" + id + "/attachment/" + aid + "/admin", nil},
		{"GET", "/api/ciphers/organization-details?organizationId=" + crypto.NewUUID(), nil},
	}
	for _, rq := range reqs {
		st := bob.JSON(rq.method, rq.path, rq.body, nil)
		if is2xx(st) {
			t.Errorf("bob %s %s: %d", rq.method, rq.path, st)
		}
	}
	var got map[string]any
	alice.MustGetJSON("/api/ciphers/"+id, &got)
	if n, _ := alice.UserKey.DecryptString(got["name"].(string)); n != "mine" || got["deletedDate"] != nil ||
		got["organizationId"] != nil || got["favorite"] != false || got["archivedDate"] != nil {
		t.Fatalf("alice's cipher changed: %v", got)
	}
	if len(got["attachments"].([]any)) != 1 {
		t.Fatalf("attachment lost: %v", got["attachments"])
	}
	if _, ok := syncCiphers(t, bob)[id]; ok {
		t.Fatal("bob's sync contains alice's cipher")
	}
	// Bob's purge does not touch alice's vault.
	bob.PostJSON("/api/ciphers/purge", map[string]any{"masterPasswordHash": bob.PasswordHash()}, nil)
	alice.MustGetJSON("/api/ciphers/"+id, nil)
}

// ---- organization access matrix ----

func TestOrgAccessMatrix(t *testing.T) {
	srv := testutil.NewServer(t)
	owner := srv.NewUser("owner@example.com")
	writer := srv.NewUser("writer@example.com")
	reader := srv.NewUser("reader@example.com")
	hider := srv.NewUser("hider@example.com")
	grouped := srv.NewUser("grouped@example.com")
	groupAll := srv.NewUser("groupall@example.com")
	plain := srv.NewUser("plain@example.com")
	accessAll := srv.NewUser("accessall@example.com")
	revoked := srv.NewUser("revoked@example.com")
	invited := srv.NewUser("invited@example.com")
	outsider := srv.NewUser("outsider@example.com")

	o := newOrg(t, srv)
	o.member(t, owner, 0, 2, false)
	o.member(t, writer, 2, 2, false)
	o.member(t, reader, 2, 2, false)
	o.member(t, hider, 2, 2, false)
	gm := o.member(t, grouped, 2, 2, false)
	gam := o.member(t, groupAll, 2, 2, false)
	o.member(t, plain, 2, 2, false)
	o.member(t, accessAll, 2, 2, true)
	o.member(t, revoked, 2, -1, true)
	o.member(t, invited, 2, 0, true)

	c1 := o.collection(t, "")
	c2 := o.collection(t, "")
	o.grant(t, writer, c1, false, false, false)
	o.grant(t, reader, c1, true, false, false)
	o.grant(t, hider, c1, false, true, false)
	o.grant(t, revoked, c1, false, false, false)
	o.grant(t, invited, c1, false, false, false)
	g := o.group(t, false, gm)
	o.groupGrant(t, g, c1, false, false)
	o.group(t, true, gam)

	id := orgCipher(t, owner, o.ID, c1)

	type want struct {
		see, edit, viewPw, del bool
	}
	cases := []struct {
		name string
		c    *testutil.Client
		w    want
	}{
		{"owner", owner, want{true, true, true, true}},
		{"writer", writer, want{true, true, true, true}},
		{"reader", reader, want{true, false, true, false}},
		{"hide passwords", hider, want{true, true, false, true}},
		{"group", grouped, want{true, true, true, true}},
		{"group access all", groupAll, want{true, true, true, true}},
		{"access all", accessAll, want{true, true, true, true}},
		{"no collection", plain, want{}},
		{"revoked", revoked, want{}},
		{"invited", invited, want{}},
		{"outsider", outsider, want{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got map[string]any
			st := tc.c.GetJSON("/api/ciphers/"+id, &got)
			if (st == http.StatusOK) != tc.w.see {
				t.Fatalf("get: %d", st)
			}
			s, inSync := syncCiphers(t, tc.c)[id]
			// Like upstream, sync lists organization items through
			// collection access (or access_all), not through the owner role.
			if inSync != (tc.w.see && tc.c != owner) {
				t.Fatalf("sync visibility %v", inSync)
			}
			if tc.w.see {
				if inSync && (s["edit"] != tc.w.edit || s["viewPassword"] != tc.w.viewPw) {
					t.Fatalf("sync flags %v/%v", s["edit"], s["viewPassword"])
				}
				if got["edit"] != tc.w.edit || got["viewPassword"] != tc.w.viewPw {
					t.Fatalf("flags: get %v/%v", got["edit"], got["viewPassword"])
				}
				perms := got["permissions"].(map[string]any)
				if perms["delete"] != tc.w.del {
					t.Fatalf("permissions.delete %v", perms["delete"])
				}
			}
			body := loginBody(owner, "changed by "+tc.name)
			body["organizationId"] = o.ID
			st = tc.c.PutJSON("/api/ciphers/"+id, body, nil)
			if is2xx(st) != tc.w.edit {
				t.Fatalf("update: %d", st)
			}
			// Soft delete then restore, to keep the cipher for the next case.
			st = tc.c.PutJSON("/api/ciphers/"+id+"/delete", nil, nil)
			if is2xx(st) != tc.w.del {
				t.Fatalf("soft delete: %d", st)
			}
			if is2xx(st) {
				owner.MustPutJSON("/api/ciphers/"+id+"/restore", nil, nil)
			}
		})
	}

	// Members cannot put items into collections they cannot write to.
	t.Run("no create into foreign collection", func(t *testing.T) {
		body := loginBody(writer, "x")
		body["organizationId"] = o.ID
		for _, c := range []*testutil.Client{reader, writer, plain} {
			if st := c.PostJSON("/api/ciphers/create", map[string]any{"cipher": body, "collectionIds": []string{c2}}, nil); st != http.StatusBadRequest {
				t.Fatalf("%s create into c2: %d", c.Email, st)
			}
		}
		if st := reader.PostJSON("/api/ciphers/create", map[string]any{"cipher": body, "collectionIds": []string{c1}}, nil); st != http.StatusBadRequest {
			t.Fatalf("reader create into read-only c1: %d", st)
		}
		if st := outsider.PostJSON("/api/ciphers/create", map[string]any{"cipher": body, "collectionIds": []string{c1}}, nil); st != http.StatusBadRequest {
			t.Fatalf("outsider create: %d", st)
		}
	})
	t.Run("no share into foreign collection", func(t *testing.T) {
		pid := createCipher(t, writer, "personal")["id"].(string)
		body := loginBody(writer, "x")
		body["organizationId"] = o.ID
		if st := writer.PutJSON("/api/ciphers/"+pid+"/share", map[string]any{"cipher": body, "collectionIds": []string{c2}}, nil); st != http.StatusBadRequest {
			t.Fatalf("share into c2: %d", st)
		}
		other := newOrg(t, srv)
		oc := other.collection(t, "")
		body["organizationId"] = other.ID
		if st := writer.PutJSON("/api/ciphers/"+pid+"/share", map[string]any{"cipher": body, "collectionIds": []string{oc}}, nil); st != http.StatusBadRequest {
			t.Fatalf("share into foreign org: %d", st)
		}
		body["organizationId"] = o.ID
		var out map[string]any
		writer.MustPutJSON("/api/ciphers/"+pid+"/share", map[string]any{"cipher": body, "collectionIds": []string{c1}}, &out)
		if out["organizationId"] != o.ID {
			t.Fatalf("share: %v", out)
		}
	})
	t.Run("collections update ignores unwritable", func(t *testing.T) {
		var out map[string]any
		writer.MustPutJSON("/api/ciphers/"+id+"/collections_v2", map[string]any{"collectionIds": []string{c1, c2}}, &out)
		cipher := out["cipher"].(map[string]any)
		cols := cipher["collectionIds"].([]any)
		if len(cols) != 1 || cols[0] != c1 {
			t.Fatalf("writer added c2: %v", cols)
		}
		if st := reader.PutJSON("/api/ciphers/"+id+"/collections", map[string]any{"collectionIds": []string{}}, nil); st != http.StatusBadRequest {
			t.Fatalf("reader changed collections: %d", st)
		}
		if st := writer.PutJSON("/api/ciphers/"+id+"/collections-admin", map[string]any{"collectionIds": []string{c1, c2}}, nil); is2xx(st) {
			t.Fatalf("admin route for user: %d", st)
		}
		owner.MustPutJSON("/api/ciphers/"+id+"/collections-admin", map[string]any{"collectionIds": []string{c1, c2}}, &out)
		if len(out["collectionIds"].([]any)) != 2 {
			t.Fatalf("owner: %v", out["collectionIds"])
		}
	})
	t.Run("org details", func(t *testing.T) {
		var out struct{ Data []map[string]any }
		owner.MustGetJSON("/api/ciphers/organization-details?organizationId="+o.ID, &out)
		if len(out.Data) == 0 {
			t.Fatal("owner sees nothing")
		}
		for _, c := range []*testutil.Client{writer, plain, outsider, revoked} {
			if st := c.GetJSON("/api/ciphers/organization-details?organizationId="+o.ID, nil); is2xx(st) {
				t.Fatalf("%s org details: %d", c.Email, st)
			}
		}
		if st := writer.GetJSON("/api/ciphers/"+id+"/admin", nil); is2xx(st) {
			t.Fatalf("writer admin get: %d", st)
		}
		owner.MustGetJSON("/api/ciphers/"+id+"/admin", nil)
	})
	t.Run("org purge owner only", func(t *testing.T) {
		if st := accessAll.PostJSON("/api/ciphers/purge?organizationId="+o.ID, map[string]any{"masterPasswordHash": accessAll.PasswordHash()}, nil); is2xx(st) {
			t.Fatalf("non-owner purge: %d", st)
		}
		if st := owner.PostJSON("/api/ciphers/purge?organizationId="+o.ID, map[string]any{"masterPasswordHash": "wrong"}, nil); is2xx(st) {
			t.Fatalf("wrong password purge: %d", st)
		}
		owner.MustGetJSON("/api/ciphers/"+id, nil)
		if st := owner.PostJSON("/api/ciphers/purge?organizationId="+o.ID, map[string]any{"masterPasswordHash": owner.PasswordHash()}, nil); !is2xx(st) {
			t.Fatalf("owner purge: %d", st)
		}
		if st := owner.GetJSON("/api/ciphers/"+id, nil); st != http.StatusNotFound {
			t.Fatalf("after purge: %d", st)
		}
	})
}

// An item in a member's My Items collection is not reachable through
// organization-wide access of others.
func TestMyItemsCollection(t *testing.T) {
	srv := testutil.NewServer(t)
	owner := srv.NewUser("owner@example.com")
	member := srv.NewUser("member@example.com")
	o := newOrg(t, srv)
	o.member(t, owner, 0, 2, false)
	o.member(t, member, 2, 2, false)
	mine := o.collection(t, member.UserID)
	o.grant(t, member, mine, false, false, true)
	id := orgCipher(t, member, o.ID, mine)
	if _, ok := syncCiphers(t, owner)[id]; ok {
		t.Fatal("owner sees member's My Items item in sync")
	}
	if _, ok := syncCiphers(t, member)[id]; !ok {
		t.Fatal("member does not see own item")
	}
	body := loginBody(owner, "x")
	body["organizationId"] = o.ID
	if st := owner.PostJSON("/api/ciphers/create", map[string]any{"cipher": body, "collectionIds": []string{mine}}, nil); is2xx(st) {
		t.Fatalf("owner wrote into member's My Items: %d", st)
	}
}

// apiOrg creates an organization through the orgs API, owned by owner, and
// returns its id and key.
func apiOrg(t *testing.T, owner *testutil.Client) (string, testutil.SymmetricKey) {
	t.Helper()
	k := testutil.NewSymmetricKey()
	wrapped, err := testutil.RSAEncrypt(owner.PublicKey, k.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	rk := testutil.NewRSAKey()
	var out map[string]any
	if st := owner.PostJSON("/api/organizations", map[string]any{
		"name": "Org", "billingEmail": owner.Email, "collectionName": k.EncryptString("Default"), "key": wrapped,
		"keys": map[string]any{"publicKey": testutil.PublicKeyB64(rk), "encryptedPrivateKey": k.Encrypt(testutil.PrivateKeyDER(rk))},
	}, &out); st != http.StatusOK {
		t.Fatalf("create org: %d %v", st, out)
	}
	return out["id"].(string), k
}

// apiMember invites u into the organization with type typ and confirms them,
// all through the orgs API.
func apiMember(t *testing.T, srv *testutil.Server, owner *testutil.Client, orgID string, key testutil.SymmetricKey, u *testutil.Client, typ int) {
	t.Helper()
	p := "/api/organizations/" + orgID
	if st, msg := owner.ErrorMessage("POST", p+"/users/invite", map[string]any{"emails": []string{u.Email}, "type": typ,
		"collections": []any{}, "groups": []any{}}); st != http.StatusOK {
		t.Fatalf("invite: %d %s", st, msg)
	}
	var id string
	if err := srv.Deps.Store.DB().QueryRow(`SELECT uuid FROM users_organizations WHERE user_uuid=? AND org_uuid=?`, u.UserID, orgID).Scan(&id); err != nil {
		t.Fatal(err)
	}
	var token any
	if srv.Config.MailEnabled() {
		mail, ok := srv.Mailer.Last("OrgInvite", u.Email)
		if !ok {
			t.Fatal("no invite mail")
		}
		token = mail.Args["token"]
	} else {
		// Without mail the inviter hands the invitation link over.
		var link map[string]any
		owner.MustGetJSON(p+"/users/"+id+"/invite-link", &link)
		lu, err := neturl.Parse(link["loginUrl"].(string))
		if err != nil {
			t.Fatal(err)
		}
		q, err := neturl.ParseQuery(strings.TrimPrefix(lu.EscapedFragment(), "/accept-organization/?"))
		if err != nil {
			t.Fatal(err)
		}
		token = q.Get("token")
	}
	if st, msg := u.ErrorMessage("POST", p+"/users/"+id+"/accept", map[string]any{"token": token}); st != http.StatusOK {
		t.Fatalf("accept: %d %s", st, msg)
	}
	wrapped, err := testutil.RSAEncrypt(u.PublicKey, key.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if st, msg := owner.ErrorMessage("POST", p+"/users/"+id+"/confirm", map[string]any{"key": wrapped}); st != http.StatusOK {
		t.Fatalf("confirm: %d %s", st, msg)
	}
}

// The personal ownership policy ("Remove individual vault", type 5) through
// the real orgs policy provider: enabled through the API, it keeps members
// from creating or importing personal items; owners and admins are exempt,
// like upstream.
func TestPersonalOwnershipPolicy(t *testing.T) {
	srv := testutil.NewServer(t)
	owner := srv.NewUser("owner@example.com")
	admin := srv.NewUser("admin@example.com")
	member := srv.NewUser("member@example.com")
	outsider := srv.NewUser("outsider@example.com")
	orgID, key := apiOrg(t, owner)
	apiMember(t, srv, owner, orgID, key, admin, 1)
	apiMember(t, srv, owner, orgID, key, member, 2)

	setPolicy := func(enabled bool) {
		t.Helper()
		if st, msg := owner.ErrorMessage("PUT", "/api/organizations/"+orgID+"/policies/5",
			map[string]any{"enabled": enabled, "data": nil}); st != http.StatusOK {
			t.Fatalf("policy: %d %s", st, msg)
		}
	}
	importBody := func(c *testutil.Client) map[string]any {
		return map[string]any{"ciphers": []any{loginBody(c, "imported")}, "folders": []any{}, "folderRelationships": []any{}}
	}
	if !is2xx(member.PostJSON("/api/ciphers", loginBody(member, "before"), nil)) {
		t.Fatal("personal cipher refused without the policy")
	}
	setPolicy(true)
	if on, err := srv.Deps.Hooks.Policies().Applies(t.Context(), member.UserID, app.PolicyPersonalOwnership); err != nil || !on {
		t.Fatalf("policy provider does not apply the policy: %v %v", on, err)
	}
	if st := member.PostJSON("/api/ciphers", loginBody(member, "x"), nil); st != http.StatusBadRequest {
		t.Fatalf("member created a personal cipher despite the policy: %d", st)
	}
	if st := member.PostJSON("/api/ciphers/create", map[string]any{"cipher": loginBody(member, "x"), "collectionIds": []string{}}, nil); st != http.StatusBadRequest {
		t.Fatalf("member created a personal cipher (create route) despite the policy: %d", st)
	}
	if st := member.PostJSON("/api/ciphers/import", importBody(member), nil); st != http.StatusBadRequest {
		t.Fatalf("member imported personal items despite the policy: %d", st)
	}
	for _, c := range []*testutil.Client{owner, admin, outsider} {
		if st := c.PostJSON("/api/ciphers", loginBody(c, "x"), nil); !is2xx(st) {
			t.Fatalf("%s (exempt or not a member) refused: %d", c.Email, st)
		}
		if st := c.PostJSON("/api/ciphers/import", importBody(c), nil); !is2xx(st) {
			t.Fatalf("%s import refused: %d", c.Email, st)
		}
	}
	setPolicy(false)
	if st := member.PostJSON("/api/ciphers", loginBody(member, "after"), nil); !is2xx(st) {
		t.Fatalf("personal cipher refused after disabling the policy: %d", st)
	}
}

// ---- sync and domains ----

func TestSyncShape(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	createCipher(t, alice, "x")
	var out map[string]any
	alice.MustGetJSON("/api/sync", &out)
	for _, k := range []string{"profile", "folders", "ciphers", "collections", "policies", "sends", "domains", "userDecryption"} {
		if _, ok := out[k]; !ok {
			t.Errorf("sync lacks %s", k)
		}
	}
	if out["object"] != "sync" || out["domains"] == nil {
		t.Fatalf("sync: %v", out["object"])
	}
	alice.MustGetJSON("/api/sync?excludeDomains=true", &out)
	if out["domains"] != nil {
		t.Fatal("excludeDomains ignored")
	}
}

func TestSSHKeysHiddenFromOldClients(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	var c map[string]any
	alice.MustPostJSON("/api/ciphers", map[string]any{
		"type": 5, "name": alice.UserKey.EncryptString("ssh"),
		"sshKey": map[string]any{"privateKey": alice.UserKey.EncryptString("p"), "publicKey": alice.UserKey.EncryptString("q"), "keyFingerprint": alice.UserKey.EncryptString("f")},
	}, &c)
	if _, ok := syncCiphers(t, alice)[c["id"].(string)]; !ok {
		t.Fatal("new client misses ssh key")
	}
	alice.ExtraHeaders.Set("Bitwarden-Client-Version", "2024.11.0")
	if _, ok := syncCiphers(t, alice)[c["id"].(string)]; ok {
		t.Fatal("old client gets ssh key")
	}
}

func TestDomains(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	var d map[string]any
	alice.MustGetJSON("/api/settings/domains", &d)
	if len(d["globalEquivalentDomains"].([]any)) == 0 {
		t.Fatal("no global domains")
	}
	alice.MustPutJSON("/api/settings/domains", map[string]any{
		"equivalentDomains": [][]string{{"a.example", "b.example"}}, "excludedGlobalEquivalentDomains": []int{0},
	}, &d)
	alice.MustGetJSON("/api/settings/domains", &d)
	if len(d["equivalentDomains"].([]any)) != 1 {
		t.Fatalf("domains: %v", d["equivalentDomains"])
	}
	excluded := false
	for _, g := range d["globalEquivalentDomains"].([]any) {
		gm := g.(map[string]any)
		if gm["type"] == float64(0) && gm["excluded"] == true {
			excluded = true
		}
	}
	if !excluded {
		t.Fatal("exclusion lost")
	}
	bob := srv.NewUser("bob@example.com")
	bob.MustGetJSON("/api/settings/domains", &d)
	if len(d["equivalentDomains"].([]any)) != 0 {
		t.Fatal("bob sees alice's domains")
	}
}

// ---- attachments ----

func multipartBody(t *testing.T, key string, data []byte) (body io.Reader, contentType string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if key != "" {
		mw.WriteField("key", key)
	}
	fw, err := mw.CreateFormFile("data", testutil.EncSym)
	if err != nil {
		t.Fatal(err)
	}
	fw.Write(data)
	mw.Close()
	return &buf, mw.FormDataContentType()
}

func upload(t *testing.T, c *testutil.Client, path, key string, data []byte) int {
	t.Helper()
	body, ct := multipartBody(t, key, data)
	c.ExtraHeaders.Set("Content-Type", ct)
	defer c.ExtraHeaders.Del("Content-Type")
	resp := c.Do("POST", path, body)
	resp.Body.Close()
	return resp.StatusCode
}

func download(t *testing.T, srv *testutil.Server, url string) (status int, body []byte) {
	t.Helper()
	resp, err := srv.Client().Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func TestAttachmentsV2(t *testing.T) {
	srv := testutil.NewServer(t)
	srv.Config.Domain = srv.URL
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	id := createCipher(t, alice, "x")["id"].(string)
	data := []byte("encrypted-bytes")

	var a map[string]any
	alice.MustPostJSON("/api/ciphers/"+id+"/attachment/v2", map[string]any{
		"key": alice.UserKey.EncryptString("k"), "fileName": alice.UserKey.EncryptString("f.txt"), "fileSize": len(data),
	}, &a)
	aid := a["attachmentId"].(string)
	url := "/api" + a["url"].(string)
	if st := upload(t, bob, url, "", data); is2xx(st) {
		t.Fatalf("bob uploaded into alice's attachment: %d", st)
	}
	if st := upload(t, alice, url, "", bytes.Repeat([]byte("x"), 3<<20)); is2xx(st) {
		t.Fatalf("oversized upload accepted: %d", st)
	}
	if st := upload(t, alice, url, "", data); !is2xx(st) {
		t.Fatalf("upload: %d", st)
	}
	if st := upload(t, alice, url, "", []byte("other")); is2xx(st) {
		t.Fatalf("re-upload accepted: %d", st)
	}

	var meta map[string]any
	alice.MustGetJSON("/api/ciphers/"+id+"/attachment/"+aid, &meta)
	dl := meta["url"].(string)
	if !strings.HasPrefix(dl, srv.URL+"/attachments/"+id+"/"+aid+"?token=") {
		t.Fatalf("download url %q", dl)
	}
	st, got := download(t, srv, dl)
	if st != http.StatusOK || !bytes.Equal(got, data) {
		t.Fatalf("download: %d %q", st, got)
	}
	// The token names one file only.
	tokAt := strings.Index(dl, "?token=")
	if tokAt < 0 {
		t.Fatalf("no token in download url %q", dl)
	}
	tok := dl[tokAt:]
	other := createCipher(t, alice, "y")["id"].(string)
	if st, _ := download(t, srv, srv.URL+"/attachments/"+other+"/"+aid+tok); st != http.StatusNotFound {
		t.Fatalf("token reused for other path: %d", st)
	}
	if st, _ := download(t, srv, srv.URL+"/attachments/"+id+"/"+aid); st != http.StatusNotFound {
		t.Fatalf("no token: %d", st)
	}
	srv.Clock.Advance(2 * time.Minute)
	if st, _ := download(t, srv, dl); st != http.StatusNotFound {
		t.Fatalf("expired token: %d", st)
	}

	if st := alice.Delete("/api/ciphers/"+id+"/attachment/"+aid, nil); !is2xx(st) {
		t.Fatalf("delete: %d", st)
	}
	if st := alice.GetJSON("/api/ciphers/"+id+"/attachment/"+aid, nil); st != http.StatusNotFound {
		t.Fatalf("after delete: %d", st)
	}
}

func TestAttachmentLegacyAndLimits(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.UserAttachmentLimit = 100 })
	alice := srv.NewUser("alice@example.com")
	id := createCipher(t, alice, "x")["id"].(string)
	if st := upload(t, alice, "/api/ciphers/"+id+"/attachment", alice.UserKey.EncryptString("k"), bytes.Repeat([]byte("a"), 60)); !is2xx(st) {
		t.Fatalf("legacy upload: %d", st)
	}
	if st := upload(t, alice, "/api/ciphers/"+id+"/attachment", alice.UserKey.EncryptString("k"), bytes.Repeat([]byte("a"), 60)); is2xx(st) {
		t.Fatalf("upload over the limit: %d", st)
	}
	if st := upload(t, alice, "/api/ciphers/"+id+"/attachment", "", []byte("a")); is2xx(st) {
		t.Fatalf("upload without key: %d", st)
	}
	if st := alice.PostJSON("/api/ciphers/"+id+"/attachment/v2", map[string]any{"key": testutil.EncSym, "fileName": testutil.EncSym, "fileSize": 50}, nil); is2xx(st) {
		t.Fatalf("v2 announce over the limit: %d", st)
	}
	var c map[string]any
	alice.MustGetJSON("/api/ciphers/"+id, &c)
	if n := len(c["attachments"].([]any)); n != 1 {
		t.Fatalf("attachments: %d", n)
	}
	// Deleting the cipher removes the file; deleting the account too.
	if st := alice.PostJSON("/api/ciphers/purge", map[string]any{"masterPasswordHash": alice.PasswordHash()}, nil); !is2xx(st) {
		t.Fatalf("purge: %d", st)
	}
	if st := alice.GetJSON("/api/ciphers/"+id, nil); st != http.StatusNotFound {
		t.Fatalf("after purge: %d", st)
	}
}

// ---- import ----

func TestImportPersonal(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	req := map[string]any{
		"ciphers":             []any{loginBody(alice, "a"), loginBody(alice, "b")},
		"folders":             []any{map[string]any{"name": alice.UserKey.EncryptString("imported")}},
		"folderRelationships": []any{map[string]any{"key": 1, "value": 0}, map[string]any{"key": 7, "value": 9}},
	}
	if st := alice.PostJSON("/api/ciphers/import", req, nil); !is2xx(st) {
		t.Fatalf("import: %d", st)
	}
	cs := syncCiphers(t, alice)
	if len(cs) != 2 {
		t.Fatalf("imported %d", len(cs))
	}
	foldered := 0
	for _, c := range cs {
		if c["folderId"] != nil {
			foldered++
		}
	}
	if foldered != 1 {
		t.Fatalf("folder relation: %d", foldered)
	}
	bad := map[string]any{"ciphers": []any{loginBody(alice, "c"), map[string]any{"type": 1}}}
	if st := alice.PostJSON("/api/ciphers/import", bad, nil); st != http.StatusBadRequest {
		t.Fatalf("invalid import: %d", st)
	}
	if len(syncCiphers(t, alice)) != 2 {
		t.Fatal("partial import committed")
	}
}

func TestImportOrganization(t *testing.T) {
	srv := testutil.NewServer(t)
	owner := srv.NewUser("owner@example.com")
	user := srv.NewUser("user@example.com")
	outsider := srv.NewUser("outsider@example.com")
	o := newOrg(t, srv)
	o.member(t, owner, 0, 2, false)
	o.member(t, user, 2, 2, false)
	ro := o.collection(t, "")
	o.grant(t, user, ro, true, false, false)

	body := func(c *testutil.Client, cols []any) map[string]any {
		cb := loginBody(c, "x")
		return map[string]any{
			"ciphers": []any{cb}, "collections": cols,
			"collectionRelationships": []any{map[string]any{"key": 0, "value": 0}},
		}
	}
	path := "/api/ciphers/import-organization?organizationId=" + o.ID
	if st := outsider.PostJSON(path, body(outsider, []any{map[string]any{"name": testutil.EncSym}}), nil); is2xx(st) {
		t.Fatalf("outsider import: %d", st)
	}
	if st := user.PostJSON(path, body(user, []any{map[string]any{"name": testutil.EncSym}}), nil); is2xx(st) {
		t.Fatalf("user created collection: %d", st)
	}
	if st := user.PostJSON(path, body(user, []any{map[string]any{"name": testutil.EncSym, "id": ro}}), nil); is2xx(st) {
		t.Fatalf("user imported into read-only collection: %d", st)
	}
	if st := owner.PostJSON(path, body(owner, []any{map[string]any{"name": testutil.EncSym}}), nil); !is2xx(st) {
		t.Fatalf("owner import: %d", st)
	}
	var out struct{ Data []map[string]any }
	owner.MustGetJSON("/api/ciphers/organization-details?organizationId="+o.ID, &out)
	if len(out.Data) != 1 || len(out.Data[0]["collectionIds"].([]any)) != 1 {
		t.Fatalf("org import result: %v", out.Data)
	}
}

// ---- bulk ----

func TestBulkOperationsAllOrNothing(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	a1 := createCipher(t, alice, "1")["id"].(string)
	a2 := createCipher(t, alice, "2")["id"].(string)
	b1 := createCipher(t, bob, "b")["id"].(string)
	if st := alice.PutJSON("/api/ciphers/delete", map[string]any{"ids": []string{a1, b1}}, nil); is2xx(st) {
		t.Fatalf("bulk delete with foreign id: %d", st)
	}
	if s := syncCiphers(t, alice)[a1]; s["deletedDate"] != nil {
		t.Fatal("partial bulk delete committed")
	}
	if s := syncCiphers(t, bob)[b1]; s == nil || s["deletedDate"] != nil {
		t.Fatal("bob's cipher touched")
	}
	if st := alice.PutJSON("/api/ciphers/delete", map[string]any{"ids": []string{a1, a2}}, nil); !is2xx(st) {
		t.Fatalf("bulk soft delete: %d", st)
	}
	var out struct{ Data []map[string]any }
	alice.MustPutJSON("/api/ciphers/restore", map[string]any{"ids": []string{a1, a2}}, &out)
	if len(out.Data) != 2 {
		t.Fatalf("restore many: %v", out)
	}
	var f map[string]any
	alice.MustPostJSON("/api/folders", map[string]any{"name": alice.UserKey.EncryptString("x")}, &f)
	if st := alice.PutJSON("/api/ciphers/move", map[string]any{"ids": []string{a1, a2}, "folderId": f["id"]}, nil); !is2xx(st) {
		t.Fatalf("move: %d", st)
	}
	if st := alice.PutJSON("/api/ciphers/move", map[string]any{"ids": []string{a1, b1}, "folderId": f["id"]}, nil); is2xx(st) {
		t.Fatalf("move with foreign id: %d", st)
	}
	if s := syncCiphers(t, bob)[b1]; s["folderId"] != nil {
		t.Fatal("bob's cipher moved into alice's folder")
	}
	if st := alice.Delete("/api/ciphers", map[string]any{"ids": []string{a1, a2}}); !is2xx(st) {
		t.Fatalf("bulk delete: %d", st)
	}
	if len(syncCiphers(t, alice)) != 0 {
		t.Fatal("bulk delete incomplete")
	}
}

func TestPurgeRequiresPassword(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	id := createCipher(t, alice, "1")["id"].(string)
	if st := alice.PostJSON("/api/ciphers/purge", map[string]any{"masterPasswordHash": "nope"}, nil); is2xx(st) {
		t.Fatalf("purge with wrong password: %d", st)
	}
	alice.MustGetJSON("/api/ciphers/"+id, nil)
}

// ---- key rotation ----

func TestKeyRotation(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	c1 := createCipher(t, alice, "one")["id"].(string)
	c2 := createCipher(t, alice, "two")["id"].(string)
	var f map[string]any
	alice.MustPostJSON("/api/folders", map[string]any{"name": alice.UserKey.EncryptString("folder")}, &f)

	newKey := testutil.NewSymmetricKey()
	build := func(ciphers ...string) map[string]any {
		cs := []any{}
		for _, id := range ciphers {
			b := map[string]any{
				"id": id, "type": 1, "name": newKey.EncryptString("rotated " + id),
				"login": map[string]any{"password": newKey.EncryptString("secret")},
			}
			cs = append(cs, b)
		}
		return map[string]any{
			"oldMasterKeyAuthenticationHash": alice.PasswordHash(),
			"accountUnlockData": map[string]any{
				"masterPasswordUnlockData": map[string]any{
					"kdfType": 0, "iterations": testutil.ClientKDFIter, "email": alice.Email,
					"masterKeyAuthenticationHash": alice.PasswordHash(),
					"masterKeyEncryptedUserKey":   alice.StretchedKey.Encrypt(newKey.Bytes()),
				},
				"emergencyAccessUnlockData": []any{}, "organizationAccountRecoveryUnlockData": []any{},
				"passkeyUnlockData": []any{}, "deviceKeyUnlockData": []any{},
			},
			"accountKeys": map[string]any{
				"userKeyEncryptedAccountPrivateKey": newKey.Encrypt(testutil.PrivateKeyDER(alice.RSA)),
				"accountPublicKey":                  alice.PublicKey,
			},
			"accountData": map[string]any{
				"ciphers": cs,
				"folders": []any{map[string]any{"id": f["id"], "name": newKey.EncryptString("folder")}},
				"sends":   []any{},
			},
		}
	}
	path := "/api/accounts/key-management/rotate-user-account-keys"
	if st, msg := alice.ErrorMessage("POST", path, build(c1)); st != http.StatusBadRequest {
		t.Fatalf("incomplete rotation: %d %s", st, msg)
	}
	bad := build(c1, c2)
	bad["oldMasterKeyAuthenticationHash"] = "wrong"
	if st := alice.PostJSON(path, bad, nil); st != http.StatusBadRequest {
		t.Fatalf("wrong password: %d", st)
	}
	bad = build(c1, c2)
	bad["accountKeys"].(map[string]any)["accountPublicKey"] = testutil.PublicKeyB64(testutil.NewRSAKey())
	if st := alice.PostJSON(path, bad, nil); st != http.StatusBadRequest {
		t.Fatalf("changed public key: %d", st)
	}
	if n := len(srv.Mailer.Sent()); n != 0 {
		t.Fatalf("%d mails after refused rotations", n)
	}
	// Nothing changed so far.
	var c map[string]any
	alice.MustGetJSON("/api/ciphers/"+c1, &c)
	if _, err := alice.UserKey.DecryptString(c["name"].(string)); err != nil {
		t.Fatal("failed rotation changed data")
	}
	if st, msg := alice.ErrorMessage("POST", path, build(c1, c2)); !is2xx(st) {
		t.Fatalf("rotation: %d %s", st, msg)
	}
	if m, ok := srv.Mailer.Last("SecurityChange", alice.Email); !ok || m.Args["event"] != "keys-rotated" || len(srv.Mailer.Sent()) != 1 {
		t.Fatalf("mails after rotation: %+v", srv.Mailer.Sent())
	}
	if st := alice.GetJSON("/api/sync", nil); st != http.StatusUnauthorized {
		t.Fatalf("old token still valid: %d", st)
	}
	alice.UserKey = newKey
	alice.MustLogin()
	for id, s := range syncCiphers(t, alice) {
		if n, err := newKey.DecryptString(s["name"].(string)); err != nil || n != "rotated "+id {
			t.Fatalf("cipher %s: %q %v", id, n, err)
		}
	}
	var data map[string]any
	alice.MustGetJSON("/api/accounts/key-management/key-rotation-data", &data)
	if data["object"] != "keyRotationData" {
		t.Fatalf("rotation data: %v", data)
	}
}

func TestUnauthenticated(t *testing.T) {
	srv := testutil.NewServer(t)
	anon := srv.NewClient("anon@example.com")
	for _, p := range []string{"/api/sync", "/api/ciphers", "/api/folders", "/api/settings/domains"} {
		if st := anon.GetJSON(p, nil); st != http.StatusUnauthorized {
			t.Errorf("%s: %d", p, st)
		}
	}
}

func attachmentFiles(t *testing.T, _ *testutil.Server, c *testutil.Client, cipherID string) []string {
	t.Helper()
	var got map[string]any
	c.MustGetJSON("/api/ciphers/"+cipherID, &got)
	var names []string
	for _, a := range got["attachments"].([]any) {
		names = append(names, cipherID+"/"+a.(map[string]any)["id"].(string))
	}
	return names
}

func fileExists(srv *testutil.Server, name string) bool {
	_, err := srv.Deps.Files.Size(storage.Attachments, name)
	return err == nil
}

func TestAttachmentFilesRemoved(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	c1 := createCipher(t, alice, "1")["id"].(string)
	c2 := createCipher(t, alice, "2")["id"].(string)
	for _, id := range []string{c1, c2} {
		if st := upload(t, alice, "/api/ciphers/"+id+"/attachment", alice.UserKey.EncryptString("k"), []byte("data")); !is2xx(st) {
			t.Fatalf("upload: %d", st)
		}
	}
	f1 := attachmentFiles(t, srv, alice, c1)
	f2 := attachmentFiles(t, srv, alice, c2)
	if len(f1) != 1 || !fileExists(srv, f1[0]) || !fileExists(srv, f2[0]) {
		t.Fatal("files missing after upload")
	}
	if st := alice.Delete("/api/ciphers/"+c1, nil); !is2xx(st) {
		t.Fatalf("delete: %d", st)
	}
	if fileExists(srv, f1[0]) {
		t.Fatal("hard delete left the file")
	}
	if st := alice.Delete("/api/accounts", map[string]any{"masterPasswordHash": alice.PasswordHash()}); !is2xx(st) {
		t.Fatalf("account delete: %d", st)
	}
	if fileExists(srv, f2[0]) {
		t.Fatal("account deletion left the file")
	}
}

func TestShareManyAndAssigned(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	o := newOrg(t, srv)
	o.member(t, alice, 2, 2, false)
	col := o.collection(t, "")
	o.grant(t, alice, col, false, false, false)
	a1 := createCipher(t, alice, "1")["id"].(string)
	a2 := createCipher(t, alice, "2")["id"].(string)
	b1 := createCipher(t, bob, "b")["id"].(string)
	item := func(id string) map[string]any {
		b := loginBody(alice, id)
		b["id"], b["organizationId"] = id, o.ID
		return b
	}
	// One foreign cipher rejects the whole batch.
	if st := alice.PutJSON("/api/ciphers/share", map[string]any{"ciphers": []any{item(a1), item(b1)}, "collectionIds": []string{col}}, nil); is2xx(st) {
		t.Fatalf("share with foreign cipher: %d", st)
	}
	if s := syncCiphers(t, alice)[a1]; s["organizationId"] != nil {
		t.Fatal("partial share committed")
	}
	var out struct{ Data []map[string]any }
	alice.MustPutJSON("/api/ciphers/share", map[string]any{"ciphers": []any{item(a1), item(a2)}, "collectionIds": []string{col}}, &out)
	if len(out.Data) != 2 || out.Data[0]["object"] != "cipherMini" {
		t.Fatalf("share many: %v", out.Data)
	}
	var assigned struct{ Data []map[string]any }
	alice.MustGetJSON("/api/ciphers/organization-details/assigned?organizationId="+o.ID, &assigned)
	if len(assigned.Data) != 2 {
		t.Fatalf("assigned: %d", len(assigned.Data))
	}
	if st := bob.GetJSON("/api/ciphers/organization-details/assigned?organizationId="+o.ID, nil); is2xx(st) {
		t.Fatalf("non-member assigned: %d", st)
	}
	if s := syncCiphers(t, bob)[b1]; s["organizationId"] != nil {
		t.Fatal("bob's cipher moved")
	}
}

func TestAttachmentRenewAndAdmin(t *testing.T) {
	srv := testutil.NewServer(t)
	owner := srv.NewUser("owner@example.com")
	user := srv.NewUser("user@example.com")
	o := newOrg(t, srv)
	o.member(t, owner, 0, 2, false)
	o.member(t, user, 2, 2, false)
	col := o.collection(t, "")
	o.grant(t, user, col, true, false, false)
	id := orgCipher(t, owner, o.ID, col)

	var a map[string]any
	owner.MustPostJSON("/api/ciphers/"+id+"/attachment/v2", map[string]any{"key": testutil.EncSym, "fileName": testutil.EncSym, "fileSize": 4, "adminRequest": true}, &a)
	if a["cipherMiniResponse"] == nil {
		t.Fatalf("admin request response: %v", a)
	}
	aid := a["attachmentId"].(string)
	owner.MustGetJSON("/api/ciphers/"+id+"/attachment/"+aid+"/renew", nil)
	if st := user.GetJSON("/api/ciphers/"+id+"/attachment/"+aid+"/renew", nil); is2xx(st) {
		t.Fatalf("read-only renew: %d", st)
	}
	if st := upload(t, user, "/api"+a["url"].(string), "", []byte("data")); is2xx(st) {
		t.Fatalf("read-only member uploaded: %d", st)
	}
	if st := upload(t, owner, "/api"+a["url"].(string), "", []byte("data")); !is2xx(st) {
		t.Fatalf("upload: %d", st)
	}
	if st := owner.GetJSON("/api/ciphers/"+id+"/attachment/"+aid+"/renew", nil); is2xx(st) {
		t.Fatalf("renew after upload: %d", st)
	}
	// The read-only member may download but not delete.
	user.MustGetJSON("/api/ciphers/"+id+"/attachment/"+aid, nil)
	if st := user.Delete("/api/ciphers/"+id+"/attachment/"+aid, nil); is2xx(st) {
		t.Fatalf("read-only delete: %d", st)
	}
	if st := user.Delete("/api/ciphers/"+id+"/attachment/"+aid+"/admin", nil); is2xx(st) {
		t.Fatalf("user admin delete: %d", st)
	}
	if st := owner.Delete("/api/ciphers/"+id+"/attachment/"+aid+"/admin", nil); !is2xx(st) {
		t.Fatalf("owner admin delete: %d", st)
	}
}
