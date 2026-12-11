package vault_test

import (
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// typedBody is a login with the typed members upstream binds to models:
// DateTime, bool, enum and int members of the login, its URIs, passkeys,
// custom fields and password history. mutate changes it into a bad request.
func typedBody(c *testutil.Client, mutate func(login map[string]any, field, hist, uri, fido map[string]any)) map[string]any {
	enc := c.UserKey.EncryptString("x")
	fido := map[string]any{"credentialId": enc, "keyValue": enc, "rpId": enc, "creationDate": "2025-01-01T00:00:00.000Z"}
	uri := map[string]any{"uri": enc, "match": 3}
	field := map[string]any{"type": 3, "name": enc, "value": enc, "linkedId": 100}
	hist := map[string]any{"password": enc, "lastUsedDate": "2026-01-01T00:00:00.000Z"}
	login := map[string]any{"username": enc, "passwordRevisionDate": "2026-01-01T00:00:00Z", "autofillOnPageLoad": true,
		"httpAuthenticationEnabled": false}
	if mutate != nil {
		mutate(login, field, hist, uri, fido)
	}
	login["uris"] = []any{uri}
	login["fido2Credentials"] = []any{fido}
	return map[string]any{"type": 1, "name": enc, "login": login, "fields": []any{field}, "passwordHistory": []any{hist}}
}

// Every typed member that upstream binds is checked for type and range on
// create; the well-formed spellings clients send are accepted.
func TestCipherTypedMembers(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	type mut = func(login, field, hist, uri, fido map[string]any)
	cases := []struct {
		name   string
		mutate mut
		ok     bool
	}{
		{"all well-formed", nil, true},
		{"nulls", func(l, f, h, u, g map[string]any) {
			l["passwordRevisionDate"], l["autofillOnPageLoad"], u["match"], f["linkedId"], g["creationDate"] = nil, nil, nil, nil, nil
		}, true},
		{"numeric strings of enums", func(l, f, h, u, g map[string]any) { u["match"], f["type"] = "2", "1" }, true},
		{"date without zone", func(l, f, h, u, g map[string]any) { g["creationDate"] = "2025-01-01T00:00:00.123" }, true},
		{"fido2 creationDate text", func(l, f, h, u, g map[string]any) { g["creationDate"] = "not-a-date" }, false},
		{"fido2 creationDate object", func(l, f, h, u, g map[string]any) { g["creationDate"] = map[string]any{"a": 1} }, false},
		{"fido2 creationDate number", func(l, f, h, u, g map[string]any) { g["creationDate"] = 1735689600 }, false},
		{"passwordRevisionDate object", func(l, f, h, u, g map[string]any) { l["passwordRevisionDate"] = map[string]any{"not": "a date"} }, false},
		{"passwordRevisionDate text", func(l, f, h, u, g map[string]any) { l["passwordRevisionDate"] = "yesterday" }, false},
		{"autofillOnPageLoad text", func(l, f, h, u, g map[string]any) { l["autofillOnPageLoad"] = "sometimes" }, false},
		{"autofillOnPageLoad number", func(l, f, h, u, g map[string]any) { l["autofillOnPageLoad"] = 1 }, false},
		{"httpAuthenticationEnabled text", func(l, f, h, u, g map[string]any) { l["httpAuthenticationEnabled"] = "yes" }, false},
		{"uri match out of range", func(l, f, h, u, g map[string]any) { u["match"] = 6 }, false},
		{"uri match negative", func(l, f, h, u, g map[string]any) { u["match"] = -1 }, false},
		{"uri match fraction", func(l, f, h, u, g map[string]any) { u["match"] = 1.5 }, false},
		{"uri match text", func(l, f, h, u, g map[string]any) { u["match"] = "domain" }, false},
		{"uri match object", func(l, f, h, u, g map[string]any) { u["match"] = map[string]any{} }, false},
		{"field type out of range", func(l, f, h, u, g map[string]any) { f["type"] = 4 }, false},
		{"field type text", func(l, f, h, u, g map[string]any) { f["type"] = "hidden" }, false},
		{"field linkedId object", func(l, f, h, u, g map[string]any) { f["linkedId"] = map[string]any{"x": 1} }, false},
		{"field linkedId text", func(l, f, h, u, g map[string]any) { f["linkedId"] = "abc" }, false},
		{"field linkedId fraction", func(l, f, h, u, g map[string]any) { f["linkedId"] = 1.5 }, false},
		{"field linkedId too large", func(l, f, h, u, g map[string]any) { f["linkedId"] = int64(1) << 40 }, false},
		{"history lastUsedDate text", func(l, f, h, u, g map[string]any) { h["lastUsedDate"] = "never" }, false},
		{"history lastUsedDate object", func(l, f, h, u, g map[string]any) { h["lastUsedDate"] = []any{} }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := alice.PostJSON("/api/ciphers", typedBody(alice, tc.mutate), nil)
			if is2xx(st) != tc.ok {
				t.Errorf("status %d, accepted = %v", st, tc.ok)
			}
		})
	}
	// A secure note's type is Generic.
	enc := alice.UserKey.EncryptString("x")
	for typ, ok := range map[any]bool{0: true, nil: true, "0": true, 1: false, "x": false, true: false} {
		st := alice.PostJSON("/api/ciphers", map[string]any{"type": 2, "name": enc, "secureNote": map[string]any{"type": typ}}, nil)
		if is2xx(st) != ok {
			t.Errorf("secure note type %v: %d", typ, st)
		}
	}
	// Pascal case and duplicate spellings are checked like the camel case one.
	b := typedBody(alice, nil)
	b["login"].(map[string]any)["PasswordRevisionDate"] = "nope"
	if st := alice.PostJSON("/api/ciphers", b, nil); is2xx(st) {
		t.Errorf("a second spelling of the key skipped the check: %d", st)
	}
}

// The values of a plain collection editor reach every member's sync, so
// every write path that stores a cipher checks them: create (plain, org,
// admin), update (plain, admin), share, bulk share, import, organization
// import and key rotation.
func TestCipherTypedMembersEveryWritePath(t *testing.T) {
	srv := testutil.NewServer(t)
	owner := srv.NewUser("owner@example.com")
	editor := srv.NewUser("editor@example.com")
	o := newOrg(t, srv)
	o.member(t, owner, 0, 2, true)
	o.member(t, editor, 2, 2, false)
	col := o.collection(t, "")
	o.grant(t, editor, col, false, false, false)
	orgCipherID := orgCipher(t, editor, o.ID, col)
	personal := createCipher(t, editor, "personal")["id"].(string)
	ownerCipher := orgCipher(t, owner, o.ID, col)

	bad := func(c *testutil.Client, org any) map[string]any {
		b := typedBody(c, func(l, f, h, u, g map[string]any) { g["creationDate"] = "not-a-date" })
		b["organizationId"] = org
		return b
	}
	good := func(c *testutil.Client, org any) map[string]any {
		b := typedBody(c, nil)
		b["organizationId"] = org
		return b
	}

	reqs := []struct {
		name, method, path string
		who                *testutil.Client
		body               func(c *testutil.Client, org any) any
	}{
		{"create", "POST", "/api/ciphers", editor, func(c *testutil.Client, _ any) any { return bad(c, nil) }},
		{"create with collections", "POST", "/api/ciphers/create", editor, func(c *testutil.Client, org any) any {
			return map[string]any{"cipher": bad(c, org), "collectionIds": []string{col}}
		}},
		{"create admin", "POST", "/api/ciphers/admin", owner, func(c *testutil.Client, org any) any {
			return map[string]any{"cipher": bad(c, org), "collectionIds": []string{col}}
		}},
		{"update", "PUT", "/api/ciphers/" + orgCipherID, editor, func(c *testutil.Client, org any) any { return bad(c, org) }},
		{"update admin", "PUT", "/api/ciphers/" + ownerCipher + "/admin", owner, func(c *testutil.Client, org any) any { return bad(c, org) }},
		{"share", "PUT", "/api/ciphers/" + personal + "/share", editor, func(c *testutil.Client, org any) any {
			return map[string]any{"cipher": bad(c, org), "collectionIds": []string{col}}
		}},
		{"bulk share", "PUT", "/api/ciphers/share", editor, func(c *testutil.Client, org any) any {
			return map[string]any{"ciphers": []any{withID(bad(c, org), personal)}, "collectionIds": []string{col}}
		}},
		{"import", "POST", "/api/ciphers/import", editor, func(c *testutil.Client, _ any) any {
			return map[string]any{"ciphers": []any{bad(c, nil)}, "folders": []any{}, "folderRelationships": []any{}}
		}},
		{"organization import", "POST", "/api/ciphers/import-organization?organizationId=" + o.ID, owner, func(c *testutil.Client, org any) any {
			return map[string]any{"ciphers": []any{bad(c, org)}, "collections": []any{map[string]any{"name": testutil.EncSym}},
				"collectionRelationships": []any{map[string]any{"key": 0, "value": 0}}}
		}},
	}
	for _, rq := range reqs {
		t.Run(rq.name, func(t *testing.T) {
			var org any = o.ID
			if rq.name == "create" || rq.name == "import" {
				org = nil
			}
			if st := rq.who.JSON(rq.method, rq.path, rq.body(rq.who, org), nil); is2xx(st) {
				t.Errorf("malformed typed members accepted: %d", st)
			}
		})
	}
	// The same requests with well-formed values pass, so the refusals above
	// are about the values.
	if st := editor.PutJSON("/api/ciphers/"+orgCipherID, good(editor, o.ID), nil); !is2xx(st) {
		t.Errorf("well-formed update refused: %d", st)
	}
	if st := owner.PostJSON("/api/ciphers/import-organization?organizationId="+o.ID, map[string]any{
		"ciphers": []any{good(owner, o.ID)}, "collections": []any{map[string]any{"name": testutil.EncSym}},
		"collectionRelationships": []any{map[string]any{"key": 0, "value": 0}}}, nil); !is2xx(st) {
		t.Errorf("well-formed organization import refused: %d", st)
	}

	// Key rotation re-uploads every cipher.
	alice := srv.NewUser("alice@example.com")
	id := createCipher(t, alice, "one")["id"].(string)
	rot := rotationBody(alice, testutil.NewSymmetricKey(), []string{id}, nil)
	login := rot["accountData"].(map[string]any)["ciphers"].([]any)[0].(map[string]any)["login"].(map[string]any)
	login["autofillOnPageLoad"] = "sometimes"
	if st, msg := alice.ErrorMessage("POST", rotatePath, rot); is2xx(st) {
		t.Errorf("rotation with a malformed typed member: %d %s", st, msg)
	}
}

// A row written before the typed members were validated must not break the
// clients of every member: the sync renders what a client can parse.
func TestSyncNormalisesStoredMalformedTypedMembers(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	id := createCipher(t, alice, "one")["id"].(string)
	exec(t, srv, `UPDATE ciphers SET data=?, fields=?, password_history=? WHERE uuid=?`,
		`{"username":"2.a","passwordRevisionDate":{"not":"a date"},"autofillOnPageLoad":"sometimes","httpAuthenticationEnabled":3,`+
			`"uris":[{"uri":"2.a","match":{"x":1}},{"uri":"2.a","match":"3"},{"uri":"2.a","match":9}],`+
			`"fido2Credentials":[{"credentialId":"2.a","creationDate":"not-a-date"},{"credentialId":"2.a","creationDate":"2025-02-03T04:05:06Z"}]}`,
		`[{"type":"banana","name":"2.a","value":"2.b","linkedId":{"x":1}},{"type":3,"name":"2.a","value":"2.b","linkedId":7},{"type":"7","name":"2.a"}]`,
		`[{"password":"2.a","lastUsedDate":{"x":1}},{"password":"2.a","lastUsedDate":"2025-02-03T04:05:06Z"}]`, id)

	c := syncCiphers(t, alice)[id]
	login := c["login"].(map[string]any)
	for _, k := range []string{"passwordRevisionDate", "autofillOnPageLoad", "httpAuthenticationEnabled"} {
		if login[k] != nil {
			t.Errorf("login.%s = %v, want null", k, login[k])
		}
	}
	uris := login["uris"].([]any)
	if uris[0].(map[string]any)["match"] != nil || uris[1].(map[string]any)["match"] != float64(3) || uris[2].(map[string]any)["match"] != nil {
		t.Errorf("uri matches = %v", uris)
	}
	fido := login["fido2Credentials"].([]any)
	if fido[0].(map[string]any)["creationDate"] != nil || fido[1].(map[string]any)["creationDate"] != "2025-02-03T04:05:06.000000Z" {
		t.Errorf("fido2 creation dates = %v", fido)
	}
	fields := c["fields"].([]any)
	if f := fields[0].(map[string]any); f["type"] != float64(1) || f["linkedId"] != nil {
		t.Errorf("field 0 = %v", f)
	}
	if f := fields[1].(map[string]any); f["type"] != float64(3) || f["linkedId"] != float64(7) {
		t.Errorf("field 1 = %v", f)
	}
	if f := fields[2].(map[string]any); f["type"] != float64(1) {
		t.Errorf("field 2 = %v", f)
	}
	hist := c["passwordHistory"].([]any)
	if hist[0].(map[string]any)["lastUsedDate"] != "1970-01-01T00:00:00.000000Z" || hist[1].(map[string]any)["lastUsedDate"] != "2025-02-03T04:05:06.000000Z" {
		t.Errorf("history = %v", hist)
	}
}
