package vault_test

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// richLoginBody is an organization login with every part that clients hide
// from hide-passwords members: password, TOTP, passkey, a hidden custom
// field and password history, plus visible parts.
func richLoginBody(c *testutil.Client, orgID, tag string) map[string]any {
	enc := func(s string) string { return c.UserKey.EncryptString(tag + s) }
	return map[string]any{
		"type":           1,
		"organizationId": orgID,
		"name":           enc("name"),
		"login": map[string]any{
			"username": enc("user"),
			"password": enc("password"),
			"totp":     enc("otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"),
			"fido2Credentials": []any{map[string]any{
				"credentialId": enc("cred"), "keyValue": enc("pk"), "rpId": enc("example.com"),
			}},
			"uris": []any{map[string]any{"uri": enc("https://example.com"), "match": nil}},
		},
		"fields": []any{
			map[string]any{"type": 0, "name": enc("visible"), "value": enc("v")},
			map[string]any{"type": 1, "name": enc("hidden"), "value": enc("h")},
			map[string]any{"type": 2, "name": enc("flag"), "value": enc("true")},
		},
		"passwordHistory": []any{map[string]any{"password": enc("old"), "lastUsedDate": "2026-01-01T00:00:00.000Z"}},
	}
}

func hiddenParts(c map[string]any) map[string]any {
	login, _ := c["login"].(map[string]any)
	var hiddenFields []any
	if fs, ok := c["fields"].([]any); ok {
		for _, f := range fs {
			if f.(map[string]any)["type"] == float64(1) {
				hiddenFields = append(hiddenFields, f)
			}
		}
	}
	return map[string]any{
		"password": login["password"], "totp": login["totp"], "fido2Credentials": login["fido2Credentials"],
		"hiddenFields": hiddenFields, "passwordHistory": c["passwordHistory"],
	}
}

type hideSetup struct {
	srv          *testutil.Server
	owner, hider *testutil.Client
	org          *org
	col, id      string
}

func newHideSetup(t *testing.T, viaGroup bool) *hideSetup {
	t.Helper()
	srv := testutil.NewServer(t)
	s := &hideSetup{srv: srv, owner: srv.NewUser("owner@example.com"), hider: srv.NewUser("hider@example.com"), org: newOrg(t, srv)}
	s.org.member(t, s.owner, 0, 2, false)
	mid := s.org.member(t, s.hider, 2, 2, false)
	s.col = s.org.collection(t, "")
	if viaGroup {
		g := s.org.group(t, false, mid)
		s.org.groupGrant(t, g, s.col, false, true)
	} else {
		s.org.grant(t, s.hider, s.col, false, true, false)
	}
	var out map[string]any
	if st := s.owner.PostJSON("/api/ciphers/create", map[string]any{
		"cipher": richLoginBody(s.owner, s.org.ID, "orig-"), "collectionIds": []string{s.col}}, &out); st != http.StatusOK {
		t.Fatalf("create: %d", st)
	}
	s.id = out["id"].(string)
	return s
}

func (s *hideSetup) stored(t *testing.T) map[string]any {
	t.Helper()
	var c map[string]any
	s.owner.MustGetJSON("/api/ciphers/"+s.id, &c)
	return c
}

// A member with "can edit, except passwords" edits the item through every
// cipher write route: visible changes stick, the hidden parts stay as they
// were whatever the request carried (attacker values, nulls, nothing).
func TestHidePasswordsEditorKeepsHiddenParts(t *testing.T) {
	routes := []struct{ method, path string }{
		{http.MethodPut, "/api/ciphers/%s"},
		{http.MethodPost, "/api/ciphers/%s"},
	}
	for _, viaGroup := range []bool{false, true} {
		for _, rt := range routes {
			name := rt.method
			if viaGroup {
				name += "/group"
			}
			t.Run(name, func(t *testing.T) {
				s := newHideSetup(t, viaGroup)
				before := hiddenParts(s.stored(t))

				var seen map[string]any
				s.hider.MustGetJSON("/api/ciphers/"+s.id, &seen)
				if seen["viewPassword"] != false || seen["edit"] != true {
					t.Fatalf("setup: viewPassword=%v edit=%v", seen["viewPassword"], seen["edit"])
				}

				// Attacker-chosen hidden values, a new hidden field, and a
				// hidden field turned visible.
				upd := richLoginBody(s.hider, s.org.ID, "evil-")
				upd["fields"] = []any{
					map[string]any{"type": 0, "name": s.hider.UserKey.EncryptString("visible2"), "value": s.hider.UserKey.EncryptString("v2")},
					map[string]any{"type": 1, "name": s.hider.UserKey.EncryptString("planted"), "value": s.hider.UserKey.EncryptString("x")},
					map[string]any{"type": 0, "name": s.hider.UserKey.EncryptString("hidden"), "value": s.hider.UserKey.EncryptString("leaked")},
				}
				newUser := upd["login"].(map[string]any)["username"]
				var resp map[string]any
				if st := s.hider.JSON(rt.method, "/api/ciphers/"+s.id, upd, &resp); st != http.StatusOK {
					t.Fatalf("update: %d", st)
				}
				after := s.stored(t)
				if got := hiddenParts(after); !reflect.DeepEqual(got, before) {
					t.Fatalf("hidden parts changed:\nbefore %v\nafter  %v", before, got)
				}
				if after["login"].(map[string]any)["username"] != newUser {
					t.Error("visible change (username) was not saved")
				}
				fs := after["fields"].([]any)
				if len(fs) != 3 || fs[0].(map[string]any)["type"] != float64(0) || fs[1].(map[string]any)["type"] != float64(1) {
					t.Errorf("fields: %v", fs)
				}

				// Nulls (what a client sends for values it never had) keep
				// them too.
				upd = richLoginBody(s.hider, s.org.ID, "nulls-")
				login := upd["login"].(map[string]any)
				login["password"], login["totp"], login["fido2Credentials"] = nil, nil, nil
				upd["fields"], upd["passwordHistory"] = nil, nil
				if st := s.hider.JSON(rt.method, "/api/ciphers/"+s.id, upd, nil); st != http.StatusOK {
					t.Fatalf("update with nulls: %d", st)
				}
				if got := hiddenParts(s.stored(t)); !reflect.DeepEqual(got, before) {
					t.Fatalf("hidden parts changed by nulls:\nbefore %v\nafter  %v", before, got)
				}
			})
		}
	}
}

// Changes the server cannot merge are refused for hide-passwords editors:
// a new cipher key, another type, a v2 blob.
func TestHidePasswordsEditorRefusedChanges(t *testing.T) {
	s := newHideSetup(t, false)
	before := hiddenParts(s.stored(t))

	withKey := richLoginBody(s.hider, s.org.ID, "k-")
	withKey["key"] = s.hider.UserKey.EncryptString("new cipher key")
	note := richLoginBody(s.hider, s.org.ID, "n-")
	note["type"] = 2
	note["secureNote"] = map[string]any{"type": 0}
	blob := richLoginBody(s.hider, s.org.ID, "b-")
	blob["data"] = `{"format_version":2,"x":"y"}`

	for _, c := range []struct {
		name string
		body map[string]any
	}{{"key", withKey}, {"type", note}, {"blob", blob}} {
		st, msg := s.hider.ErrorMessage(http.MethodPut, "/api/ciphers/"+s.id, c.body)
		if st != http.StatusBadRequest || !strings.Contains(msg, "You do not have permission") {
			t.Errorf("%s change: %d %q, want 400 permission", c.name, st, msg)
		}
	}
	if got := hiddenParts(s.stored(t)); !reflect.DeepEqual(got, before) {
		t.Fatalf("hidden parts changed: %v", got)
	}
}

// The other routes that write an organization cipher do not let the
// hide-passwords editor touch hidden parts either: sharing and collection
// changes are refused, partial update, delete/restore and archive do not
// write content.
func TestHidePasswordsEditorSiblingRoutes(t *testing.T) {
	s := newHideSetup(t, false)
	before := hiddenParts(s.stored(t))
	evil := richLoginBody(s.hider, s.org.ID, "evil-")

	if st := s.hider.PutJSON("/api/ciphers/"+s.id+"/share", map[string]any{"cipher": evil, "collectionIds": []string{s.col}}, nil); is2xx(st) {
		t.Errorf("share: %d", st)
	}
	if st := s.hider.PutJSON("/api/ciphers/share", map[string]any{"ciphers": []any{withID(evil, s.id)}, "collectionIds": []string{s.col}}, nil); is2xx(st) {
		t.Errorf("bulk share: %d", st)
	}
	if st := s.hider.PutJSON("/api/ciphers/"+s.id+"/admin", evil, nil); is2xx(st) {
		t.Errorf("admin update: %d", st)
	}
	if st := s.hider.PutJSON("/api/ciphers/"+s.id+"/collections_v2", map[string]any{"collectionIds": []string{s.col}}, nil); is2xx(st) {
		t.Errorf("collections: %d", st)
	}
	s.hider.MustPutJSON("/api/ciphers/"+s.id+"/partial", map[string]any{"favorite": true, "password": "x"}, nil)
	s.hider.MustPutJSON("/api/ciphers/"+s.id+"/delete", nil, nil)
	s.hider.MustPutJSON("/api/ciphers/"+s.id+"/restore", nil, nil)
	s.hider.MustPutJSON("/api/ciphers/"+s.id+"/archive", nil, nil)
	if got := hiddenParts(s.stored(t)); !reflect.DeepEqual(got, before) {
		t.Fatalf("hidden parts changed: %v", got)
	}
}

func withID(b map[string]any, id string) map[string]any {
	out := map[string]any{"id": id}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// Members who may see passwords (a plain editor, the owner, the admin
// route) still change them.
func TestFullEditorsChangeHiddenParts(t *testing.T) {
	s := newHideSetup(t, false)
	writer := s.srv.NewUser("writer@example.com")
	s.org.member(t, writer, 2, 2, false)
	s.org.grant(t, writer, s.col, false, false, false)

	for _, ed := range []struct {
		c    *testutil.Client
		path string
	}{{writer, "/api/ciphers/"}, {s.owner, "/api/ciphers/"}} {
		before := hiddenParts(s.stored(t))
		upd := richLoginBody(ed.c, s.org.ID, ed.c.Email+"-")
		upd["key"] = nil
		if st := ed.c.PutJSON(ed.path+s.id, upd, nil); st != http.StatusOK {
			t.Fatalf("%s: %d", ed.c.Email, st)
		}
		if after := hiddenParts(s.stored(t)); after["password"] == before["password"] || after["totp"] == before["totp"] {
			t.Errorf("%s could not change the password/TOTP", ed.c.Email)
		}
	}
	upd := richLoginBody(s.owner, s.org.ID, "admin-")
	if st := s.owner.PutJSON("/api/ciphers/"+s.id+"/admin", upd, nil); st != http.StatusOK {
		t.Fatalf("admin route: %d", st)
	}
}

// Card security codes are not hidden by the clients (not gated on
// viewPassword), so a hide-passwords editor may change them like any field
// they can see.
func TestHidePasswordsEditorChangesCardCode(t *testing.T) {
	s := newHideSetup(t, false)
	card := func(c *testutil.Client, code string) map[string]any {
		return map[string]any{"type": 3, "organizationId": s.org.ID, "name": c.UserKey.EncryptString("card"),
			"card": map[string]any{"number": c.UserKey.EncryptString("4111"), "code": c.UserKey.EncryptString(code)}}
	}
	var out map[string]any
	if st := s.owner.PostJSON("/api/ciphers/create", map[string]any{"cipher": card(s.owner, "123"), "collectionIds": []string{s.col}}, &out); st != http.StatusOK {
		t.Fatalf("create: %d", st)
	}
	id := out["id"].(string)
	upd := card(s.hider, "999")
	if st := s.hider.PutJSON("/api/ciphers/"+id, upd, nil); st != http.StatusOK {
		t.Fatalf("update: %d", st)
	}
	s.owner.MustGetJSON("/api/ciphers/"+id, &out)
	if out["card"].(map[string]any)["code"] != upd["card"].(map[string]any)["code"] {
		t.Fatal("card code edit by a hide-passwords editor was dropped")
	}
}
