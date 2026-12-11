package orgs_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// A member whose
// collection grant is "can edit, except passwords" must not be able to
// replace the item's passkeys (login.fido2Credentials), hidden custom
// fields of non-login items, or the per-item cipher key. Upstream restores
// those from the stored cipher when the caller lacks ViewPassword.
func TestHidePasswordsMemberKeepsKeyPasskeysHiddenFields(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	user := e.NewUser("user@example.com")
	o := e.newOrg(owner)
	uid := e.add(owner, o, user, model.MembershipUser, nil)
	hide := e.newCollection(owner, o, []map[string]any{{"id": uid, "hidePasswords": true}})
	e.exec(`INSERT INTO users_collections (user_uuid, collection_uuid, manage) VALUES (?, ?, 1)`, owner.UserID, hide)

	origKey := o.Key.EncryptString("item-key-original")
	origCred := o.Key.EncryptString("passkey-original")
	origHidden := o.Key.EncryptString("hidden-original")

	// Login item with a passkey and a per-item key.
	login := map[string]any{"type": 1, "name": o.Key.EncryptString("item"), "organizationId": o.ID, "key": origKey,
		"login": map[string]any{"username": o.Key.EncryptString("u"), "password": o.Key.EncryptString("p"),
			"fido2Credentials": []any{map[string]any{"credentialId": origCred, "keyValue": origCred,
				"keyType": origCred, "keyAlgorithm": origCred, "keyCurve": origCred, "rpId": origCred,
				"counter": origCred, "discoverable": origCred, "creationDate": "2025-01-01T00:00:00Z"}}}}
	var out map[string]any
	if st := owner.PostJSON("/api/ciphers/create", map[string]any{"cipher": login, "collectionIds": []string{hide}}, &out); st != http.StatusOK {
		t.Fatalf("create login: %d %v", st, out)
	}
	loginID := out["id"].(string)

	// Secure note with a hidden custom field (type 1).
	note := map[string]any{"type": 2, "name": o.Key.EncryptString("note"), "organizationId": o.ID,
		"secureNote": map[string]any{"type": 0},
		"fields":     []any{map[string]any{"type": 1, "name": o.Key.EncryptString("f"), "value": origHidden}}}
	if st := owner.PostJSON("/api/ciphers/create", map[string]any{"cipher": note, "collectionIds": []string{hide}}, &out); st != http.StatusOK {
		t.Fatalf("create note: %d %v", st, out)
	}
	noteID := out["id"].(string)

	evil := o.Key.EncryptString("attacker")
	editLogin := map[string]any{"type": 1, "name": o.Key.EncryptString("item"), "organizationId": o.ID, "key": evil,
		"login": map[string]any{"username": o.Key.EncryptString("u"), "fido2Credentials": []any{}}}
	st := status(user, "PUT", "/api/ciphers/"+loginID, editLogin)
	if st != http.StatusBadRequest {
		t.Errorf("new cipher key from a hide-passwords member: %d, want 400", st)
	}
	// Same edit with the stored key: accepted, but the passkeys stay.
	editLogin["key"] = origKey
	if st := status(user, "PUT", "/api/ciphers/"+loginID, editLogin); st != http.StatusOK {
		t.Errorf("edit with the stored key: %d", st)
	}
	editNote := map[string]any{"type": 2, "name": o.Key.EncryptString("note"), "organizationId": o.ID,
		"secureNote": map[string]any{"type": 0},
		"fields":     []any{map[string]any{"type": 1, "name": o.Key.EncryptString("f"), "value": evil}}}
	if st := status(user, "PUT", "/api/ciphers/"+noteID, editNote); st != http.StatusOK {
		t.Errorf("edit note: %d", st)
	}

	var got map[string]any
	owner.MustGetJSON("/api/ciphers/"+loginID, &got)
	if got["key"] != origKey {
		t.Errorf("cipher key replaced by hide-passwords member: %v", got["key"])
	}
	lg, _ := got["login"].(map[string]any)
	creds, _ := lg["fido2Credentials"].([]any)
	if len(creds) != 1 {
		t.Errorf("passkeys removed by hide-passwords member: %v", lg["fido2Credentials"])
	}
	owner.MustGetJSON("/api/ciphers/"+noteID, &got)
	fields, _ := got["fields"].([]any)
	if len(fields) != 1 || fields[0].(map[string]any)["value"] != origHidden {
		t.Errorf("hidden field of a secure note changed by hide-passwords member: %v", got["fields"])
	}
}

// A view-only member (read_only, with or without hidden passwords) cannot
// write the item through any content route.
func TestViewOnlyMemberCannotWriteItem(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	o := e.newOrg(owner)
	var members []map[string]any
	var clients []*testutil.Client
	for _, hide := range []bool{false, true} {
		u := e.NewUser(map[bool]string{false: "viewer@example.com", true: "viewer-hidden@example.com"}[hide])
		id := e.add(owner, o, u, model.MembershipUser, nil)
		members = append(members, map[string]any{"id": id, "readOnly": true, "hidePasswords": hide})
		clients = append(clients, u)
	}
	col := e.newCollection(owner, o, members)
	e.exec(`INSERT INTO users_collections (user_uuid, collection_uuid, manage) VALUES (?, ?, 1)`, owner.UserID, col)
	pw := o.Key.EncryptString("p")
	item := map[string]any{"type": 1, "name": o.Key.EncryptString("item"), "organizationId": o.ID,
		"login": map[string]any{"username": o.Key.EncryptString("u"), "password": pw}}
	var out map[string]any
	if st := owner.PostJSON("/api/ciphers/create", map[string]any{"cipher": item, "collectionIds": []string{col}}, &out); st != http.StatusOK {
		t.Fatalf("create: %d", st)
	}
	id := out["id"].(string)
	evil := map[string]any{"type": 1, "name": o.Key.EncryptString("evil"), "organizationId": o.ID,
		"login": map[string]any{"username": o.Key.EncryptString("u"), "password": o.Key.EncryptString("evil")}}
	for _, u := range clients {
		for _, r := range []struct{ method, path string }{
			{"PUT", "/api/ciphers/" + id}, {"POST", "/api/ciphers/" + id}, {"PUT", "/api/ciphers/" + id + "/admin"},
		} {
			if st := status(u, r.method, r.path, evil); st/100 == 2 {
				t.Errorf("%s %s %s by a view-only member: %d", u.Email, r.method, r.path, st)
			}
		}
		if st := status(u, "PUT", "/api/ciphers/"+id+"/collections_v2", map[string]any{"collectionIds": []string{}}); st/100 == 2 {
			t.Errorf("%s collections by a view-only member: %d", u.Email, st)
		}
		if st := status(u, "PUT", "/api/ciphers/"+id+"/delete", nil); st/100 == 2 {
			t.Errorf("%s delete by a view-only member: %d", u.Email, st)
		}
	}
	var got map[string]any
	owner.MustGetJSON("/api/ciphers/"+id, &got)
	if got["login"].(map[string]any)["password"] != pw || got["deletedDate"] != nil {
		t.Fatalf("item changed by a view-only member: %v", got)
	}
}
