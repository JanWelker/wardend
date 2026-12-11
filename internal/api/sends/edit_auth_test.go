package sends_test

import (
	"encoding/base64"
	"net/url"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// Older clients edit a Send without an authType and without the password or
// email list (they never hold the secret). That must not open the Send.
func TestEditWithoutAuthTypeKeepsPassword(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	pw := base64.StdEncoding.EncodeToString([]byte("client-side-pbkdf2-output"))
	s := f.createText(alice, k, "guarded", map[string]any{"password": pw, "authType": 1})
	id, aid := s["id"].(string), s["accessId"].(string)

	for _, extra := range []map[string]any{{"password": nil}, {}, {"password": "", "emails": ""}} {
		body := f.textBody(alice, k, "renamed", extra)
		if st := alice.PutJSON("/api/sends/"+id, body, nil); st != 200 {
			t.Fatalf("edit %v: %d", extra, st)
		}
		if st, _ := f.anon("POST", "/api/sends/access/"+aid, nil, nil); st != 401 {
			t.Fatalf("password send readable after edit %v: %d", extra, st)
		}
		if st, _ := f.token(aid, url.Values{"password_hash_b64": {pw}}); st != 200 {
			t.Fatalf("stored password lost after edit %v: %d", extra, st)
		}
	}

	// A new password in the body replaces the old one, no authType needed.
	pw2 := base64.StdEncoding.EncodeToString([]byte("another"))
	alice.MustPutJSON("/api/sends/"+id, f.textBody(alice, k, "x", map[string]any{"password": pw2}), nil)
	if st, _ := f.token(aid, url.Values{"password_hash_b64": {pw}}); st == 200 {
		t.Fatal("old password still works after replacement")
	}
	if st, _ := f.token(aid, url.Values{"password_hash_b64": {pw2}}); st != 200 {
		t.Fatalf("new password refused: %d", st)
	}

	// Removal is explicit: authType none.
	var out map[string]any
	alice.MustPutJSON("/api/sends/"+id, f.textBody(alice, k, "x", map[string]any{"authType": 2}), &out)
	if out["authType"].(float64) != 2 || out["password"] != nil {
		t.Fatalf("explicit removal: %v", out)
	}
	if st, _ := f.anon("POST", "/api/sends/access/"+aid, nil, nil); st != 200 {
		t.Fatalf("send still protected after explicit removal: %d", st)
	}
	// An unprotected send stays unprotected without authType.
	alice.MustPutJSON("/api/sends/"+id, f.textBody(alice, k, "y", nil), &out)
	if out["authType"].(float64) != 2 {
		t.Fatalf("unprotected send changed: %v", out)
	}
}

func TestEditWithoutAuthTypeKeepsEmailRestriction(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com" })
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "for bob", map[string]any{"authType": 0, "emails": "bob@example.com"})
	id, aid := s["id"].(string), s["accessId"].(string)

	for _, extra := range []map[string]any{{}, {"emails": nil, "password": nil}, {"authType": 0}} {
		var out map[string]any
		alice.MustPutJSON("/api/sends/"+id, f.textBody(alice, k, "renamed", extra), &out)
		if out["authType"].(float64) != 0 || out["emails"] != "bob@example.com" {
			t.Fatalf("edit %v lost the restriction: %v", extra, out)
		}
		if st, e := f.token(aid, nil); st != 400 || e["send_access_error_type"] != "email_required" {
			t.Fatalf("email send open after edit %v: %d %v", extra, st, e)
		}
	}

	// An explicit change replaces the list.
	var out map[string]any
	alice.MustPutJSON("/api/sends/"+id, f.textBody(alice, k, "x", map[string]any{"authType": 0, "emails": "carol@example.com"}), &out)
	if out["emails"] != "carol@example.com" {
		t.Fatalf("emails not replaced: %v", out)
	}
	// Explicit removal via authType none, and via the dedicated route.
	alice.MustPutJSON("/api/sends/"+id, f.textBody(alice, k, "x", map[string]any{"authType": 2}), &out)
	if out["authType"].(float64) != 2 || out["emails"] != nil {
		t.Fatalf("explicit removal: %v", out)
	}
	alice.MustPutJSON("/api/sends/"+id, f.textBody(alice, k, "x", map[string]any{"authType": 0, "emails": "bob@example.com"}), nil)
	alice.MustPutJSON("/api/sends/"+id+"/remove-auth", nil, &out)
	if out["authType"].(float64) != 2 || out["emails"] != nil {
		t.Fatalf("remove-auth: %v", out)
	}
}
