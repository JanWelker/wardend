package vault

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

func strp(s string) *string { return &s }

func TestFlagsRankAndAccess(t *testing.T) {
	ro := flags{ReadOnly: true}
	hide := flags{HidePasswords: true}
	rw := flags{}
	roManage := flags{ReadOnly: true, Manage: true}
	cases := []struct {
		name                                   string
		grants                                 []flags
		ok, write, del, colsEdit, viewPw, edit bool
	}{
		{"none", nil, false, false, false, false, false, false},
		{"read only", []flags{ro}, true, false, false, false, true, false},
		{"hide passwords", []flags{hide}, true, true, true, false, false, true},
		{"read write", []flags{rw}, true, true, true, true, true, true},
		{"read only + hide: best is hide (edit)", []flags{ro, hide}, true, true, true, false, false, true},
		{"read only manage may delete", []flags{roManage}, true, false, true, false, true, false},
		{"rw wins over ro", []flags{ro, rw}, true, true, true, true, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := cipherAccess{grants: tc.grants}
			b := a.best()
			if a.ok() != tc.ok || a.writable() != tc.write || a.deletable() != tc.del || a.collectionsEditable() != tc.colsEdit {
				t.Fatalf("ok %v write %v del %v cols %v", a.ok(), a.writable(), a.deletable(), a.collectionsEditable())
			}
			if tc.ok && (!b.HidePasswords != tc.viewPw || !b.ReadOnly != tc.edit) {
				t.Fatalf("best %+v", b)
			}
		})
	}
}

// testUser builds a userAccess for user "u" with the given memberships.
func testUser(opts store.AccessOptions, ms ...*model.Membership) *userAccess {
	ua := &userAccess{&store.UserAccess{UserID: "u", Members: map[string]*store.MemberAccess{}}}
	for _, m := range ms {
		m.UserID, m.Status = "u", model.MembershipConfirmed
		ua.Members[m.OrgID] = &store.MemberAccess{Member: m, Opts: opts, Direct: map[string]flags{},
			Groups: map[string][]flags{}, MyItems: map[string]bool{}}
	}
	return ua
}

func TestAccessRules(t *testing.T) {
	const org = "org"
	on := store.AccessOptions{Groups: true, CustomRoles: true}
	member := func(typ int, all bool) *userAccess {
		return testUser(on, &model.Membership{OrgID: org, Type: typ, AccessAll: all})
	}
	orgCipher := &model.Cipher{ID: "c", OrgID: strp(org)}
	shared := []colAccess{{ID: "c1"}}
	myItems := []colAccess{{ID: "mine", Default: true, DefaultOwner: "other"}}

	owner := member(model.MembershipOwner, false)
	user := member(model.MembershipUser, false)
	all := member(model.MembershipUser, true)
	custom := member(model.MembershipCustom, false)
	custom.Members[org].Member.EditAnyCollection = true
	customOff := testUser(store.AccessOptions{Groups: true}, &model.Membership{OrgID: org, Type: model.MembershipCustom, EditAnyCollection: true})
	group := member(model.MembershipUser, false)
	group.Members[org].GroupFull = true
	outsider := testUser(on)

	cases := []struct {
		name string
		ua   *userAccess
		cols []colAccess
		sc   scope
		ok   bool
	}{
		{"owner shared", owner, shared, scopeUser, true},
		{"owner other's my items", owner, myItems, scopeUser, false},
		{"owner admin scope my items", owner, myItems, scopeAdmin, true},
		{"user unassigned", user, shared, scopeUser, false},
		{"access all", all, shared, scopeUser, true},
		{"access all my items", all, myItems, scopeUser, false},
		{"group full", group, shared, scopeUser, true},
		{"custom edit-any user scope", custom, shared, scopeUser, false},
		{"custom edit-any admin scope", custom, shared, scopeAdmin, true},
		// Custom permissions only count while custom roles are enabled (upstream custom_roles_enabled).
		{"custom edit-any, custom roles off", customOff, shared, scopeAdmin, false},
		{"outsider", outsider, shared, scopeAdmin, false},
		{"unassigned no collections", user, nil, scopeUser, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.ua.access(orgCipher, tc.cols, tc.sc).ok(); got != tc.ok {
				t.Fatalf("access %v", got)
			}
		})
	}

	// Own assignment overrides group assignments of the same collection.
	ua := member(model.MembershipUser, false)
	ua.Members[org].Direct["c1"] = flags{ReadOnly: true}
	ua.Members[org].Groups["c1"] = []flags{{}}
	cols := ua.cipherCols([]store.VaultCipherCollection{{CipherID: "c", CollectionID: "c1"}})
	if a := ua.access(orgCipher, cols, scopeUser); !a.ok() || a.writable() {
		t.Fatalf("own read-only assignment should win: %+v", a)
	}

	// Personal ciphers: owner only, regardless of org rights.
	personal := &model.Cipher{ID: "p", UserID: strp("someone")}
	if owner.access(personal, nil, scopeAdmin).ok() {
		t.Fatal("org owner reaches a personal cipher")
	}
	mine := &model.Cipher{ID: "p", UserID: strp("u")}
	if !user.access(mine, nil, scopeUser).writable() {
		t.Fatal("owner of personal cipher")
	}
}

func TestCollectionWritable(t *testing.T) {
	ua := testUser(store.AccessOptions{Groups: true}, &model.Membership{OrgID: "o", Type: model.MembershipUser})
	m := ua.Members["o"]
	m.Direct["ro"] = flags{ReadOnly: true}
	m.Direct["rw"] = flags{}
	m.Groups["g"] = []flags{{ReadOnly: true}, {}}
	cases := []struct {
		col  model.Collection
		want bool
	}{
		{model.Collection{ID: "ro", OrgID: "o"}, false},
		{model.Collection{ID: "rw", OrgID: "o"}, true},
		{model.Collection{ID: "g", OrgID: "o"}, true},
		{model.Collection{ID: "none", OrgID: "o"}, false},
		{model.Collection{ID: "rw", OrgID: "other"}, false},
		{model.Collection{ID: "mine", OrgID: "o", DefaultUserID: strp("u")}, true},
		{model.Collection{ID: "theirs", OrgID: "o", DefaultUserID: strp("x")}, false},
	}
	for _, tc := range cases {
		if got := ua.collectionWritable("o", &tc.col); got != tc.want {
			t.Errorf("%s/%s: %v", tc.col.OrgID, tc.col.ID, got)
		}
	}
	m.Member.Type = model.MembershipAdmin
	if ua.collectionWritable("o", &model.Collection{ID: "theirs", OrgID: "o", DefaultUserID: strp("x")}) {
		t.Fatal("admin writes into another member's My Items")
	}
}

func TestCipherRequestApply(t *testing.T) {
	cases := []struct {
		name  string
		body  string
		valid bool
	}{
		{"login", `{"type":1,"name":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","login":{"username":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","uris":[{"uri":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","response":"x"}]},"response":"y"}`, true},
		{"note", `{"type":2,"name":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","secureNote":{"type":0}}`, true},
		{"missing data", `{"type":3,"name":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}`, false},
		{"array data", `{"type":3,"name":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","card":[]}`, false},
		{"fields not array", `{"type":2,"name":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","secureNote":{},"fields":{}}`, false},
		{"history null password", `{"type":2,"name":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","secureNote":{},"passwordHistory":[{"password":null}]}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var req cipherRequest
			if err := json.Unmarshal([]byte(tc.body), &req); err != nil {
				t.Fatal(err)
			}
			req.normalize()
			v := req.validate()
			if (v == nil) != tc.valid {
				t.Fatalf("validate: %v", v)
			}
			if v != nil {
				return
			}
			c := &model.Cipher{ID: "c", CreatedAt: time.Now(), UpdatedAt: time.Now(), UserID: strp("u"), Type: req.Type}
			if err := req.apply(c); err != nil {
				t.Fatal(err)
			}
			out := cipherJSON(c, cipherView{})
			b, _ := json.Marshal(out)
			var round map[string]any
			json.Unmarshal(b, &round)
			if round["object"] != "cipherDetails" || round["name"] != "2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" {
				t.Fatalf("json: %s", b)
			}
			if tc.name == "login" {
				if len(b) == 0 || containsResponse(round["login"]) {
					t.Fatalf("response field kept: %s", b)
				}
			}
		})
	}
}

func containsResponse(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if k == "response" || containsResponse(e) {
				return true
			}
		}
	case []any:
		for _, e := range x {
			if containsResponse(e) {
				return true
			}
		}
	}
	return false
}

func TestParseSize(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want int64
	}{{"0", 0}, {"15", 15}, {" 7 ", 7}} {
		in, want := tc.in, tc.want
		if got, err := parseSize(in); err != nil || got != want {
			t.Errorf("%q: %d %v", in, got, err)
		}
	}
	for _, in := range []string{"", "-1", "1e3", "99999999999999999999", "1.5"} {
		if _, err := parseSize(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

// FuzzCipherRequest feeds attacker-controlled cipher JSON through decode,
// validation, storage form and response rendering.
func FuzzCipherRequest(f *testing.F) {
	f.Add(`{"type":1,"name":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","login":{"uris":[{"uri":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","match":null}]},"fields":[{"type":0,"name":"2.a","value":"2.b"}]}`)
	f.Add(`{"type":2,"data":"{\"format_version\":1}","secureNote":{"type":0}}`)
	f.Add(`{"type":5,"name":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","sshKey":{"privateKey":"2.a"},"passwordHistory":[{"password":"2.a","lastUsedDate":"2024-01-01T00:00:00Z"}]}`)
	f.Add(`{"type":1,"name":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","login":{},"attachments2":{"x":{"fileName":"2.a","key":"2.b"}},"reprompt":1}`)
	f.Add(`{"type":1,"name":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","login":{"passwordRevisionDate":"2025-01-01T00:00:00Z","autofillOnPageLoad":true,"uris":[{"match":"2"}],"fido2Credentials":[{"creationDate":"2025-01-01"}]},"fields":[{"type":3,"linkedId":100}],"passwordHistory":[{"password":"2.a","lastUsedDate":"2024-01-01T00:00:00"}]}`)
	f.Add(`{"type":1,"name":"2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA==|AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","login":{"passwordRevisionDate":{"a":1},"autofillOnPageLoad":"x","uris":[{"match":1e3}],"fido2Credentials":[{"creationDate":5}]},"fields":[{"type":"x","linkedId":1.5}]}`)
	f.Fuzz(func(t *testing.T, body string) {
		var req cipherRequest
		if json.Unmarshal([]byte(body), &req) != nil {
			return
		}
		req.normalize()
		if req.validate() != nil {
			return
		}
		c := &model.Cipher{ID: "c", UserID: strp("u"), Type: req.Type}
		if req.apply(c) != nil {
			return
		}
		out := cipherJSON(c, cipherView{})
		if _, err := json.Marshal(out); err != nil {
			t.Fatalf("render: %v", err)
		}
		assertTypedMembers(t, out)
	})
}

// assertTypedMembers: whatever was stored, the typed members of a rendered
// cipher have the type a client parses (or are null).
func assertTypedMembers(t *testing.T, out map[string]any) {
	t.Helper()
	isDate := func(v any) bool {
		if v == nil {
			return true
		}
		s, ok := v.(string)
		if !ok {
			return false
		}
		_, err := time.Parse(time.RFC3339Nano, s)
		return err == nil
	}
	isNum := func(v any) bool {
		if v == nil {
			return true
		}
		_, ok := v.(int64)
		return ok
	}
	if login, ok := out["login"].(map[string]any); ok {
		for _, k := range []string{"autofillOnPageLoad", "httpAuthenticationEnabled"} {
			if v := login[k]; v != nil {
				if _, ok := v.(bool); !ok {
					t.Fatalf("login.%s = %#v", k, v)
				}
			}
		}
		if v, present := login["passwordRevisionDate"]; present && !isDate(v) {
			t.Fatalf("passwordRevisionDate = %#v", v)
		}
		for _, u := range anyList(login["uris"]) {
			if m, ok := u.(map[string]any); ok && !isNum(m["match"]) {
				t.Fatalf("uri match = %#v", m["match"])
			}
		}
		for _, f := range anyList(login["fido2Credentials"]) {
			if m, ok := f.(map[string]any); ok && !isDate(m["creationDate"]) {
				t.Fatalf("creationDate = %#v", m["creationDate"])
			}
		}
	}
	for _, f := range anyList(out["fields"]) {
		if m, ok := f.(map[string]any); ok && (!isNum(m["type"]) || !isNum(m["linkedId"])) {
			t.Fatalf("field = %#v", m)
		}
	}
	for _, h := range anyList(out["passwordHistory"]) {
		if m, ok := h.(map[string]any); ok && !isDate(m["lastUsedDate"]) {
			t.Fatalf("lastUsedDate = %#v", m["lastUsedDate"])
		}
	}
}

func anyList(v any) []any {
	l, _ := v.([]any)
	return l
}

func TestClientAtLeast(t *testing.T) {
	want := [3]int{2024, 12, 0}
	for v, ok := range map[string]bool{"2024.12.0": true, "2025.1.0": true, "2024.11.9": false, "": false, "2024.12.0-beta": true, "x": false, "2024.12": true} {
		r := httptest.NewRequest(http.MethodGet, "/api/sync", http.NoBody)
		r.Header.Set("Bitwarden-Client-Version", v)
		if got := clientAtLeast(r, want); got != ok {
			t.Errorf("%q: %v", v, got)
		}
	}
}
