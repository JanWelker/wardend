package sends_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/sends"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/store"
	"github.com/JanWelker/wardend/internal/testutil"
)

type fixture struct {
	srv *testutil.Server
	t   *testing.T
}

func newFixture(t *testing.T, opts ...func(*config.Config)) *fixture {
	t.Helper()
	return &fixture{srv: testutil.NewServer(t, opts...), t: t}
}

// sendKey is the raw key a link carries; the server only sees it wrapped
// with the user key.
type sendKey = testutil.SymmetricKey

func (f *fixture) deletion() string {
	return f.srv.Clock.Now().Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339)
}

// textBody builds a create request the way a client does: name and text
// encrypted with the send key, the send key wrapped with the user key.
func (f *fixture) textBody(c *testutil.Client, k sendKey, secret string, extra map[string]any) map[string]any {
	b := map[string]any{
		"type": 0, "key": c.UserKey.Encrypt(k.Bytes()), "name": k.EncryptString("my send"),
		"text":         map[string]any{"text": k.EncryptString(secret), "hidden": false},
		"deletionDate": f.deletion(), "disabled": false, "hideEmail": false,
	}
	for kk, v := range extra {
		b[kk] = v
	}
	return b
}

func (f *fixture) createText(c *testutil.Client, k sendKey, secret string, extra map[string]any) map[string]any {
	f.t.Helper()
	var out map[string]any
	if st := c.PostJSON("/api/sends", f.textBody(c, k, secret, extra), &out); st != 200 {
		f.t.Fatalf("create text: %d", st)
	}
	return out
}

// anon performs an unauthenticated request.
func (f *fixture) anon(method, path string, body any, hdr map[string]string) (status int, res map[string]any) {
	f.t.Helper()
	var rd io.Reader
	if body != nil {
		switch b := body.(type) {
		case url.Values:
			rd = strings.NewReader(b.Encode())
		default:
			j, _ := json.Marshal(b)
			rd = bytes.NewReader(j)
		}
	}
	req, _ := http.NewRequest(method, f.srv.URL+path, rd)
	if _, ok := body.(url.Values); ok {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	b, _ := io.ReadAll(resp.Body)
	json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

func (f *fixture) token(sendAccessID string, extra url.Values) (status int, res map[string]any) {
	v := url.Values{"grant_type": {"send_access"}, "client_id": {"send"}, "send_id": {sendAccessID}}
	for k, vs := range extra {
		v[k] = vs
	}
	return f.anon("POST", "/identity/connect/token", v, nil)
}

func multipartBody(parts ...[3]string) (body io.Reader, contentType string) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts { // name, filename, content
		if p[1] == "" {
			mw.WriteField(p[0], p[2])
			continue
		}
		fw, _ := mw.CreateFormFile(p[0], p[1])
		fw.Write([]byte(p[2]))
	}
	mw.Close()
	return &buf, mw.FormDataContentType()
}

func (f *fixture) upload(c *testutil.Client, path string, content string) (status int, msg string) {
	mbody, ct := multipartBody([3]string{"data", "enc-name", content})
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+path, mbody)
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Authorization", "Bearer "+c.AccessToken)
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	var e map[string]any
	json.NewDecoder(resp.Body).Decode(&e)
	return resp.StatusCode, testutil.ErrorText(e)
}

func (f *fixture) createFile(c *testutil.Client, k sendKey, size int, extra map[string]any) map[string]any {
	f.t.Helper()
	b := map[string]any{
		"type": 1, "key": c.UserKey.Encrypt(k.Bytes()), "name": k.EncryptString("file send"), "fileLength": size,
		"file":         map[string]any{"fileName": k.EncryptString("a.txt")},
		"deletionDate": f.deletion(), "disabled": false,
	}
	for kk, v := range extra {
		b[kk] = v
	}
	var out map[string]any
	if st := c.PostJSON("/api/sends/file/v2", b, &out); st != 200 {
		f.t.Fatalf("create file: %d", st)
	}
	return out
}

func decryptText(t *testing.T, k sendKey, view map[string]any) string {
	t.Helper()
	txt := view["text"].(map[string]any)["text"].(string)
	s, err := k.DecryptString(txt)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestTextSendFlow(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "top secret", nil)
	id, aid := s["id"].(string), s["accessId"].(string)
	if s["object"] != "send" || s["text"] == nil || s["file"] != nil || s["authType"].(float64) != 2 {
		t.Fatalf("bad view: %v", s)
	}
	// The wrapped key round-trips through the server untouched.
	raw, err := alice.UserKey.Decrypt(s["key"].(string))
	if err != nil || !bytes.Equal(raw, k.Bytes()) {
		t.Fatal("key mangled")
	}

	var list map[string]any
	alice.MustGetJSON("/api/sends", &list)
	if len(list["data"].([]any)) != 1 || list["object"] != "list" {
		t.Fatalf("list: %v", list)
	}
	var got map[string]any
	alice.MustGetJSON("/api/sends/"+id, &got)
	if got["id"] != id {
		t.Fatal("get")
	}
	if len(f.srv.Notifier.Recorded()) == 0 {
		t.Fatal("no notification for create")
	}

	// Legacy anonymous access by access id; the owner's email is shown.
	st, view := f.anon("POST", "/api/sends/access/"+aid, map[string]any{}, nil)
	if st != 200 || view["object"] != "send-access" || view["id"] != aid {
		t.Fatalf("access: %d %v", st, view)
	}
	if decryptText(t, k, view) != "top secret" || view["creatorIdentifier"] != "alice@example.com" {
		t.Fatalf("access content: %v", view)
	}

	// New flow: token, then POST /api/sends/access with the bearer token.
	st, tok := f.token(aid, nil)
	if st != 200 || tok["token_type"] != "Bearer" || tok["scope"] != "api.send.access" {
		t.Fatalf("grant: %d %v", st, tok)
	}
	hdr := map[string]string{"Authorization": "Bearer " + tok["access_token"].(string)}
	st, view = f.anon("POST", "/api/sends/access", nil, hdr)
	if st != 200 || decryptText(t, k, view) != "top secret" {
		t.Fatalf("token access: %d %v", st, view)
	}
	if st, _ := f.anon("POST", "/api/sends/access", nil, nil); st != 401 {
		t.Fatalf("no token: %d", st)
	}
	if st, _ := f.anon("POST", "/api/sends/access", nil, map[string]string{"Authorization": "Bearer junk"}); st != 401 {
		t.Fatalf("junk token: %d", st)
	}
	// A user access token is not a send token.
	if st, _ := f.anon("POST", "/api/sends/access", nil, map[string]string{"Authorization": "Bearer " + alice.AccessToken}); st != 401 {
		t.Fatalf("user token accepted: %d", st)
	}

	alice.MustGetJSON("/api/sends/"+id, &got)
	if got["accessCount"].(float64) != 2 {
		t.Fatalf("accessCount=%v", got["accessCount"])
	}

	// Update, then delete.
	upd := f.textBody(alice, k, "changed", map[string]any{"hideEmail": true, "maxAccessCount": 3})
	var updated map[string]any
	alice.MustPutJSON("/api/sends/"+id, upd, &updated)
	if updated["maxAccessCount"].(float64) != 3 || updated["accessCount"].(float64) != 2 {
		t.Fatalf("update: %v", updated)
	}
	_, view = f.anon("POST", "/api/sends/access/"+aid, nil, nil)
	if decryptText(t, k, view) != "changed" || view["creatorIdentifier"] != nil {
		t.Fatalf("after update: %v", view)
	}
	// Type cannot change.
	bad := f.textBody(alice, k, "x", map[string]any{"type": 1})
	if st := alice.PutJSON("/api/sends/"+id, bad, nil); st != 400 {
		t.Fatalf("type change: %d", st)
	}
	if st := alice.Delete("/api/sends/"+id, nil); st != 200 {
		t.Fatalf("delete: %d", st)
	}
	if st, _ := f.anon("POST", "/api/sends/access/"+aid, nil, nil); st != 404 {
		t.Fatalf("deleted send accessible: %d", st)
	}
	if st, _ := f.token(aid, nil); st != 400 {
		t.Fatalf("grant for deleted send: %d", st)
	}
}

func TestValidation(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	now := f.srv.Clock.Now().UTC()
	cases := map[string]map[string]any{
		"deletion past":    {"deletionDate": now.Add(-time.Hour).Format(time.RFC3339)},
		"deletion far":     {"deletionDate": now.Add(40 * 24 * time.Hour).Format(time.RFC3339)},
		"expiry past":      {"expirationDate": now.Add(-time.Hour).Format(time.RFC3339)},
		"expiry > delete":  {"expirationDate": now.Add(10 * 24 * time.Hour).Format(time.RFC3339)},
		"max access 0":     {"maxAccessCount": 0},
		"no name":          {"name": ""},
		"no key":           {"key": ""},
		"plain key":        {"key": "plain-send-key"},
		"plain name":       {"name": "plain send name"},
		"plain notes":      {"notes": "plain notes"},
		"plain text":       {"text": map[string]any{"text": "plain text", "hidden": false}},
		"key without mac":  {"key": "2.AAECAwQFBgcICQoLDA0ODw==|QmFzZTY0UGFydA=="},
		"no text":          {"text": nil},
		"password w/o pw":  {"authType": 1},
		"email w/o mail":   {"authType": 0, "emails": "a@example.com"},
		"unknown authtype": {"authType": 7},
		"file via text":    {"type": 1},
	}
	for name, extra := range cases {
		if st := alice.PostJSON("/api/sends", f.textBody(alice, k, "x", extra), nil); st != 400 {
			t.Errorf("%s: status %d, want 400", name, st)
		}
	}
	// PascalCase and string numbers are accepted (older clients).
	body := map[string]any{"Type": 0, "Key": testutil.EncSym, "Name": testutil.EncSym, "MaxAccessCount": "5",
		"Text": map[string]any{"Text": testutil.EncSym, "Hidden": false}, "DeletionDate": f.deletion(), "Disabled": false}
	var out map[string]any
	if st := alice.PostJSON("/api/sends", body, &out); st != 200 || out["maxAccessCount"].(float64) != 5 {
		t.Fatalf("pascal: %d %v", st, out)
	}
	if out["text"].(map[string]any)["text"] != testutil.EncSym {
		t.Fatalf("text keys not normalized: %v", out["text"])
	}
}

func TestAccessLimitsAndState(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	access := func(aid string) int { st, _ := f.anon("POST", "/api/sends/access/"+aid, nil, nil); return st }

	t.Run("max access count", func(t *testing.T) {
		s := f.createText(alice, k, "x", map[string]any{"maxAccessCount": 2})
		aid := s["accessId"].(string)
		for i, want := range []int{200, 200, 404, 404} {
			if got := access(aid); got != want {
				t.Fatalf("access %d: %d want %d", i, got, want)
			}
		}
		if st, _ := f.token(aid, nil); st != 400 {
			t.Fatalf("grant after exhaustion: %d", st)
		}
	})
	t.Run("disabled", func(t *testing.T) {
		s := f.createText(alice, k, "x", map[string]any{"disabled": true})
		if got := access(s["accessId"].(string)); got != 404 {
			t.Fatalf("disabled accessible: %d", got)
		}
		// Re-enabling through update makes it reachable again.
		alice.MustPutJSON("/api/sends/"+s["id"].(string), f.textBody(alice, k, "x", nil), nil)
		if got := access(s["accessId"].(string)); got != 200 {
			t.Fatalf("enabled: %d", got)
		}
	})
	t.Run("expiration", func(t *testing.T) {
		exp := f.srv.Clock.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		s := f.createText(alice, k, "x", map[string]any{"expirationDate": exp})
		aid := s["accessId"].(string)
		if got := access(aid); got != 200 {
			t.Fatalf("before expiry: %d", got)
		}
		f.srv.Clock.Advance(2 * time.Hour)
		alice.MustLogin()
		if got := access(aid); got != 404 {
			t.Fatalf("after expiry: %d", got)
		}
	})
	t.Run("deletion date", func(t *testing.T) {
		s := f.createText(alice, k, "x", nil)
		f.srv.Clock.Advance(8 * 24 * time.Hour)
		alice.MustLogin()
		if got := access(s["accessId"].(string)); got != 404 {
			t.Fatalf("after deletion date: %d", got)
		}
	})
	t.Run("garbage ids", func(t *testing.T) {
		for _, id := range []string{"x", "AAAA", strings.Repeat("A", 22), "../../etc", "00000000-0000-0000-0000-000000000000"} {
			if got := access(id); got != 404 {
				t.Errorf("%q: %d", id, got)
			}
		}
	})
}

func TestAccessCountConcurrent(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	const limit, tries = 5, 40
	s := f.createText(alice, k, "x", map[string]any{"maxAccessCount": limit})
	aid := s["accessId"].(string)
	_, tok := f.token(aid, nil)
	hdr := map[string]string{"Authorization": "Bearer " + tok["access_token"].(string)}

	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < tries; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var st int
			if i%2 == 0 {
				st, _ = f.anon("POST", "/api/sends/access", nil, hdr)
			} else {
				st, _ = f.anon("POST", "/api/sends/access/"+aid, nil, nil)
			}
			if st == 200 {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != limit {
		t.Fatalf("%d accesses succeeded, want exactly %d", ok.Load(), limit)
	}
	var got map[string]any
	alice.MustGetJSON("/api/sends/"+s["id"].(string), &got)
	if got["accessCount"].(float64) != limit {
		t.Fatalf("accessCount=%v", got["accessCount"])
	}
}

func TestPassword(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	pw := base64.StdEncoding.EncodeToString([]byte("client-side-pbkdf2-output-of-send-password"))
	s := f.createText(alice, k, "guarded", map[string]any{"password": pw, "authType": 1})
	id, aid := s["id"].(string), s["accessId"].(string)
	if s["password"] == nil || s["password"] == pw || s["authType"].(float64) != 1 {
		t.Fatalf("owner view: %v", s["password"])
	}
	// Stored hashed, not in clear.
	var stored []byte
	if err := f.srv.Deps.Store.DB().QueryRow(`SELECT password_hash FROM sends WHERE uuid=?`, id).Scan(&stored); err != nil || len(stored) == 0 || bytes.Contains(stored, []byte(pw)) {
		t.Fatalf("stored hash: %v", err)
	}

	// Legacy endpoint.
	if st, _ := f.anon("POST", "/api/sends/access/"+aid, nil, nil); st != 401 {
		t.Fatalf("no password: %d", st)
	}
	if st, _ := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": "wrong"}, nil); st != 400 {
		t.Fatalf("wrong password: %d", st)
	}
	st, view := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": pw}, nil)
	if st != 200 || decryptText(t, k, view) != "guarded" {
		t.Fatalf("right password: %d", st)
	}

	// Grant.
	st, e := f.token(aid, nil)
	if st != 400 || e["send_access_error_type"] != "password_hash_b64_required" || e["error"] != "invalid_request" {
		t.Fatalf("grant w/o password: %d %v", st, e)
	}
	st, e = f.token(aid, url.Values{"password_hash_b64": {"nope"}})
	if st != 400 || e["send_access_error_type"] != "password_hash_b64_invalid" || e["error"] != "invalid_grant" {
		t.Fatalf("grant wrong password: %d %v", st, e)
	}
	st, tok := f.token(aid, url.Values{"password_hash_b64": {pw}})
	if st != 200 || tok["access_token"] == nil {
		t.Fatalf("grant right password: %d %v", st, tok)
	}

	// remove-password opens the send.
	var rm map[string]any
	alice.MustPutJSON("/api/sends/"+id+"/remove-password", nil, &rm)
	if rm["password"] != nil || rm["authType"].(float64) != 2 {
		t.Fatalf("remove-password: %v", rm)
	}
	if st, _ := f.anon("POST", "/api/sends/access/"+aid, nil, nil); st != 200 {
		t.Fatalf("after remove: %d", st)
	}

	// Update keeps an existing password when none is sent, and refuses
	// authType=password without any.
	s2 := f.createText(alice, k, "x", map[string]any{"password": pw, "authType": 1})
	alice.MustPutJSON("/api/sends/"+s2["id"].(string), f.textBody(alice, k, "y", map[string]any{"authType": 1}), nil)
	if st, _ := f.anon("POST", "/api/sends/access/"+s2["accessId"].(string), nil, nil); st != 401 {
		t.Fatalf("password dropped by update: %d", st)
	}
	if st := alice.PutJSON("/api/sends/"+id, f.textBody(alice, k, "y", map[string]any{"authType": 1}), nil); st != 400 {
		t.Fatalf("password auth without password: %d", st)
	}
}

func TestPasswordGuessesRateLimited(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "x", map[string]any{"password": "right", "authType": 1})
	aid := s["accessId"].(string)
	var limited bool
	for i := 0; i < 20; i++ {
		st, _ := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": fmt.Sprint("guess", i)}, nil)
		if st == 429 {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("wrong passwords never rate limited")
	}
	// Even the right password is refused while the budget is empty.
	if st, _ := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": "right"}, nil); st != 429 {
		t.Fatalf("right password during lockout: %d", st)
	}
	f.srv.Clock.Advance(10 * time.Minute)
	if st, _ := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": "right"}, nil); st != 200 {
		t.Fatalf("after lockout: %d", st)
	}
}

func TestEmailOTP(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com" })
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "for bob", map[string]any{"authType": 0, "emails": " Bob@Example.com, bob@example.com ,carol@example.com"})
	aid := s["accessId"].(string)
	// A look-alike address in the list is refused at creation.
	if st := alice.PostJSON("/api/sends", f.textBody(alice, k, "bad", map[string]any{"authType": 0, "emails": "bob@example.com,аlice@example.com"}), nil); st != 400 {
		t.Fatalf("non-ASCII address in the email list: %d", st)
	}
	if s["emails"] != "bob@example.com,carol@example.com" {
		t.Fatalf("emails: %v", s["emails"])
	}
	// The legacy endpoint cannot do OTP.
	if st, _ := f.anon("POST", "/api/sends/access/"+aid, nil, nil); st != 404 {
		t.Fatalf("legacy on email send: %d", st)
	}
	st, e := f.token(aid, nil)
	if st != 400 || e["send_access_error_type"] != "email_required" {
		t.Fatalf("no email: %d %v", st, e)
	}
	// Unlisted address: same answer as a listed one, but no mail.
	st, e = f.token(aid, url.Values{"email": {"mallory@example.com"}})
	if st != 400 || e["send_access_error_type"] != "email_and_otp_required" {
		t.Fatalf("unlisted: %d %v", st, e)
	}
	if _, ok := f.srv.Mailer.Last("SendOTP", "mallory@example.com"); ok {
		t.Fatal("code mailed to unlisted address")
	}
	st, e = f.token(aid, url.Values{"email": {"bob@example.com"}})
	if st != 400 || e["send_access_error_type"] != "email_and_otp_required" {
		t.Fatalf("listed: %d %v", st, e)
	}
	m, ok := f.srv.Mailer.Last("SendOTP", "bob@example.com")
	if !ok {
		t.Fatal("no code mailed")
	}
	code := m.Args["code"].(string)
	if st, _ := f.token(aid, url.Values{"email": {"bob@example.com"}, "otp": {"000000"}}); st != 400 {
		t.Fatalf("wrong otp: %d", st)
	}
	// A code for another address does not work.
	if st, _ := f.token(aid, url.Values{"email": {"carol@example.com"}, "otp": {code}}); st != 400 {
		t.Fatalf("otp of another address: %d", st)
	}
	st, tok := f.token(aid, url.Values{"email": {"bob@example.com"}, "otp": {code}})
	if st != 200 {
		t.Fatalf("right otp: %d %v", st, tok)
	}
	if st, _ := f.token(aid, url.Values{"email": {"bob@example.com"}, "otp": {code}}); st != 400 {
		t.Fatalf("otp reused: %d", st)
	}
	hdr := map[string]string{"Authorization": "Bearer " + tok["access_token"].(string)}
	st, view := f.anon("POST", "/api/sends/access", nil, hdr)
	if st != 200 || decryptText(t, k, view) != "for bob" {
		t.Fatalf("access: %d", st)
	}
	// Expired codes are refused.
	f.token(aid, url.Values{"email": {"carol@example.com"}})
	m, _ = f.srv.Mailer.Last("SendOTP", "carol@example.com")
	f.srv.Clock.Advance(6 * time.Minute)
	if st, _ := f.token(aid, url.Values{"email": {"carol@example.com"}, "otp": {m.Args["code"].(string)}}); st != 400 {
		t.Fatalf("expired otp: %d", st)
	}
}

func TestFileSendFlow(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	content := strings.Repeat("ciphertext!", 100)
	resp := f.createFile(alice, k, len(content), nil)
	if resp["object"] != "send-fileUpload" || resp["fileUploadType"].(float64) != 0 {
		t.Fatalf("resp: %v", resp)
	}
	s := resp["sendResponse"].(map[string]any)
	id, aid := s["id"].(string), s["accessId"].(string)
	fileObj := s["file"].(map[string]any)
	fileID := fileObj["id"].(string)
	if fileObj["size"] != fmt.Sprint(len(content)) || fileObj["sizeName"] == nil || fileObj["validated"] != nil {
		t.Fatalf("file view: %v", fileObj)
	}
	upURL := resp["url"].(string)
	if upURL != "/sends/"+id+"/file/"+fileID {
		t.Fatalf("url %s", upURL)
	}

	// Not reachable before the upload.
	if st, _ := f.anon("POST", "/api/sends/access/"+aid, nil, nil); st != 404 {
		t.Fatalf("access before upload: %d", st)
	}
	var renew map[string]any
	alice.MustGetJSON("/api/sends/"+id+"/file/"+fileID, &renew)

	// Wrong file id.
	if st, _ := f.upload(alice, "/api/sends/"+id+"/file/otherfileid", content); st != 400 {
		t.Fatalf("wrong file id: %d", st)
	}
	if st, msg := f.upload(alice, "/api"+upURL, content); st != 200 {
		t.Fatalf("upload: %d %s", st, msg)
	}
	// Second upload to the same file id is refused and keeps the send.
	if st, _ := f.upload(alice, "/api"+upURL, content); st != 400 {
		t.Fatalf("second upload: %d", st)
	}
	if st := alice.GetJSON("/api/sends/"+id+"/file/"+fileID, nil); st != 404 {
		t.Fatalf("renew after upload: %d", st)
	}

	// Access through the token flow, then download.
	_, tok := f.token(aid, nil)
	hdr := map[string]string{"Authorization": "Bearer " + tok["access_token"].(string)}
	st, view := f.anon("POST", "/api/sends/access", nil, hdr)
	if st != 200 || view["file"] == nil || view["text"] != nil {
		t.Fatalf("file access: %d %v", st, view)
	}
	var cur map[string]any
	alice.MustGetJSON("/api/sends/"+id, &cur)
	if cur["accessCount"].(float64) != 0 {
		t.Fatal("file send counted before download link")
	}
	if st, _ := f.anon("POST", "/api/sends/access/file/wrong", nil, hdr); st != 404 {
		t.Fatalf("wrong file id access: %d", st)
	}
	st, dl := f.anon("POST", "/api/sends/access/file/"+fileID, nil, hdr)
	if st != 200 || dl["object"] != "send-fileDownload" || dl["id"] != fileID {
		t.Fatalf("download data: %d %v", st, dl)
	}
	alice.MustGetJSON("/api/sends/"+id, &cur)
	if cur["accessCount"].(float64) != 1 {
		t.Fatalf("accessCount %v", cur["accessCount"])
	}
	dlURL := dl["url"].(string)
	if !strings.HasPrefix(dlURL, f.srv.Config.Domain) {
		t.Logf("download url %s (domain %s)", dlURL, f.srv.Config.Domain)
	}
	_, rest, _ := strings.Cut(dlURL, "/api/sends/")
	path := "/api/sends/" + rest
	r, _ := f.srv.Client().Get(f.srv.URL + path)
	body, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || string(body) != content {
		t.Fatalf("download: %d len=%d", r.StatusCode, len(body))
	}
	// Tampered token, missing token.
	for _, p := range []string{path + "x", "/api/sends/" + id + "/" + fileID, "/api/sends/" + id + "/" + fileID + "?t=abc"} {
		r, _ := f.srv.Client().Get(f.srv.URL + p)
		r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", p, r.StatusCode)
		}
	}
	// The legacy file endpoint with the plain send id works too.
	st, dl = f.anon("POST", "/api/sends/"+aid+"/access/file/"+fileID, map[string]any{}, nil)
	if st != 200 {
		t.Fatalf("legacy file access: %d", st)
	}
	_ = dl

	// Deleting removes the file.
	if st := alice.Delete("/api/sends/"+id, nil); st != 200 {
		t.Fatalf("delete: %d", st)
	}
	if _, err := f.srv.Deps.Files.Size("sends", id+"/"+fileID); err == nil {
		t.Fatal("file survived send deletion")
	}
	r, _ = f.srv.Client().Get(f.srv.URL + path)
	r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("download after delete: %d", r.StatusCode)
	}
}

func TestTokenIsBoundToItsFile(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	mk := func(content string) (id, aid, fid, urlPath string) {
		resp := f.createFile(alice, k, len(content), nil)
		s := resp["sendResponse"].(map[string]any)
		if st, msg := f.upload(alice, "/api"+resp["url"].(string), content); st != 200 {
			t.Fatalf("upload: %d %s", st, msg)
		}
		return s["id"].(string), s["accessId"].(string), s["file"].(map[string]any)["id"].(string), ""
	}
	idA, aidA, fidA, _ := mk("AAAA")
	idB, _, fidB, _ := mk("BBBB")
	_, tok := f.token(aidA, nil)
	hdr := map[string]string{"Authorization": "Bearer " + tok["access_token"].(string)}
	// Token A cannot fetch download data for B's file id.
	if st, _ := f.anon("POST", "/api/sends/access/file/"+fidB, nil, hdr); st != 404 {
		t.Fatalf("A's token on B's file id: %d", st)
	}
	_, dl := f.anon("POST", "/api/sends/access/file/"+fidA, nil, hdr)
	u := dl["url"].(string)
	_, tq, _ := strings.Cut(u, "?t=")
	q := "?t=" + tq
	// A's download token on B's path.
	r, _ := f.srv.Client().Get(f.srv.URL + "/api/sends/" + idB + "/" + fidB + q)
	r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("download token reused for another send: %d", r.StatusCode)
	}
	// Mixed ids: B's send with A's file id and vice versa.
	for _, p := range []string{idB + "/" + fidA, idA + "/" + fidB} {
		r, _ := f.srv.Client().Get(f.srv.URL + "/api/sends/" + p + q)
		r.Body.Close()
		if r.StatusCode != http.StatusNotFound {
			t.Fatalf("mixed ids %s: %d", p, r.StatusCode)
		}
	}
	r, _ = f.srv.Client().Get(f.srv.URL + "/api/sends/" + idA + "/" + fidA + q)
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusOK || string(b) != "AAAA" {
		t.Fatalf("own file: %d %q", r.StatusCode, b)
	}
	// An expired download link stops working.
	f.srv.Clock.Advance(sends.DownloadTTL + time.Minute)
	r, _ = f.srv.Client().Get(f.srv.URL + "/api/sends/" + idA + "/" + fidA + q)
	r.Body.Close()
	if r.StatusCode != http.StatusNotFound {
		t.Fatalf("expired link: %d", r.StatusCode)
	}
}

func TestUploadSizeChecks(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.MaxSendFileSize = 4 << 20 })
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()

	t.Run("declared above limit", func(t *testing.T) {
		b := map[string]any{"type": 1, "key": testutil.EncSym, "name": testutil.EncSym, "fileLength": 5 << 20,
			"file": map[string]any{"fileName": testutil.EncSym}, "deletionDate": f.deletion()}
		if st := alice.PostJSON("/api/sends/file/v2", b, nil); st != 400 {
			t.Fatalf("status %d", st)
		}
		b["fileLength"] = 0
		if st := alice.PostJSON("/api/sends/file/v2", b, nil); st != 400 {
			t.Fatalf("zero length: %d", st)
		}
		delete(b, "fileLength")
		if st := alice.PostJSON("/api/sends/file/v2", b, nil); st != 400 {
			t.Fatalf("no length: %d", st)
		}
	})
	t.Run("upload larger than announced", func(t *testing.T) {
		resp := f.createFile(alice, k, 10, nil)
		s := resp["sendResponse"].(map[string]any)
		st, _ := f.upload(alice, "/api"+resp["url"].(string), strings.Repeat("x", 3<<20))
		if st != 400 {
			t.Fatalf("oversize upload: %d", st)
		}
		// Like upstream the send is gone, and no file is left behind.
		if st := alice.GetJSON("/api/sends/"+s["id"].(string), nil); st != 404 {
			t.Fatalf("send survived: %d", st)
		}
		if _, err := f.srv.Deps.Files.Size("sends", s["id"].(string)+"/"+s["file"].(map[string]any)["id"].(string)); err == nil {
			t.Fatal("oversize file stored")
		}
	})
	t.Run("size mismatch", func(t *testing.T) {
		resp := f.createFile(alice, k, 3<<20, nil)
		s := resp["sendResponse"].(map[string]any)
		st, _ := f.upload(alice, "/api"+resp["url"].(string), "tiny")
		if st != 400 {
			t.Fatalf("short upload: %d", st)
		}
		if st := alice.GetJSON("/api/sends/"+s["id"].(string), nil); st != 404 {
			t.Fatalf("send survived: %d", st)
		}
	})
	t.Run("within leeway", func(t *testing.T) {
		resp := f.createFile(alice, k, 100, nil)
		s := resp["sendResponse"].(map[string]any)
		if st, _ := f.upload(alice, "/api"+resp["url"].(string), strings.Repeat("x", 150)); st != 200 {
			t.Fatalf("upload: %d", st)
		}
		var got map[string]any
		alice.MustGetJSON("/api/sends/"+s["id"].(string), &got)
		if got["file"].(map[string]any)["size"] != "150" {
			t.Fatalf("recorded size: %v", got["file"])
		}
	})
	t.Run("no data part", func(t *testing.T) {
		resp := f.createFile(alice, k, 10, nil)
		body, ct := multipartBody([3]string{"other", "", "x"})
		req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/api"+resp["url"].(string), body)
		req.Header.Set("Content-Type", ct)
		req.Header.Set("Authorization", "Bearer "+alice.AccessToken)
		r, _ := f.srv.Client().Do(req)
		r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("status %d", r.StatusCode)
		}
	})
}

func TestUserQuota(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.UserSendLimit = 1000 })
	alice := f.srv.NewUser("alice@example.com")
	bob := f.srv.NewUser("bob@example.com")
	k := testutil.NewSymmetricKey()
	f.createFile(alice, k, 600, nil)
	b := map[string]any{"type": 1, "key": testutil.EncSym, "name": testutil.EncSym, "fileLength": 600,
		"file": map[string]any{"fileName": testutil.EncSym}, "deletionDate": f.deletion()}
	if st := alice.PostJSON("/api/sends/file/v2", b, nil); st != 400 {
		t.Fatalf("over quota: %d", st)
	}
	// Quota is per user.
	if st := bob.PostJSON("/api/sends/file/v2", b, nil); st != 200 {
		t.Fatalf("bob: %d", st)
	}
}

func TestLegacyMultipartFileCreate(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	model, _ := json.Marshal(map[string]any{"type": 1, "key": alice.UserKey.Encrypt(k.Bytes()), "name": k.EncryptString("n"),
		"file": map[string]any{"fileName": k.EncryptString("x.bin")}, "deletionDate": f.deletion()})
	body, ct := multipartBody([3]string{"model", "", string(model)}, [3]string{"data", "blob", "legacy-bytes"})
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/api/sends/file", body)
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Authorization", "Bearer "+alice.AccessToken)
	r, err := f.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	var out map[string]any
	json.NewDecoder(r.Body).Decode(&out)
	if r.StatusCode != http.StatusOK || out["file"].(map[string]any)["size"] != "12" {
		t.Fatalf("legacy create: %d %v", r.StatusCode, out)
	}
	st, dl := f.anon("POST", "/api/sends/"+out["accessId"].(string)+"/access/file/"+out["file"].(map[string]any)["id"].(string), nil, nil)
	if st != 200 || dl["url"] == nil {
		t.Fatalf("access: %d %v", st, dl)
	}
}

func TestCrossUser(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	bob := f.srv.NewUser("bob@example.com")
	k := testutil.NewSymmetricKey()
	txt := f.createText(alice, k, "alice only", map[string]any{"password": "p", "authType": 1})
	id := txt["id"].(string)
	resp := f.createFile(alice, k, 5, nil)
	fs := resp["sendResponse"].(map[string]any)
	fid := fs["file"].(map[string]any)["id"].(string)

	for _, c := range []struct{ method, path string }{
		{"GET", "/api/sends/" + id},
		{"PUT", "/api/sends/" + id},
		{"DELETE", "/api/sends/" + id},
		{"PUT", "/api/sends/" + id + "/remove-password"},
		{"GET", "/api/sends/" + fs["id"].(string) + "/file/" + fid},
		{"POST", "/api/sends/" + fs["id"].(string) + "/file/" + fid},
	} {
		var body any
		if c.method == "PUT" && !strings.HasSuffix(c.path, "remove-password") {
			body = f.textBody(bob, k, "hijack", nil)
		}
		if st := bob.JSON(c.method, c.path, body, nil); st != 404 && st != 400 {
			t.Errorf("bob %s %s: %d", c.method, c.path, st)
		} else if st == 400 && c.method != "POST" {
			t.Errorf("bob %s %s: %d (want 404)", c.method, c.path, st)
		}
	}
	if st, msg := f.upload(bob, "/api/sends/"+fs["id"].(string)+"/file/"+fid, "12345"); st != 404 {
		t.Errorf("bob upload: %d %s", st, msg)
	}
	var l map[string]any
	bob.MustGetJSON("/api/sends", &l)
	if len(l["data"].([]any)) != 0 {
		t.Fatal("bob lists alice's sends")
	}
	// Alice's sends are untouched.
	var got map[string]any
	alice.MustGetJSON("/api/sends/"+id, &got)
	if got["authType"].(float64) != 1 {
		t.Fatalf("alice's send changed: %v", got)
	}
	// Unauthenticated owner endpoints.
	if st, _ := f.anon("GET", "/api/sends", nil, nil); st != 401 {
		t.Fatalf("anonymous list: %d", st)
	}
}

func TestSendsDisabledByConfig(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.SendsAllowed = false })
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	if st := alice.PostJSON("/api/sends", f.textBody(alice, k, "x", nil), nil); st != 400 {
		t.Fatalf("create: %d", st)
	}
	var l map[string]any
	alice.MustGetJSON("/api/sends", &l)
}

func TestPurgeAndUserDeletion(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()

	text := f.createText(alice, k, "x", nil)
	resp := f.createFile(alice, k, 4, nil)
	done := resp["sendResponse"].(map[string]any)
	f.upload(alice, "/api"+resp["url"].(string), "data")
	pending := f.createFile(alice, k, 4, nil)["sendResponse"].(map[string]any)

	if err := sends.Purge(t.Context(), f.srv.Deps); err != nil {
		t.Fatal(err)
	}
	var l map[string]any
	alice.MustGetJSON("/api/sends", &l)
	if len(l["data"].([]any)) != 3 {
		t.Fatalf("fresh sends purged: %d", len(l["data"].([]any)))
	}
	// A day later the never-uploaded file send goes.
	f.srv.Clock.Advance(25 * time.Hour)
	alice.MustLogin()
	sends.Purge(t.Context(), f.srv.Deps)
	if st := alice.GetJSON("/api/sends/"+pending["id"].(string), nil); st != 404 {
		t.Fatalf("pending send kept: %d", st)
	}
	if st := alice.GetJSON("/api/sends/"+done["id"].(string), nil); st != 200 {
		t.Fatalf("uploaded send purged: %d", st)
	}
	// Past the deletion date everything including files goes.
	fileID := done["file"].(map[string]any)["id"].(string)
	f.srv.Clock.Advance(8 * 24 * time.Hour)
	alice.MustLogin()
	if err := sends.Purge(t.Context(), f.srv.Deps); err != nil {
		t.Fatal(err)
	}
	alice.MustGetJSON("/api/sends", &l)
	if len(l["data"].([]any)) != 0 {
		t.Fatalf("expired sends kept: %v", l)
	}
	if _, err := f.srv.Deps.Files.Size("sends", done["id"].(string)+"/"+fileID); err == nil {
		t.Fatal("file kept after purge")
	}
	_ = text

	// Deleting the account removes send files.
	bob := f.srv.NewUser("bob@example.com")
	r := f.createFile(bob, k, 4, nil)
	bs := r["sendResponse"].(map[string]any)
	f.upload(bob, "/api"+r["url"].(string), "data")
	bfid := bs["file"].(map[string]any)["id"].(string)
	u, err := f.srv.Deps.Store.GetUserByEmail(t.Context(), "bob@example.com")
	if err != nil {
		t.Fatal(err)
	}
	var rs app.Removals
	if err := f.srv.Deps.Store.Tx(t.Context(), func(tx *store.Store) (err error) {
		rs, err = f.srv.Deps.Hooks.BeforeUserDelete(t.Context(), tx, u)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Deps.Files.Size("sends", bs["id"].(string)+"/"+bfid); err != nil {
		t.Fatal("send file removed before the transaction committed")
	}
	rs.Done()
	if _, err := f.srv.Deps.Files.Size("sends", bs["id"].(string)+"/"+bfid); err == nil {
		t.Fatal("send file survived user deletion hook")
	}
}

func TestSyncSection(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	f.createText(alice, k, "x", nil)
	sec, ok := f.srv.Deps.Hooks.SyncSection("sends")
	if !ok {
		t.Fatal("no sync section")
	}
	v, err := sec(t.Context(), alice.UserID)
	if err != nil || len(v.([]any)) != 1 {
		t.Fatalf("section: %v %v", v, err)
	}
	empty, _ := sec(t.Context(), "nobody")
	if empty == nil || len(empty.([]any)) != 0 {
		t.Fatal("empty section must be a non-nil empty slice")
	}
}
