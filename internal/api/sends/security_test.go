package sends_test

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// A file send that announces a tiny size must not be able to store a large
// file and so slip past the per-user quota, even when repeated many times.
func TestUploadQuotaUsesRealSize(t *testing.T) {
	const quota = 1000
	f := newFixture(t, func(c *config.Config) { c.UserSendLimit = quota })
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	big := strings.Repeat("A", 1<<20)
	for i := 0; i < 5; i++ {
		resp := f.createFile(alice, k, 1, nil)
		id := resp["sendResponse"].(map[string]any)["id"].(string)
		if st, _ := f.upload(alice, "/api"+resp["url"].(string), big); st != 400 {
			t.Fatalf("upload of 1 MiB announced as 1 byte: %d", st)
		}
		if st := alice.GetJSON("/api/sends/"+id, nil); st != 404 {
			t.Fatalf("send survived the refused upload: %d", st)
		}
	}
	used, err := f.srv.Deps.Store.SendFileBytes(t.Context(), alice.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if used > quota {
		t.Fatalf("quota exceeded: %d bytes recorded with a %d byte quota", used, quota)
	}
	// An upload of exactly the announced size still works under a quota.
	resp := f.createFile(alice, k, 400, nil)
	if st, msg := f.upload(alice, "/api"+resp["url"].(string), strings.Repeat("x", 400)); st != 200 {
		t.Fatalf("exact upload: %d %s", st, msg)
	}
	// So does a slightly smaller one (the downward leeway stays).
	resp = f.createFile(alice, k, 400, nil)
	if st, msg := f.upload(alice, "/api"+resp["url"].(string), strings.Repeat("x", 300)); st != 200 {
		t.Fatalf("smaller upload: %d %s", st, msg)
	}
	if used, _ = f.srv.Deps.Store.SendFileBytes(t.Context(), alice.UserID); used != 700 {
		t.Fatalf("recorded usage %d, want 700", used)
	}
}

// parallelGuesses fires n requests at once and counts the ones that were
// evaluated (400) and the ones refused by the limiter (429).
func parallelGuesses(n int, do func(i int) int) (evaluated, limited int32) {
	var ev, lim atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			switch do(i) {
			case 400:
				ev.Add(1)
			case 429:
				lim.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()
	return ev.Load(), lim.Load()
}

// The per-send budget for wrong passwords must hold for parallel guesses
// too, not only for sequential ones.
func TestParallelPasswordGuessesLimited(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "x", map[string]any{"password": "right", "authType": 1})
	aid := s["accessId"].(string)
	evaluated, limited := parallelGuesses(50, func(i int) int {
		st, _ := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": fmt.Sprint("guess", i)}, nil)
		return st
	})
	if evaluated > 5 || evaluated+limited != 50 {
		t.Fatalf("50 parallel guesses: %d evaluated, %d limited (burst is 5)", evaluated, limited)
	}
}

func TestParallelOTPGuessesLimited(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com" })
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "for bob", map[string]any{"authType": 0, "emails": "bob@example.com"})
	aid := s["accessId"].(string)
	if st, _ := f.token(aid, url.Values{"email": {"bob@example.com"}}); st != 400 {
		t.Fatalf("request code: %d", st)
	}
	evaluated, limited := parallelGuesses(50, func(i int) int {
		st, _ := f.token(aid, url.Values{"email": {"bob@example.com"}, "otp": {fmt.Sprintf("x%05d", i)}})
		return st
	})
	if evaluated > 5 || evaluated+limited != 50 {
		t.Fatalf("50 parallel code guesses: %d evaluated, %d limited (burst is 5)", evaluated, limited)
	}
}

func TestSendAccessAttemptsConfigurable(t *testing.T) {
	f := newFixture(t, func(c *config.Config) {
		c.Lookup = config.MapLookup(map[string]string{"WARDEND_SEND_ACCESS_ATTEMPTS_BURST": "1"})
	})
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "x", map[string]any{"password": "right", "authType": 1})
	aid := s["accessId"].(string)
	for i, want := range []int{400, 429} {
		if st, _ := f.anon("POST", "/api/sends/access/"+aid, map[string]any{"password": "wrong"}, nil); st != want {
			t.Fatalf("attempt %d: %d, want %d", i, st, want)
		}
	}
	// A send without protection never touches the limiter.
	open := f.createText(alice, k, "x", nil)
	for i := 0; i < 3; i++ {
		if st, _ := f.anon("POST", "/api/sends/access/"+open["accessId"].(string), nil, nil); st != 200 {
			t.Fatalf("unprotected access %d: %d", i, st)
		}
	}
}

// An owner edit that loaded the send before its upload completed must not
// write the stale, unvalidated file metadata back.
func TestUpdateKeepsUploadedFileMeta(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	resp := f.createFile(alice, k, 4, nil)
	id := resp["sendResponse"].(map[string]any)["id"].(string)
	stale, err := f.srv.Deps.Store.GetSend(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if st, msg := f.upload(alice, "/api"+resp["url"].(string), "data"); st != 200 {
		t.Fatalf("upload: %d %s", st, msg)
	}
	stale.Name = "renamed"
	if err := f.srv.Deps.Store.UpdateSend(t.Context(), stale); err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	alice.MustGetJSON("/api/sends/"+id, &got)
	if got["name"] != "renamed" {
		t.Fatalf("edit lost: %v", got["name"])
	}
	if st, _ := f.anon("POST", "/api/sends/access/"+resp["sendResponse"].(map[string]any)["accessId"].(string), nil, nil); st != 200 {
		t.Fatalf("send unreachable after edit: file metadata was overwritten (%d)", st)
	}

	// The same through the API, with edits racing the upload.
	for i := 0; i < 5; i++ {
		resp := f.createFile(alice, k, 4, nil)
		id := resp["sendResponse"].(map[string]any)["id"].(string)
		body := map[string]any{"type": 1, "key": alice.UserKey.Encrypt(k.Bytes()), "name": k.EncryptString("n"),
			"deletionDate": f.deletion(), "disabled": false}
		var wg sync.WaitGroup
		for j := 0; j < 4; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				alice.PutJSON("/api/sends/"+id, body, nil)
			}()
		}
		if st, msg := f.upload(alice, "/api"+resp["url"].(string), "data"); st != 200 {
			t.Fatalf("upload: %d %s", st, msg)
		}
		wg.Wait()
		alice.MustGetJSON("/api/sends/"+id, &got)
		if fo, _ := got["file"].(map[string]any); fo == nil || fo["size"] != "4" {
			t.Fatalf("file metadata after racing edits: %v", got["file"])
		}
		if s, _ := f.srv.Deps.Store.GetSend(t.Context(), id); s == nil || !strings.Contains(s.Data, `"validated":true`) {
			t.Fatalf("validated flag lost by a racing edit")
		}
	}
}

// fileLink uploads a file send and returns its download path (with token).
func (f *fixture) fileLink(c *testutil.Client, k sendKey, extra map[string]any) (id string, path string) {
	f.t.Helper()
	resp := f.createFile(c, k, 4, extra)
	s := resp["sendResponse"].(map[string]any)
	if st, msg := f.upload(c, "/api"+resp["url"].(string), "data"); st != 200 {
		f.t.Fatalf("upload: %d %s", st, msg)
	}
	st, dl := f.anon("POST", "/api/sends/"+s["accessId"].(string)+"/access/file/"+s["file"].(map[string]any)["id"].(string), map[string]any{}, nil)
	if st != 200 {
		f.t.Fatalf("download link: %d", st)
	}
	_, rest, _ := strings.Cut(dl["url"].(string), "/api/sends/")
	return s["id"].(string), "/api/sends/" + rest
}

func (f *fixture) get(path string) (status int, body string) {
	f.t.Helper()
	r, err := f.srv.Client().Get(f.srv.URL + path)
	if err != nil {
		f.t.Fatal(err)
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return r.StatusCode, string(b)
}

// A download link that is still within its lifetime stops working once the
// send is disabled, expired or past its deletion date.
func TestDownloadRefusedForUnavailableSend(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()

	t.Run("disabled", func(t *testing.T) {
		id, path := f.fileLink(alice, k, nil)
		if st, body := f.get(path); st != http.StatusOK || body != "data" {
			t.Fatalf("download: %d", st)
		}
		alice.MustPutJSON("/api/sends/"+id, map[string]any{"type": 1, "key": alice.UserKey.Encrypt(k.Bytes()),
			"name": k.EncryptString("n"), "deletionDate": f.deletion(), "disabled": true}, nil)
		if st, _ := f.get(path); st != http.StatusNotFound {
			t.Fatalf("download of a disabled send: %d", st)
		}
	})
	t.Run("expired", func(t *testing.T) {
		exp := f.srv.Clock.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339)
		_, path := f.fileLink(alice, k, map[string]any{"expirationDate": exp})
		f.srv.Clock.Advance(3 * time.Minute)
		if st, _ := f.get(path); st != http.StatusNotFound {
			t.Fatalf("download of an expired send: %d", st)
		}
	})
	t.Run("deletion date", func(t *testing.T) {
		del := f.srv.Clock.Now().Add(2 * time.Minute).UTC().Format(time.RFC3339)
		_, path := f.fileLink(alice, k, map[string]any{"deletionDate": del})
		f.srv.Clock.Advance(3 * time.Minute)
		if st, _ := f.get(path); st != http.StatusNotFound {
			t.Fatalf("download of a send past its deletion date: %d", st)
		}
	})
	t.Run("access count is not re-checked", func(t *testing.T) {
		_, path := f.fileLink(alice, k, map[string]any{"maxAccessCount": 1})
		if st, _ := f.get(path); st != http.StatusOK {
			t.Fatalf("download of the last allowed access: %d", st)
		}
	})
}

// A send_access token is bound to the send as it was when the token was
// issued: an owner edit invalidates it, counting an access does not.
func TestAccessTokenInvalidatedByEdit(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "x", nil)
	aid := s["accessId"].(string)
	bearer := func() map[string]string {
		st, tok := f.token(aid, nil)
		if st != 200 {
			t.Fatalf("token: %d", st)
		}
		return map[string]string{"Authorization": "Bearer " + tok["access_token"].(string)}
	}
	hdr := bearer()
	for i := 0; i < 2; i++ {
		if st, _ := f.anon("POST", "/api/sends/access", nil, hdr); st != 200 {
			t.Fatalf("access %d with a fresh token: %d", i, st)
		}
	}
	f.srv.Clock.Advance(time.Second)
	alice.MustPutJSON("/api/sends/"+s["id"].(string), f.textBody(alice, k, "y", nil), nil)
	if st, _ := f.anon("POST", "/api/sends/access", nil, hdr); st != 401 {
		t.Fatalf("token issued before the edit: %d", st)
	}
	hdr = bearer()
	if st, view := f.anon("POST", "/api/sends/access", nil, hdr); st != 200 || decryptText(t, k, view) != "y" {
		t.Fatalf("token issued after the edit: %d", st)
	}
	// Removing the password (or any other edit) has the same effect.
	f.srv.Clock.Advance(time.Second)
	alice.MustPutJSON("/api/sends/"+s["id"].(string)+"/remove-password", nil, nil)
	if st, _ := f.anon("POST", "/api/sends/access", nil, hdr); st != 401 {
		t.Fatalf("token after remove-password: %d", st)
	}
}

// A mailed code is void after maxOTPGuesses wrong guesses even when the
// rate limiter would still allow more; the right code no longer works and a
// new one has to be requested, which starts with a fresh budget.
func TestEmailOTPVoidAfterWrongGuesses(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com" })
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "for bob", map[string]any{"authType": 0, "emails": "bob@example.com"})
	aid := s["accessId"].(string)
	form := func(otp string) url.Values { return url.Values{"email": {"bob@example.com"}, "otp": {otp}} }
	if st, _ := f.token(aid, url.Values{"email": {"bob@example.com"}}); st != 400 {
		t.Fatalf("request code: %d", st)
	}
	m, _ := f.srv.Mailer.Last("SendOTP", "bob@example.com")
	code := m.Args["code"].(string)
	for i := 0; i < maxOTPGuesses; i++ {
		if st, _ := f.token(aid, form(fmt.Sprintf("x%05d", i))); st != 400 {
			t.Fatalf("wrong guess %d: %d", i, st)
		}
	}
	if st, _ := f.token(aid, form(code)); st != 400 {
		t.Fatalf("the right code after %d wrong guesses must be void: %d", maxOTPGuesses, st)
	}
	// Ask again: a new code is mailed and works.
	if st, _ := f.token(aid, url.Values{"email": {"bob@example.com"}}); st != 400 {
		t.Fatalf("request new code: %d", st)
	}
	m2, _ := f.srv.Mailer.Last("SendOTP", "bob@example.com")
	if st, tok := f.token(aid, form(m2.Args["code"].(string))); st != 200 {
		t.Fatalf("new code: %d %v", st, tok)
	}
}

// The last allowed guess may still be the right one.
func TestEmailOTPRightCodeOnLastAttempt(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.SMTP.Host, c.SMTP.From = "smtp.invalid", "wardend@example.com" })
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	s := f.createText(alice, k, "for bob", map[string]any{"authType": 0, "emails": "bob@example.com"})
	aid := s["accessId"].(string)
	f.token(aid, url.Values{"email": {"bob@example.com"}})
	m, _ := f.srv.Mailer.Last("SendOTP", "bob@example.com")
	for i := 0; i < maxOTPGuesses-1; i++ {
		f.token(aid, url.Values{"email": {"bob@example.com"}, "otp": {fmt.Sprintf("x%05d", i)}})
	}
	if st, _ := f.token(aid, url.Values{"email": {"bob@example.com"}, "otp": {m.Args["code"].(string)}}); st != 200 {
		t.Fatalf("right code on the last attempt: %d", st)
	}
}

// maxOTPGuesses mirrors the handler's limit of guesses per emailed code.
const maxOTPGuesses = 3
