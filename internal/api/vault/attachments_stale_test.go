package vault_test

import (
	"bytes"
	"mime/multipart"
	"net/http"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/testutil"
)

func multipartWithRevision(t *testing.T, key, last string) (body *bytes.Buffer, contentType string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	mw.WriteField("key", key)
	if last != "" {
		mw.WriteField("lastKnownRevisionDate", last)
	}
	fw, err := mw.CreateFormFile("data", "2.encryptedname")
	if err != nil {
		t.Fatal(err)
	}
	fw.Write([]byte("data"))
	mw.Close()
	return &buf, mw.FormDataContentType()
}

// A client whose copy of the cipher is older than the stored one (another
// client edited or re-keyed the item) cannot add an attachment: upstream
// refuses it on the v2 announce and on the legacy upload and attachment-admin
// routes, with the error of a stale cipher update.
func TestAttachmentRoutesRefuseStaleRevision(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	c := createCipher(t, alice, "item")
	id := c["id"].(string)
	stale := c["revisionDate"].(string)

	srv.Clock.Advance(time.Minute)
	alice.MustLogin()
	upd := loginBody(alice, "edited")
	upd["lastKnownRevisionDate"] = stale
	alice.MustPutJSON("/api/ciphers/"+id, upd, nil)
	var cur struct {
		RevisionDate string `json:"revisionDate"`
	}
	alice.MustGetJSON("/api/ciphers/"+id, &cur)
	if cur.RevisionDate == stale {
		t.Fatal("setup: revision did not move")
	}
	count := func() int { return len(attachmentIDs(t, alice, id)) }
	announce := func(last any) int {
		body := map[string]any{
			"key": alice.UserKey.EncryptString("k"), "fileName": alice.UserKey.EncryptString("f"), "fileSize": 10,
		}
		if last != nil {
			body["lastKnownRevisionDate"] = last
		}
		return alice.PostJSON("/api/ciphers/"+id+"/attachment/v2", body, nil)
	}
	legacy := func(path, last string) int {
		body, ct := multipartWithRevision(t, alice.UserKey.EncryptString("k"), last)
		alice.ExtraHeaders.Set("Content-Type", ct)
		defer alice.ExtraHeaders.Del("Content-Type")
		resp := alice.Do("POST", path, body)
		resp.Body.Close()
		return resp.StatusCode
	}

	if st := announce(stale); st != http.StatusBadRequest {
		t.Errorf("v2 announce with a stale date: %d, want 400", st)
	}
	if st := legacy("/api/ciphers/"+id+"/attachment", stale); st != http.StatusBadRequest {
		t.Errorf("legacy upload with a stale date: %d, want 400", st)
	}
	if st := legacy("/api/ciphers/"+id+"/attachment", "not a date"); st != http.StatusBadRequest {
		t.Errorf("legacy upload with a bad date: %d, want 400", st)
	}
	if n := count(); n != 0 {
		t.Fatalf("%d attachments after refused writes", n)
	}

	// The current date, no date, and a date within the 1s tolerance work.
	if st := announce(cur.RevisionDate); st != http.StatusOK {
		t.Errorf("v2 announce with the current date: %d", st)
	}
	if st := announce(nil); st != http.StatusOK {
		t.Errorf("v2 announce without a date: %d", st)
	}
	if st := legacy("/api/ciphers/"+id+"/attachment", cur.RevisionDate); st != http.StatusOK {
		t.Errorf("legacy upload with the current date: %d", st)
	}
	if st := legacy("/api/ciphers/"+id+"/attachment", ""); st != http.StatusOK {
		t.Errorf("legacy upload without a date: %d", st)
	}
	if n := count(); n != 4 {
		t.Errorf("%d attachments, want 4", n)
	}
}
