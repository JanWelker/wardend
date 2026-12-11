package orgs_test

import (
	"bytes"
	"context"
	"errors"
	"mime/multipart"
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
	"github.com/JanWelker/wardend/internal/testutil"
)

// deleteFixture is a user with an attachment and a file Send.
type deleteFixture struct {
	cid, aid string
	sendFile string
	want     []byte
}

func (e *env) fileFixture(u *testutil.Client) deleteFixture {
	e.t.Helper()
	var c map[string]any
	u.MustPostJSON("/api/ciphers", map[string]any{"type": 2, "name": u.UserKey.EncryptString("with file"),
		"secureNote": map[string]any{"type": 0}}, &c)
	d := deleteFixture{cid: c["id"].(string), want: []byte("encrypted file bytes")}
	d.aid = u.UploadAttachment(d.cid, u.UserKey, "doc.txt", d.want)

	k := testutil.NewSymmetricKey()
	var r map[string]any
	u.MustPostJSON("/api/sends/file/v2", map[string]any{
		"type": 1, "key": u.UserKey.Encrypt(k.Bytes()), "name": k.EncryptString("file send"), "fileLength": 4,
		"file":         map[string]any{"fileName": k.EncryptString("a.txt")},
		"deletionDate": e.Clock.Now().AddDate(0, 0, 7).UTC().Format("2006-01-02T15:04:05Z"), "disabled": false,
	}, &r)
	s := r["sendResponse"].(map[string]any)
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("data", "enc-name")
	_, _ = fw.Write([]byte("data"))
	_ = mw.Close()
	req, _ := http.NewRequest(http.MethodPost, e.URL+"/api"+r["url"].(string), &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+u.AccessToken)
	resp, err := e.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("send upload: %d", resp.StatusCode)
	}
	d.sendFile = s["id"].(string) + "/" + s["file"].(map[string]any)["id"].(string)
	return d
}

func (e *env) requireFiles(u *testutil.Client, d deleteFixture, why string) {
	e.t.Helper()
	var meta struct{ URL string }
	u.MustGetJSON("/api/ciphers/"+d.cid+"/attachment/"+d.aid, &meta)
	if st, body := e.Download(meta.URL); st != 200 || !bytes.Equal(body, d.want) {
		e.t.Fatalf("%s: attachment download %d (%d bytes)", why, st, len(body))
	}
	if _, err := e.Deps.Files.Size("sends", d.sendFile); err != nil {
		e.t.Fatalf("%s: send file: %v", why, err)
	}
}

// The last owner's deletion is refused by the orgs hook, which runs after
// the vault and sends hooks; the files must survive the refusal.
func TestRefusedAccountDeleteKeepsFiles(t *testing.T) {
	e := newEnv(t)
	owner := e.NewUser("owner@example.com")
	e.newOrg(owner) // the only owner: deleting the account is refused
	d := e.fileFixture(owner)
	e.requireFiles(owner, d, "before")

	st, _ := owner.ErrorMessage("DELETE", "/api/accounts", map[string]any{"masterPasswordHash": owner.PasswordHash()})
	if st == 200 || st == 204 {
		t.Fatalf("deleting the last owner's account succeeded: %d", st)
	}
	e.requireFiles(owner, d, "after the refused deletion")
}

// Any later failure in the delete transaction (here a hook registered after
// the built-in ones) must keep the files as well.
func TestFailedAccountDeleteKeepsFiles(t *testing.T) {
	e := newEnv(t)
	u := e.NewUser("user@example.com")
	d := e.fileFixture(u)
	e.Deps.Hooks.OnBeforeUserDelete(func(_ context.Context, _ *store.Store, _ *model.User) error {
		return errors.New("injected failure")
	})
	st, _ := u.ErrorMessage("DELETE", "/api/accounts", map[string]any{"masterPasswordHash": u.PasswordHash()})
	if st == 200 || st == 204 {
		t.Fatalf("delete succeeded despite the injected failure: %d", st)
	}
	e.requireFiles(u, d, "after the failed deletion")
}

// A successful deletion removes the files once it committed.
func TestAccountDeleteRemovesFiles(t *testing.T) {
	e := newEnv(t)
	u := e.NewUser("user@example.com")
	d := e.fileFixture(u)
	if st, msg := u.ErrorMessage("DELETE", "/api/accounts", map[string]any{"masterPasswordHash": u.PasswordHash()}); st != 200 && st != 204 {
		t.Fatalf("delete: %d %s", st, msg)
	}
	if _, err := e.Deps.Files.Size("sends", d.sendFile); err == nil {
		t.Fatal("send file kept")
	}
	if _, err := e.Deps.Files.Size("attachments", d.cid+"/"+d.aid); err == nil {
		t.Fatal("attachment file kept")
	}
}
