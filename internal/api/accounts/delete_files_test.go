package accounts_test

import (
	"errors"
	"testing"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/testutil"
)

// The delete transaction can still fail after the vault and sends hooks
// marked the user's files (here right before the user row goes): the files
// stay, with the account, and no removal marker is left.
func TestAccountDeleteFailureAfterHooksKeepsFiles(t *testing.T) {
	srv := testutil.NewServer(t)
	u := srv.NewUser("user@example.com")
	var c map[string]any
	u.MustPostJSON("/api/ciphers", map[string]any{"type": 2, "name": u.UserKey.EncryptString("n"),
		"secureNote": map[string]any{"type": 0}}, &c)
	cid := c["id"].(string)
	name := cid + "/" + u.UploadAttachment(cid, u.UserKey, "f.txt", []byte("bytes"))
	has := func() bool {
		_, err := srv.Deps.Files.Size(storage.Attachments, name)
		return err == nil
	}
	body := map[string]any{"masterPasswordHash": u.PasswordHash()}

	accounts.SetBeforeUserRowDelete(func() error { return errors.New("injected") })
	t.Cleanup(func() { accounts.SetBeforeUserRowDelete(nil) })
	if st, _ := u.ErrorMessage("DELETE", "/api/accounts", body); st/100 == 2 {
		t.Fatalf("delete succeeded despite the injected failure: %d", st)
	}
	if _, err := srv.Deps.Store.GetUser(t.Context(), u.UserID); err != nil {
		t.Fatalf("user gone after a failed delete: %v", err)
	}
	if !has() {
		t.Fatal("attachment file lost although the account still exists")
	}
	if l, _ := srv.Deps.Files.ListRemovals(storage.Attachments); len(l) != 0 {
		t.Fatalf("removal markers left after a failed delete: %v", l)
	}

	accounts.SetBeforeUserRowDelete(nil)
	if st, msg := u.ErrorMessage("DELETE", "/api/accounts", body); st/100 != 2 {
		t.Fatalf("delete: %d %s", st, msg)
	}
	if has() {
		t.Fatal("attachment file kept after the account was deleted")
	}
	if l, _ := srv.Deps.Files.ListRemovals(storage.Attachments); len(l) != 0 {
		t.Fatalf("removal markers left after the removal: %v", l)
	}
}
