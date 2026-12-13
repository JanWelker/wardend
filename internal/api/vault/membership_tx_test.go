package vault_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/api/vault"
	"github.com/JanWelker/wardend/internal/testutil"
)

// orgWriter is an organization with a collection, an owner and a member
// with write access to it, and a cipher in that collection.
func orgWriter(t *testing.T, srv *testutil.Server) (o *org, owner, writer *testutil.Client, memberID, cipherID string) {
	t.Helper()
	owner = srv.NewUser("owner@example.com")
	writer = srv.NewUser("writer@example.com")
	o = newOrg(t, srv)
	o.member(t, owner, 0, 2, false)
	memberID = o.member(t, writer, 2, 2, false)
	col := o.collection(t, "")
	o.grant(t, writer, col, false, false, false)
	return o, owner, writer, memberID, orgCipher(t, owner, o.ID, col)
}

// A membership removed after the request started, but before its write
// transaction, decides the write: the access is read inside the transaction.
func TestMembershipRemovalBeforeWriteIsSeen(t *testing.T) {
	srv := testutil.NewServer(t)
	o, owner, writer, memberID, id := orgWriter(t, srv)
	vault.SetBeforeAccessTx(func(userID string) {
		if userID == writer.UserID {
			exec(t, srv, `DELETE FROM users_organizations WHERE uuid=?`, memberID)
		}
	})
	t.Cleanup(func() { vault.SetBeforeAccessTx(nil) })

	body := loginBody(writer, "changed by a former member")
	body["organizationId"] = o.ID
	if st := writer.PutJSON("/api/ciphers/"+id, body, nil); st != http.StatusNotFound {
		t.Fatalf("update after the membership was removed: %d", st)
	}
	var c map[string]any
	owner.MustGetJSON("/api/ciphers/"+id, &c)
	if c["name"] == body["name"] {
		t.Fatal("the cipher was changed")
	}
}

// The upload of an attachment's file is checked again when it is stored:
// a membership removed while the file was streaming ends the upload, and the
// announced attachment goes with it.
func TestMembershipRemovalDuringAttachmentUpload(t *testing.T) {
	srv := testutil.NewServer(t)
	_, owner, writer, memberID, id := orgWriter(t, srv)
	data := make([]byte, 4096)
	var a struct {
		AttachmentID string `json:"attachmentId"`
		URL          string `json:"url"`
	}
	writer.MustPostJSON("/api/ciphers/"+id+"/attachment/v2", map[string]any{
		"key": writer.UserKey.Encrypt(testutil.NewSymmetricKey().Bytes()), "fileName": writer.UserKey.EncryptString("f"),
		"fileSize": len(data),
	}, &a)
	// The hook runs after the file was read, right before the transaction
	// that records it.
	vault.SetBeforeAccessTx(func(userID string) {
		if userID == writer.UserID {
			exec(t, srv, `DELETE FROM users_organizations WHERE uuid=?`, memberID)
		}
	})
	t.Cleanup(func() { vault.SetBeforeAccessTx(nil) })
	if st := writer.Multipart("/api"+a.URL, nil, "data", "file", data); st != http.StatusNotFound {
		t.Fatalf("upload after the membership was removed: %d", st)
	}
	var c struct {
		Attachments []any `json:"attachments"`
	}
	owner.MustGetJSON("/api/ciphers/"+id, &c)
	if len(c.Attachments) != 0 {
		t.Fatalf("the attachment was kept: %v", c.Attachments)
	}
	if fileExists(srv, id+"/"+a.AttachmentID) {
		t.Fatal("the file was kept")
	}
}

// Deleting an attachment is decided on the membership as committed too.
func TestMembershipRemovalBeforeAttachmentDelete(t *testing.T) {
	srv := testutil.NewServer(t)
	_, owner, writer, memberID, id := orgWriter(t, srv)
	att := owner.UploadAttachment(id, owner.UserKey, "f", make([]byte, 100))
	vault.SetBeforeAccessTx(func(userID string) {
		if userID == writer.UserID {
			exec(t, srv, `DELETE FROM users_organizations WHERE uuid=?`, memberID)
		}
	})
	t.Cleanup(func() { vault.SetBeforeAccessTx(nil) })
	if st := writer.Delete("/api/ciphers/"+id+"/attachment/"+att, nil); st != http.StatusNotFound {
		t.Fatalf("delete after the membership was removed: %d", st)
	}
	if !fileExists(srv, id+"/"+att) {
		t.Fatal("the attachment was deleted")
	}
}
