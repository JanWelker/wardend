package vault_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// Attachment file names and keys are stored and synced as the client sent
// them, so every route that sets one refuses a value that is not an encrypted
// string (a plaintext name means a client leaked it). Rows written earlier are
// not re-validated.
func TestAttachmentNameAndKeyMustBeEncStrings(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	id := createCipher(t, alice, "item")["id"].(string)
	enc := func(s string) string { return alice.UserKey.EncryptString(s) }
	count := func() int { return len(attachmentIDs(t, alice, id)) }

	t.Run("v2 announce", func(t *testing.T) {
		for name, body := range map[string]map[string]any{
			"plaintext name": {"key": enc("k"), "fileName": "tax-return-2026.pdf", "fileSize": 10},
			"plaintext key":  {"key": "not-encrypted", "fileName": enc("f"), "fileSize": 10},
		} {
			if st := alice.PostJSON("/api/ciphers/"+id+"/attachment/v2", body, nil); st != http.StatusBadRequest {
				t.Errorf("%s: %d, want 400", name, st)
			}
		}
		if n := count(); n != 0 {
			t.Fatalf("%d attachments left behind", n)
		}
		ok := map[string]any{"key": enc("k"), "fileName": enc("f"), "fileSize": 10}
		if st := alice.PostJSON("/api/ciphers/"+id+"/attachment/v2", ok, nil); st != http.StatusOK {
			t.Fatalf("valid announce: %d", st)
		}
	})

	t.Run("legacy upload", func(t *testing.T) {
		before := count()
		if st := alice.Multipart("/api/ciphers/"+id+"/attachment", map[string]string{"key": enc("k")},
			"data", "tax-return-2026.pdf", []byte("0123456789")); st != http.StatusBadRequest {
			t.Errorf("plaintext file name: %d, want 400", st)
		}
		if st := alice.Multipart("/api/ciphers/"+id+"/attachment", map[string]string{"key": "not-encrypted"},
			"data", enc("f"), []byte("0123456789")); st != http.StatusBadRequest {
			t.Errorf("plaintext key: %d, want 400", st)
		}
		if n := count(); n != before {
			t.Fatalf("attachments %d -> %d after refused uploads", before, n)
		}
		if st := alice.Multipart("/api/ciphers/"+id+"/attachment", map[string]string{"key": enc("k")},
			"data", enc("f"), []byte("0123456789")); st != http.StatusOK {
			t.Fatalf("valid upload: %d", st)
		}
		// Base64 contains "/": the name must arrive whole, not cut at the slash.
		slashed := "2./////////////////////w==|/+/+|//////////////////////////////////////////8="
		if st := alice.Multipart("/api/ciphers/"+id+"/attachment", map[string]string{"key": enc("k")},
			"data", slashed, []byte("0123456789")); st != http.StatusOK {
			t.Fatalf("upload with slashes in the name: %d", st)
		}
		var n int
		if err := srv.Deps.Store.DB().QueryRow(`SELECT COUNT(*) FROM attachments WHERE cipher_uuid=? AND file_name=?`, id, slashed).Scan(&n); err != nil || n != 1 {
			t.Fatalf("stored name cut at a slash: %d %v", n, err)
		}
	})

	t.Run("share and attachments2", func(t *testing.T) {
		var ids []string
		for a := range attachmentIDs(t, alice, id) {
			ids = append(ids, a)
		}
		att := ids[0]
		// Attachment share replaces the attachment through the legacy upload.
		share := "/api/ciphers/" + id + "/attachment/" + att + "/share"
		if st := alice.Multipart(share, map[string]string{"key": enc("k")},
			"data", "plaintext.pdf", []byte("0123456789")); st != http.StatusBadRequest {
			t.Errorf("share with a plaintext file name: %d, want 400", st)
		}
		if !attachmentIDs(t, alice, id)[att] {
			t.Fatal("refused share removed the attachment")
		}
		// attachments2 re-keys through cipher update, sharing and rotation.
		for name, a2 := range map[string]map[string]any{
			"plaintext name": {att: map[string]any{"fileName": "plaintext.pdf", "key": enc("k")}},
			"plaintext key":  {att: map[string]any{"fileName": enc("f"), "key": "plain"}},
		} {
			body := loginBody(alice, "renamed")
			body["attachments2"] = a2
			if st := alice.PutJSON("/api/ciphers/"+id, body, nil); st != http.StatusBadRequest {
				t.Errorf("attachments2 %s: %d, want 400", name, st)
			}
		}
		body := loginBody(alice, "renamed")
		body["attachments2"] = map[string]any{att: map[string]any{"fileName": enc("f2"), "key": enc("k2")}}
		if st := alice.PutJSON("/api/ciphers/"+id, body, nil); st != http.StatusOK {
			t.Errorf("valid attachments2: %d", st)
		}
	})
}
