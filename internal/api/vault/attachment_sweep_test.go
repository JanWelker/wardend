package vault_test

import (
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/vault"
	"github.com/JanWelker/wardend/internal/testutil"
)

// Attachment directories of ciphers that no longer exist (a file removal
// failed after the rows were deleted) are swept once old enough; those of
// existing ciphers never are.
func TestSweepAttachmentFiles(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	mk := func() (cid, name string) {
		var c map[string]any
		alice.MustPostJSON("/api/ciphers", map[string]any{"type": 2, "name": alice.UserKey.EncryptString("n"),
			"secureNote": map[string]any{"type": 0}}, &c)
		cid = c["id"].(string)
		return cid, cid + "/" + alice.UploadAttachment(cid, alice.UserKey, "f.txt", []byte("bytes"))
	}
	live, liveName := mk()
	gone, goneName := mk()
	// Remove the row only; the file stays, as after a failed file removal.
	if err := srv.Deps.Store.DeleteCipher(t.Context(), gone); err != nil {
		t.Fatal(err)
	}
	if err := vault.SweepAttachmentFiles(t.Context(), srv.Deps, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Deps.Files.Size("attachments", goneName); err != nil {
		t.Fatal("a young directory was swept")
	}
	if err := vault.SweepAttachmentFiles(t.Context(), srv.Deps, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Deps.Files.Size("attachments", goneName); err == nil {
		t.Fatal("orphan directory kept")
	}
	if _, err := srv.Deps.Files.Size("attachments", liveName); err != nil {
		t.Fatalf("file of the cipher %s swept: %v", live, err)
	}
}
