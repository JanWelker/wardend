package vault_test

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/vault"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

func uploadedAt(t *testing.T, srv *testutil.Server, attID string) (set bool) {
	t.Helper()
	var v *string
	if err := srv.Deps.Store.DB().QueryRow(`SELECT uploaded_at FROM attachments WHERE id=?`, attID).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v != nil
}

func attachmentIDs(t *testing.T, c *testutil.Client, cipherID string) map[string]bool {
	t.Helper()
	var out struct {
		Attachments []struct {
			ID string `json:"id"`
		} `json:"attachments"`
	}
	c.MustGetJSON("/api/ciphers/"+cipherID, &out)
	ids := map[string]bool{}
	for _, a := range out.Attachments {
		ids[a.ID] = true
	}
	return ids
}

// A never-uploaded attachment is listed like upstream lists it, can be
// renewed and cannot be downloaded; uploading marks it, after which it can be
// downloaded, cannot be renewed or uploaded again.
func TestAttachmentUploadedFlag(t *testing.T) {
	srv := testutil.NewServer(t)
	srv.Config.Domain = srv.URL
	alice := srv.NewUser("alice@example.com")
	id := createCipher(t, alice, "x")["id"].(string)
	data := []byte("0123456789abcdef")
	aid, path := announce(t, alice, id, len(data))

	if uploadedAt(t, srv, aid) {
		t.Fatal("announced attachment already marked uploaded")
	}
	if !attachmentIDs(t, alice, id)[aid] {
		t.Fatal("pending attachment missing from the cipher")
	}
	if !syncCiphersAttachments(t, alice)[aid] {
		t.Fatal("pending attachment missing from sync")
	}
	var meta map[string]any
	alice.MustGetJSON("/api/ciphers/"+id+"/attachment/"+aid, &meta)
	if st, _ := srv.Download(meta["url"].(string)); st != http.StatusNotFound {
		t.Fatalf("download of a pending attachment: %d", st)
	}
	alice.MustGetJSON("/api/ciphers/"+id+"/attachment/"+aid+"/renew", nil)

	if st, err := rawUpload(srv, alice.AccessToken, path, data); err != nil || st != http.StatusOK {
		t.Fatalf("upload: %d %v", st, err)
	}
	if !uploadedAt(t, srv, aid) {
		t.Fatal("uploaded attachment not marked")
	}
	if st := alice.GetJSON("/api/ciphers/"+id+"/attachment/"+aid+"/renew", nil); st != http.StatusNotFound {
		t.Fatalf("renew after upload: %d", st)
	}
	if st, err := rawUpload(srv, alice.AccessToken, path, []byte("fedcba9876543210")); err != nil || st != http.StatusBadRequest {
		t.Fatalf("second upload: %d %v", st, err)
	}
	alice.MustGetJSON("/api/ciphers/"+id+"/attachment/"+aid, &meta)
	if st, got := srv.Download(meta["url"].(string)); st != http.StatusOK || !bytes.Equal(got, data) {
		t.Fatalf("download: %d %q", st, got)
	}
}

func syncCiphersAttachments(t *testing.T, c *testutil.Client) map[string]bool {
	t.Helper()
	var out struct {
		Ciphers []struct {
			Attachments []struct {
				ID string `json:"id"`
			} `json:"attachments"`
		} `json:"ciphers"`
	}
	c.MustGetJSON("/api/sync?excludeDomains=true", &out)
	ids := map[string]bool{}
	for _, ci := range out.Ciphers {
		for _, a := range ci.Attachments {
			ids[a.ID] = true
		}
	}
	return ids
}

// The legacy upload creates the attachment together with its file, so it is
// uploaded at once.
func TestAttachmentLegacyUploadIsUploaded(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	id := createCipher(t, alice, "x")["id"].(string)
	if st := upload(t, alice, "/api/ciphers/"+id+"/attachment", alice.UserKey.EncryptString("k"), []byte("data")); !is2xx(st) {
		t.Fatalf("legacy upload: %d", st)
	}
	var n int
	if err := srv.Deps.Store.DB().QueryRow(`SELECT COUNT(*) FROM attachments WHERE cipher_uuid=? AND uploaded_at IS NOT NULL AND created_at IS NOT NULL`, id).Scan(&n); err != nil || n != 1 {
		t.Fatalf("legacy attachment marked uploaded: %d %v", n, err)
	}
}

// A failed validation keeps nothing, and an upload that is refused because
// another one completed never touches the winner's file.
func TestAttachmentFailedUploadKeepsWinner(t *testing.T) {
	srv := testutil.NewServer(t)
	srv.Config.Domain = srv.URL
	alice := srv.NewUser("alice@example.com")
	id := createCipher(t, alice, "x")["id"].(string)

	// Size mismatch: the pending attachment is removed.
	bad, badPath := announce(t, alice, id, 8<<20)
	if st, err := rawUpload(srv, alice.AccessToken, badPath, []byte("tiny")); err != nil || is2xx(st) {
		t.Fatalf("mismatching upload: %d %v", st, err)
	}
	if attachmentIDs(t, alice, id)[bad] {
		t.Fatal("rejected attachment kept")
	}

	// Another instance completed the upload while this one was working: the
	// row is already marked, the late upload is refused and the file stays.
	data := []byte("winner-content!!")
	aid, path := announce(t, alice, id, len(data))
	if st, err := rawUpload(srv, alice.AccessToken, path, data); err != nil || st != http.StatusOK {
		t.Fatalf("upload: %d %v", st, err)
	}
	if st, err := rawUpload(srv, alice.AccessToken, path, []byte("loser-content!!!")); err != nil || st != http.StatusBadRequest {
		t.Fatalf("late upload: %d %v", st, err)
	}
	var meta map[string]any
	alice.MustGetJSON("/api/ciphers/"+id+"/attachment/"+aid, &meta)
	if st, got := srv.Download(meta["url"].(string)); st != http.StatusOK || !bytes.Equal(got, data) {
		t.Fatalf("winner's file changed: %d %q", st, got)
	}
}

// The purge job removes announced attachments whose file never came, frees
// their quota and leaves uploaded and fresh ones alone.
func TestPurgePendingAttachments(t *testing.T) {
	srv := testutil.NewServer(t, func(c *config.Config) { c.UserAttachmentLimit = 1 << 20 })
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	id := createCipher(t, alice, "x")["id"].(string)
	bobCipher := createCipher(t, bob, "y")["id"].(string)

	data := []byte("0123456789abcdef")
	done, donePath := announce(t, alice, id, len(data))
	srv.Config.Domain = srv.URL
	if st, err := rawUpload(srv, alice.AccessToken, donePath, data); err != nil || st != http.StatusOK {
		t.Fatalf("upload: %d %v", st, err)
	}
	stale, _ := announce(t, alice, id, 1000)
	bobStale, _ := announce(t, bob, bobCipher, 1000)
	if used := usedBy(t, srv, "alice@example.com"); used != int64(len(data))+1000 {
		t.Fatalf("used %d", used)
	}

	srv.Clock.Advance(23 * time.Hour)
	alice.MustLogin()
	fresh, _ := announce(t, alice, id, 500)
	if err := vault.PurgePendingAttachments(t.Context(), srv.Deps); err != nil {
		t.Fatal(err)
	}
	if ids := attachmentIDs(t, alice, id); len(ids) != 3 {
		t.Fatalf("purged too early: %v", ids)
	}

	srv.Clock.Advance(2 * time.Hour)
	alice.MustLogin()
	bob.MustLogin()
	if err := vault.PurgePendingAttachments(t.Context(), srv.Deps); err != nil {
		t.Fatal(err)
	}
	ids := attachmentIDs(t, alice, id)
	if ids[stale] || !ids[done] || !ids[fresh] {
		t.Fatalf("after purge: %v (stale %s done %s fresh %s)", ids, stale, done, fresh)
	}
	if attachmentIDs(t, bob, bobCipher)[bobStale] {
		t.Fatal("bob's stale attachment kept")
	}
	if used := usedBy(t, srv, "alice@example.com"); used != int64(len(data))+500 {
		t.Fatalf("quota after purge: %d", used)
	}
	// The uploaded attachment still downloads.
	var meta map[string]any
	alice.MustGetJSON("/api/ciphers/"+id+"/attachment/"+done, &meta)
	if st, got := srv.Download(meta["url"].(string)); st != http.StatusOK || !bytes.Equal(got, data) {
		t.Fatalf("download after purge: %d", st)
	}
}
