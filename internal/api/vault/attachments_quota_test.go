package vault_test

import (
	"bytes"
	"context"
	"fmt"
	"mime/multipart"
	"net/http"
	"sync"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// announce creates a v2 attachment of the given size and returns its id and
// upload path.
func announce(t *testing.T, c *testutil.Client, cipherID string, size int) (id, path string) {
	t.Helper()
	var a struct {
		AttachmentID string `json:"attachmentId"`
		URL          string `json:"url"`
	}
	c.MustPostJSON("/api/ciphers/"+cipherID+"/attachment/v2", map[string]any{
		"key": c.UserKey.EncryptString("k"), "fileName": c.UserKey.EncryptString("f"), "fileSize": size,
	}, &a)
	return a.AttachmentID, "/api" + a.URL
}

// rawUpload posts data as the "data" part; safe to call from goroutines.
func rawUpload(srv *testutil.Server, token, path string, data []byte) (int, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("data", "file")
	if err != nil {
		return 0, err
	}
	if _, err := fw.Write(data); err != nil {
		return 0, err
	}
	if err := mw.Close(); err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+path, &buf)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := srv.Client().Do(req)
	if err != nil {
		return 0, err
	}
	resp.Body.Close()
	return resp.StatusCode, nil
}

// uploadAll runs one upload per path concurrently and returns the codes.
func uploadAll(t *testing.T, srv *testutil.Server, token string, paths []string, data func(i int) []byte) []int {
	t.Helper()
	codes := make([]int, len(paths))
	errs := make([]error, len(paths))
	var wg sync.WaitGroup
	for i := range paths {
		wg.Go(func() { codes[i], errs[i] = rawUpload(srv, token, paths[i], data(i)) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	return codes
}

func usedBy(t *testing.T, srv *testutil.Server, email string) int64 {
	t.Helper()
	u, err := srv.Deps.Store.GetUserByEmail(t.Context(), email)
	if err != nil {
		t.Fatal(err)
	}
	used, err := srv.Deps.Store.AttachmentSizeByUser(t.Context(), u.ID)
	if err != nil {
		t.Fatal(err)
	}
	return used
}

// Concurrent uploads of announced attachments must not exceed the storage
// limit: each used to see the full remaining quota and to be allowed 1 MiB
// over its announced size.
func TestAttachmentQuotaConcurrentUploads(t *testing.T) {
	const limit = 100 << 10
	srv := testutil.NewServer(t, func(c *config.Config) { c.UserAttachmentLimit = limit })
	alice := srv.NewUser("alice@example.com")
	id := createCipher(t, alice, "x")["id"].(string)

	// Announced as empty, uploaded with 90 KiB each.
	const n = 8
	paths := make([]string, n)
	for i := range paths {
		_, paths[i] = announce(t, alice, id, 0)
	}
	codes := uploadAll(t, srv, alice.AccessToken, paths, func(int) []byte { return bytes.Repeat([]byte{1}, 90<<10) })
	if used := usedBy(t, srv, "alice@example.com"); used > limit {
		t.Fatalf("quota exceeded: used %d > limit %d (codes %v)", used, limit, codes)
	}
	for i, st := range codes {
		if is2xx(st) {
			t.Errorf("upload %d larger than announced accepted: %d", i, st)
		}
	}

	// Honest concurrent uploads within the quota all succeed.
	const size = 20 << 10
	paths = paths[:4]
	for i := range paths {
		_, paths[i] = announce(t, alice, id, size)
	}
	codes = uploadAll(t, srv, alice.AccessToken, paths, func(int) []byte { return bytes.Repeat([]byte{2}, size) })
	for i, st := range codes {
		if !is2xx(st) {
			t.Errorf("upload %d within quota: %d", i, st)
		}
	}
	if used := usedBy(t, srv, "alice@example.com"); used != 4*size {
		t.Fatalf("used %d, want %d", used, 4*size)
	}
}

// An uploaded attachment's file is never replaced, also not by concurrent
// uploads: exactly one wins and its content stays.
func TestAttachmentSecondUploadRefused(t *testing.T) {
	srv := testutil.NewServer(t)
	srv.Config.Domain = srv.URL
	alice := srv.NewUser("alice@example.com")
	bob := srv.NewUser("bob@example.com")
	id := createCipher(t, alice, "x")["id"].(string)
	aid, path := announce(t, alice, id, 16)

	content := func(i int) []byte { return []byte(fmt.Sprintf("content-%08d", i)) }
	if st, err := rawUpload(srv, bob.AccessToken, path, content(99)); err != nil || is2xx(st) {
		t.Fatalf("bob uploaded into alice's attachment: %d %v", st, err)
	}
	const n = 8
	paths := make([]string, n)
	for i := range paths {
		paths[i] = path
	}
	codes := uploadAll(t, srv, alice.AccessToken, paths, content)
	winner := -1
	for i, st := range codes {
		if is2xx(st) {
			if winner >= 0 {
				t.Fatalf("two uploads accepted: %v", codes)
			}
			winner = i
		}
	}
	if winner < 0 {
		t.Fatalf("no upload accepted: %v", codes)
	}
	if st, err := rawUpload(srv, alice.AccessToken, path, content(100)); err != nil || st != http.StatusBadRequest {
		t.Fatalf("later re-upload: %d %v", st, err)
	}

	var meta map[string]any
	alice.MustGetJSON("/api/ciphers/"+id+"/attachment/"+aid, &meta)
	st, got := srv.Download(meta["url"].(string))
	if st != http.StatusOK || !bytes.Equal(got, content(winner)) {
		t.Fatalf("download: %d %q, want %q", st, got, content(winner))
	}
}

// With a storage limit the upload may not exceed the announced size; without
// one the upstream leeway stays.
func TestAttachmentUploadLargerThanAnnounced(t *testing.T) {
	t.Run("limit", func(t *testing.T) {
		srv := testutil.NewServer(t, func(c *config.Config) { c.UserAttachmentLimit = 1 << 20 })
		alice := srv.NewUser("alice@example.com")
		id := createCipher(t, alice, "x")["id"].(string)
		_, path := announce(t, alice, id, 10)
		if st, err := rawUpload(srv, alice.AccessToken, path, bytes.Repeat([]byte{1}, 11)); err != nil || is2xx(st) {
			t.Fatalf("larger than announced accepted: %d %v", st, err)
		}
		if used := usedBy(t, srv, "alice@example.com"); used != 10 {
			t.Fatalf("used %d after refused upload, want the announced 10", used)
		}
		if st, err := rawUpload(srv, alice.AccessToken, path, bytes.Repeat([]byte{1}, 10)); err != nil || !is2xx(st) {
			t.Fatalf("announced size refused: %d %v", st, err)
		}
	})
	t.Run("no limit", func(t *testing.T) {
		srv := testutil.NewServer(t)
		alice := srv.NewUser("alice@example.com")
		id := createCipher(t, alice, "x")["id"].(string)
		_, path := announce(t, alice, id, 10)
		if st, err := rawUpload(srv, alice.AccessToken, path, bytes.Repeat([]byte{1}, 11)); err != nil || !is2xx(st) {
			t.Fatalf("upload within leeway refused: %d %v", st, err)
		}
		if used := usedBy(t, srv, "alice@example.com"); used != 11 {
			t.Fatalf("used %d, want the real size 11", used)
		}
	})
}
