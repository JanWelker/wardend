package sends_test

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/sends"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// Two uploads of one file Send on two instances sharing the database and the
// data directory, both received before either is recorded: one is recorded,
// and the stored file is that upload's file, of the recorded size, although
// the other upload's file arrived last.
func TestFileSendConcurrentUploadsOnTwoInstances(t *testing.T) {
	f := newFixture(t)
	other := testutil.NewServer(t, func(c *config.Config) {
		c.DataDir = f.srv.Config.DataDir
		c.DatabaseURL = f.srv.Config.DatabaseURL
	})
	alice := f.srv.NewUser("alice@example.com")
	contentA := strings.Repeat("A", 100)
	contentB := strings.Repeat("B", 101) // within the size leeway
	resp := f.createFile(alice, testutil.NewSymmetricKey(), len(contentA), nil)
	s := resp["sendResponse"].(map[string]any)
	id, fileID := s["id"].(string), s["file"].(map[string]any)["id"].(string)
	path := "/api" + resp["url"].(string)

	wait := func(ch <-chan struct{}, what string) {
		select {
		case <-ch:
		case <-time.After(20 * time.Second):
			t.Errorf("timed out waiting for %s", what)
		}
	}
	aStaged, bStaged, aDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	sends.SetBeforeFileClaim(func(size int64) {
		switch size {
		case int64(len(contentA)):
			close(aStaged)
			wait(bStaged, "the second upload")
		case int64(len(contentB)):
			close(bStaged)
			wait(aDone, "the first upload to finish")
		}
	})
	t.Cleanup(func() { sends.SetBeforeFileClaim(nil) })
	post := func(srv *testutil.Server, content string) int {
		body, ct := multipartBody([3]string{"data", "enc-name", content})
		req, err := http.NewRequest(http.MethodPost, srv.URL+path, body)
		if err != nil {
			return -1
		}
		req.Header.Set("Content-Type", ct)
		req.Header.Set("Authorization", "Bearer "+alice.AccessToken)
		r, err := srv.Client().Do(req)
		if err != nil {
			return -1
		}
		r.Body.Close()
		return r.StatusCode
	}
	resA, resB := make(chan int, 1), make(chan int, 1)
	go func() { resA <- post(f.srv, contentA) }()
	wait(aStaged, "the first upload")
	go func() { resB <- post(other, contentB) }()
	a := <-resA
	close(aDone)
	b := <-resB
	if a != http.StatusOK || b != http.StatusBadRequest {
		t.Fatalf("uploads: %d and %d; want 200 and 400", a, b)
	}
	var size int64
	if err := f.srv.Deps.Store.DB().QueryRow(`SELECT file_size FROM sends WHERE uuid=?`, id).Scan(&size); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(f.srv.Config.DataDir, "sends", id, fileID))
	if err != nil {
		t.Fatal(err)
	}
	if size != int64(len(contentA)) || string(got) != contentA {
		t.Fatalf("recorded size %d, stored %d bytes starting %q; want the recorded upload's file", size, len(got), got[:min(len(got), 1)])
	}
	if ents, _ := os.ReadDir(filepath.Join(f.srv.Config.DataDir, "tmp")); len(ents) != 0 {
		t.Fatalf("%d staging files left behind", len(ents))
	}
}
