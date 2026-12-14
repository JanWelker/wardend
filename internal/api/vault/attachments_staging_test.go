package vault_test

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/vault"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// secondInstance starts another server on the database and the data
// directory of srv, like a second replica.
func secondInstance(t *testing.T, srv *testutil.Server) *testutil.Server {
	t.Helper()
	other := testutil.NewServer(t, func(c *config.Config) {
		c.DataDir = srv.Config.DataDir
		c.DatabaseURL = srv.Config.DatabaseURL
	})
	other.Config.Domain = other.URL
	return other
}

func waitFor(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(20 * time.Second):
		t.Errorf("timed out waiting for %s", what)
	}
}

// Two uploads of one announced attachment on two instances, both received
// before either is recorded: exactly one is recorded, and the stored file is
// that upload's file, of the recorded size, even when the other upload's
// file arrived last.
func TestAttachmentConcurrentUploadsOnTwoInstances(t *testing.T) {
	srv := testutil.NewServer(t)
	srv.Config.Domain = srv.URL
	other := secondInstance(t, srv)
	alice := srv.NewUser("alice@example.com")
	id := createCipher(t, alice, "x")["id"].(string)
	dataA := bytes.Repeat([]byte("A"), 100)
	dataB := bytes.Repeat([]byte("B"), 101) // within the size leeway
	aid, path := announce(t, alice, id, len(dataA))

	aStaged, bStaged, aDone := make(chan struct{}), make(chan struct{}), make(chan struct{})
	vault.SetBeforeUploadClaim(func(size int64) {
		switch size {
		case int64(len(dataA)):
			close(aStaged)
			waitFor(t, bStaged, "the second upload")
		case int64(len(dataB)):
			close(bStaged)
			waitFor(t, aDone, "the first upload to finish")
		}
	})
	t.Cleanup(func() { vault.SetBeforeUploadClaim(nil) })

	type result struct {
		status int
		err    error
	}
	resA, resB := make(chan result, 1), make(chan result, 1)
	go func() {
		st, err := rawUpload(srv, alice.AccessToken, path, dataA)
		resA <- result{st, err}
	}()
	waitFor(t, aStaged, "the first upload")
	go func() {
		st, err := rawUpload(other, alice.AccessToken, path, dataB)
		resB <- result{st, err}
	}()
	a := <-resA
	close(aDone)
	b := <-resB
	if a.err != nil || a.status != http.StatusOK {
		t.Fatalf("first upload: %d %v", a.status, a.err)
	}
	if b.err != nil || b.status != http.StatusBadRequest {
		t.Fatalf("second upload: %d %v (want 400, already uploaded)", b.status, b.err)
	}

	var meta struct {
		Size string `json:"size"`
		URL  string `json:"url"`
	}
	alice.MustGetJSON("/api/ciphers/"+id+"/attachment/"+aid, &meta)
	if meta.Size != "100" {
		t.Fatalf("recorded size %s, want 100", meta.Size)
	}
	if st, got := srv.Download(meta.URL); st != http.StatusOK || !bytes.Equal(got, dataA) {
		t.Fatalf("download: %d, %d bytes starting %q; want the recorded upload's file", st, len(got), got[:min(len(got), 1)])
	}
	if ents, _ := os.ReadDir(filepath.Join(srv.Config.DataDir, "tmp")); len(ents) != 0 {
		t.Fatalf("%d staging files left behind", len(ents))
	}
}

// When the claim committed but its result was lost (an unknown outcome),
// the upload's file is still put in place: the attachment it recorded can
// be downloaded.
func TestAttachmentClaimUnknownOutcome(t *testing.T) {
	srv := testutil.NewServer(t)
	srv.Config.Domain = srv.URL
	alice := srv.NewUser("alice@example.com")
	id := createCipher(t, alice, "x")["id"].(string)
	data := []byte("0123456789abcdef")
	aid, path := announce(t, alice, id, len(data))
	vault.SetAfterClaimTx(func(err error) error {
		if err == nil {
			return errors.New("connection lost during commit")
		}
		return err
	})
	t.Cleanup(func() { vault.SetAfterClaimTx(nil) })
	if st, err := rawUpload(srv, alice.AccessToken, path, data); err != nil || st != http.StatusInternalServerError {
		t.Fatalf("upload: %d %v", st, err)
	}
	vault.SetAfterClaimTx(nil)
	var meta map[string]any
	alice.MustGetJSON("/api/ciphers/"+id+"/attachment/"+aid, &meta)
	if st, got := srv.Download(meta["url"].(string)); st != http.StatusOK || !bytes.Equal(got, data) {
		t.Fatalf("download: %d %q", st, got)
	}
	if ents, _ := os.ReadDir(filepath.Join(srv.Config.DataDir, "tmp")); len(ents) != 0 {
		t.Fatalf("%d staging files left behind", len(ents))
	}
}
