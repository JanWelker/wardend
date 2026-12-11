package vault_test

import (
	"errors"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/vault"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/testutil"
)

// noteWithFile creates a note with one attachment and returns the cipher id
// and the storage name of the file.
func noteWithFile(t *testing.T, c *testutil.Client) (cid, name string) {
	t.Helper()
	var m map[string]any
	c.MustPostJSON("/api/ciphers", map[string]any{"type": 2, "name": c.UserKey.EncryptString("n"),
		"secureNote": map[string]any{"type": 0}}, &m)
	cid = m["id"].(string)
	return cid, cid + "/" + c.UploadAttachment(cid, c.UserKey, "f.txt", []byte("bytes"))
}

func hasFile(t *testing.T, srv *testutil.Server, name string) bool {
	t.Helper()
	_, err := srv.Deps.Files.Size(storage.Attachments, name)
	return err == nil
}

func markers(t *testing.T, srv *testutil.Server) int {
	t.Helper()
	l, err := srv.Deps.Files.ListRemovals(storage.Attachments)
	if err != nil {
		t.Fatal(err)
	}
	return len(l)
}

// Every permanent cipher delete removes the attachment files only after its
// transaction committed: a transaction that fails after the files were
// marked keeps them (and drops the markers), a successful one removes them.
func TestCipherDeleteFilesFollowCommit(t *testing.T) {
	for _, tc := range []struct {
		name string
		del  func(c *testutil.Client, cid string) int
	}{
		{"single", func(c *testutil.Client, cid string) int { return c.Delete("/api/ciphers/"+cid, nil) }},
		{"bulk", func(c *testutil.Client, cid string) int {
			return c.PostJSON("/api/ciphers/delete", map[string]any{"ids": []string{cid}}, nil)
		}},
		{"purge", func(c *testutil.Client, _ string) int {
			return c.PostJSON("/api/ciphers/purge", map[string]any{"masterPasswordHash": c.PasswordHash()}, nil)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := testutil.NewServer(t)
			alice := srv.NewUser("alice@example.com")
			cid, name := noteWithFile(t, alice)

			vault.SetAfterCipherFilesMarked(func() error { return errors.New("injected") })
			t.Cleanup(func() { vault.SetAfterCipherFilesMarked(nil) })
			if st := tc.del(alice, cid); is2xx(st) {
				t.Fatalf("delete succeeded despite the injected failure: %d", st)
			}
			if _, err := srv.Deps.Store.GetCipher(t.Context(), cid); err != nil {
				t.Fatalf("cipher gone after a failed delete: %v", err)
			}
			if !hasFile(t, srv, name) {
				t.Fatal("attachment file lost although its cipher still exists")
			}
			if n := markers(t, srv); n != 0 {
				t.Fatalf("%d removal markers left after a failed delete", n)
			}

			vault.SetAfterCipherFilesMarked(nil)
			if st := tc.del(alice, cid); !is2xx(st) {
				t.Fatalf("delete: %d", st)
			}
			if hasFile(t, srv, name) {
				t.Fatal("attachment file kept after its cipher was deleted")
			}
			if n := markers(t, srv); n != 0 {
				t.Fatalf("%d removal markers left after the removal", n)
			}
		})
	}
}

// The sweep removes only directories marked for removal whose cipher is
// gone. A directory without a marker survives even when no cipher row
// exists for it (an empty, wrong or older database next to the files); a
// marked directory whose cipher exists (rolled back deletion, restored
// backup) survives too and loses its marker.
func TestSweepRemovesOnlyMarkedOrphans(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	unmarked, unmarkedName := noteWithFile(t, alice)
	marked, markedName := noteWithFile(t, alice)
	live, liveName := noteWithFile(t, alice)
	for _, id := range []string{unmarked, marked} {
		if err := srv.Deps.Store.DeleteCipher(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{marked, live} {
		if err := srv.Deps.Files.MarkRemoval(storage.Attachments, id); err != nil {
			t.Fatal(err)
		}
	}

	if err := vault.SweepRemovals(t.Context(), srv.Deps, time.Hour); err != nil {
		t.Fatal(err)
	}
	if !hasFile(t, srv, markedName) || markers(t, srv) != 2 {
		t.Fatal("the sweep acted on markers younger than the grace period")
	}
	if err := vault.SweepRemovals(t.Context(), srv.Deps, 0); err != nil {
		t.Fatal(err)
	}
	if !hasFile(t, srv, unmarkedName) {
		t.Fatal("a directory without a removal marker was swept")
	}
	if hasFile(t, srv, markedName) {
		t.Fatal("a marked directory of a deleted cipher was kept")
	}
	if !hasFile(t, srv, liveName) {
		t.Fatal("the files of an existing cipher were swept")
	}
	if n := markers(t, srv); n != 0 {
		t.Fatalf("%d markers left after the sweep", n)
	}
}

// The trash purge decides on the cipher as it is when it deletes it: a
// cipher restored after the job listed it stays, with its files.
func TestPurgeTrashSkipsCipherRestoredMeanwhile(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	cid, name := noteWithFile(t, alice)
	if st := alice.PutJSON("/api/ciphers/"+cid+"/delete", nil, nil); !is2xx(st) {
		t.Fatalf("trash: %d", st)
	}
	srv.Clock.Advance(31 * 24 * time.Hour)
	vault.SetBeforeTrashPurge(func(id string) {
		if id != cid {
			return
		}
		// The owner restores it (through the store: the test clock moved
		// past the access token's lifetime).
		c, err := srv.Deps.Store.GetCipher(t.Context(), id)
		if err == nil {
			c.DeletedAt = nil
			err = srv.Deps.Store.UpdateCipher(t.Context(), c)
		}
		if err != nil {
			t.Errorf("restore: %v", err)
		}
	})
	t.Cleanup(func() { vault.SetBeforeTrashPurge(nil) })
	if err := vault.PurgeTrash(t.Context(), srv.Deps, 30); err != nil {
		t.Fatal(err)
	}
	c, err := srv.Deps.Store.GetCipher(t.Context(), cid)
	if err != nil {
		t.Fatalf("restored cipher purged: %v", err)
	}
	if c.DeletedAt != nil {
		t.Fatal("cipher still in the trash")
	}
	if !hasFile(t, srv, name) {
		t.Fatal("attachment file of the restored cipher removed")
	}

	// Without a restore the purge still deletes it.
	vault.SetBeforeTrashPurge(nil)
	now := srv.Clock.Now()
	c.DeletedAt = &now
	if err := srv.Deps.Store.UpdateCipher(t.Context(), c); err != nil {
		t.Fatal(err)
	}
	srv.Clock.Advance(31 * 24 * time.Hour)
	if err := vault.PurgeTrash(t.Context(), srv.Deps, 30); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.Deps.Store.GetCipher(t.Context(), cid); err == nil {
		t.Fatal("expired trash kept")
	}
	if hasFile(t, srv, name) {
		t.Fatal("attachment file of a purged cipher kept")
	}
}

// A legacy upload whose transaction reports a failure although it committed
// (a commit with an unknown outcome) must not remove the file its new row
// refers to.
func TestLegacyUploadKeepsFileWhenCommitOutcomeUnknown(t *testing.T) {
	srv := testutil.NewServer(t)
	alice := srv.NewUser("alice@example.com")
	var m map[string]any
	alice.MustPostJSON("/api/ciphers", map[string]any{"type": 2, "name": alice.UserKey.EncryptString("n"),
		"secureNote": map[string]any{"type": 0}}, &m)
	cid := m["id"].(string)

	vault.SetAfterUploadTx(func(err error) error {
		if err == nil {
			return errors.New("injected: commit outcome unknown")
		}
		return err
	})
	t.Cleanup(func() { vault.SetAfterUploadTx(nil) })
	if st := alice.Multipart("/api/ciphers/"+cid+"/attachment", map[string]string{"key": testutil.EncSym},
		"data", testutil.EncSym, []byte("bytes")); is2xx(st) {
		t.Fatalf("upload succeeded despite the injected failure: %d", st)
	}
	atts, err := srv.Deps.Store.ListAttachments(t.Context(), cid)
	if err != nil || len(atts) != 1 {
		t.Fatalf("attachment rows: %v %v", atts, err)
	}
	if !hasFile(t, srv, cid+"/"+atts[0].ID) {
		t.Fatal("file of a committed attachment row removed")
	}

}
