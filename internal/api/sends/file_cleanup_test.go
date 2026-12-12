package sends_test

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/sends"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/testutil"
)

// fileSend creates a file Send with an uploaded file and returns the
// Send id and the storage name of its file.
func (f *fixture) fileSend(c *testutil.Client) (id, name string) {
	f.t.Helper()
	r := f.createFile(c, testutil.NewSymmetricKey(), 4, nil)
	s := r["sendResponse"].(map[string]any)
	if st, msg := f.upload(c, "/api"+r["url"].(string), "data"); st != 200 {
		f.t.Fatalf("upload: %d %s", st, msg)
	}
	id = s["id"].(string)
	return id, id + "/" + s["file"].(map[string]any)["id"].(string)
}

func (f *fixture) hasFile(name string) bool {
	f.t.Helper()
	_, err := f.srv.Deps.Files.Size(storage.Sends, name)
	return err == nil
}

func (f *fixture) markers() int {
	f.t.Helper()
	l, err := f.srv.Deps.Files.ListRemovals(storage.Sends)
	if err != nil {
		f.t.Fatal(err)
	}
	return len(l)
}

// failCommits makes the upload transactions report a failure although they
// committed (a commit whose outcome is unknown) until the test ends.
func failCommits(t *testing.T) {
	t.Helper()
	sends.SetAfterUploadTx(func(err error) error {
		if err == nil {
			return errors.New("injected: commit outcome unknown")
		}
		return err
	})
	t.Cleanup(func() { sends.SetAfterUploadTx(nil) })
}

// A failed row deletion must leave the file: it cannot be restored.
func TestSendDeleteKeepsFileWhenRowDeleteFails(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	id, name := f.fileSend(alice)

	sends.SetBeforeSendDelete(func(string) error { return errors.New("injected") })
	t.Cleanup(func() { sends.SetBeforeSendDelete(nil) })
	if st := alice.Delete("/api/sends/"+id, nil); st == 204 || st == 200 {
		t.Fatalf("delete succeeded despite the injected failure: %d", st)
	}
	if !f.hasFile(name) {
		t.Fatal("file lost although the Send still exists")
	}
	if n := f.markers(); n != 0 {
		t.Fatalf("%d removal markers left after a failed delete", n)
	}

	sends.SetBeforeSendDelete(nil)
	if st := alice.Delete("/api/sends/"+id, nil); st != 204 && st != 200 {
		t.Fatalf("delete: %d", st)
	}
	if f.hasFile(name) {
		t.Fatal("file kept after the Send was deleted")
	}
	if n := f.markers(); n != 0 {
		t.Fatalf("%d removal markers left after the removal", n)
	}
}

// The sweep removes only marked directories whose Send is gone; a
// directory without a marker survives even when no Send row exists for it
// (an empty, wrong or older database next to the files).
func TestSendFileSweepOnlyMarked(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	unmarked, unmarkedName := f.fileSend(alice)
	marked, markedName := f.fileSend(alice)
	live, liveName := f.fileSend(alice)
	for _, id := range []string{unmarked, marked} {
		if err := f.srv.Deps.Store.DeleteSend(t.Context(), id); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{marked, live} {
		if err := f.srv.Deps.Files.MarkRemoval(storage.Sends, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := sends.SweepRemovals(t.Context(), f.srv.Deps, time.Hour); err != nil {
		t.Fatal(err)
	}
	if !f.hasFile(markedName) {
		t.Fatal("a marker younger than the grace period was acted on")
	}
	if err := sends.SweepRemovals(t.Context(), f.srv.Deps, 0); err != nil {
		t.Fatal(err)
	}
	if !f.hasFile(unmarkedName) {
		t.Fatal("a directory without a removal marker was swept")
	}
	if f.hasFile(markedName) {
		t.Fatal("a marked directory of a deleted Send was kept")
	}
	if !f.hasFile(liveName) {
		t.Fatal("the file of an existing Send was swept")
	}
	if n := f.markers(); n != 0 {
		t.Fatalf("%d markers left after the sweep", n)
	}
}

// The purge job decides on the Send as it is when it deletes it: a Send
// whose deletion date was moved after the job listed it stays, file and all.
func TestPurgeSkipsSendExtendedMeanwhile(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	id, name := f.fileSend(alice)
	f.srv.Clock.Advance(8 * 24 * time.Hour) // past the deletion date
	sends.SetBeforePurgeOne(func(sid string) {
		if sid != id {
			return
		}
		s, err := f.srv.Deps.Store.GetSend(t.Context(), sid)
		if err == nil {
			s.DeletionDate = f.srv.Clock.Now().Add(7 * 24 * time.Hour)
			err = f.srv.Deps.Store.UpdateSend(t.Context(), s)
		}
		if err != nil {
			t.Errorf("extend: %v", err)
		}
	})
	t.Cleanup(func() { sends.SetBeforePurgeOne(nil) })
	if err := sends.Purge(t.Context(), f.srv.Deps); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Deps.Store.GetSend(t.Context(), id); err != nil {
		t.Fatalf("extended Send purged: %v", err)
	}
	if !f.hasFile(name) {
		t.Fatal("file of the extended Send removed")
	}

	sends.SetBeforePurgeOne(nil)
	f.srv.Clock.Advance(8 * 24 * time.Hour)
	if err := sends.Purge(t.Context(), f.srv.Deps); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Deps.Store.GetSend(t.Context(), id); err == nil {
		t.Fatal("expired Send kept")
	}
	if f.hasFile(name) {
		t.Fatal("file of a purged Send kept")
	}
}

// An upload whose transaction reports a failure although it committed must
// not remove the file the Send now records as uploaded.
func TestUploadKeepsFileWhenCommitOutcomeUnknown(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	r := f.createFile(alice, testutil.NewSymmetricKey(), 4, nil)
	s := r["sendResponse"].(map[string]any)
	id := s["id"].(string)
	name := id + "/" + s["file"].(map[string]any)["id"].(string)
	failCommits(t)
	if st, _ := f.upload(alice, "/api"+r["url"].(string), "data"); st == 200 {
		t.Fatal("upload succeeded despite the injected failure")
	}
	if !f.hasFile(name) {
		t.Fatal("file of a Send recorded as uploaded removed")
	}
}

// The same for the one-request upload of older clients, where the file is
// stored before the Send row is written.
func TestLegacyCreateKeepsFileWhenCommitOutcomeUnknown(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	model, _ := json.Marshal(map[string]any{"type": 1, "key": alice.UserKey.Encrypt(k.Bytes()), "name": k.EncryptString("n"),
		"file": map[string]any{"fileName": k.EncryptString("x.bin")}, "deletionDate": f.deletion()})
	body, ct := multipartBody([3]string{"model", "", string(model)}, [3]string{"data", "blob", "legacy-bytes"})
	failCommits(t)
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/api/sends/file", body)
	req.Header.Set("Content-Type", ct)
	req.Header.Set("Authorization", "Bearer "+alice.AccessToken)
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("create succeeded despite the injected failure")
	}
	list, err := f.srv.Deps.Store.ListSends(t.Context(), alice.UserID)
	if err != nil || len(list) != 1 {
		t.Fatalf("sends: %v %v", list, err)
	}
	ok, err := f.srv.Deps.Files.HasDir(storage.Sends, list[0].ID)
	if err != nil || !ok {
		t.Fatalf("file of a committed Send removed: %v %v", ok, err)
	}
}
