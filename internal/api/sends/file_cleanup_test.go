package sends_test

import (
	"errors"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/api/sends"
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
	if _, err := f.srv.Deps.Files.Size("sends", name); err != nil {
		t.Fatalf("file lost although the Send still exists: %v", err)
	}

	sends.SetBeforeSendDelete(nil)
	if st := alice.Delete("/api/sends/"+id, nil); st != 204 && st != 200 {
		t.Fatalf("delete: %d", st)
	}
	if _, err := f.srv.Deps.Files.Size("sends", name); err == nil {
		t.Fatal("file kept after the Send was deleted")
	}
}

// A Send directory without a row (a file removal failed after the commit) is
// removed by the sweep once it is old enough; a Send with a row never is.
func TestSendFileSweep(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	live, liveName := f.fileSend(alice)
	gone, goneName := f.fileSend(alice)
	// Delete the row only, as a failed file removal after commit leaves it.
	if err := f.srv.Deps.Store.DeleteSend(t.Context(), gone); err != nil {
		t.Fatal(err)
	}
	if err := sends.SweepFiles(t.Context(), f.srv.Deps, 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Deps.Files.Size("sends", goneName); err != nil {
		t.Fatal("a young directory was swept")
	}
	if err := sends.SweepFiles(t.Context(), f.srv.Deps, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Deps.Files.Size("sends", goneName); err == nil {
		t.Fatal("orphan directory kept")
	}
	if _, err := f.srv.Deps.Files.Size("sends", liveName); err != nil {
		t.Fatalf("file of the Send %s swept: %v", live, err)
	}
}
