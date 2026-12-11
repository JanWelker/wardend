package sends_test

import (
	"testing"

	"github.com/JanWelker/wardend/internal/testutil"
)

// The file name of a file send is an encrypted string like the other send
// fields; plain text must not be stored.
func TestFileSendRejectsPlainFileName(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	b := map[string]any{"type": 1, "key": testutil.EncSym, "name": testutil.EncSym, "fileLength": 10,
		"file": map[string]any{"fileName": "secret.pdf"}, "deletionDate": f.deletion()}
	if st := alice.PostJSON("/api/sends/file/v2", b, nil); st != 400 {
		t.Fatalf("plain file name: %d, want 400", st)
	}
	b["file"] = map[string]any{"fileName": testutil.EncSym}
	if st := alice.PostJSON("/api/sends/file/v2", b, nil); st != 200 {
		t.Fatalf("encrypted file name: %d, want 200", st)
	}
}
