package sends_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// A NUL character in a client-chosen field of a file Send once made
// PostgreSQL's JSON parser give up on the Send's data, so the Send stopped
// counting against the quota there (five 600-byte files under a 1000-byte
// quota). Such text is refused at the API on both databases, and the quota
// reads a size column the server writes, never the data.
func TestNULInSendDataRefusedAndQuotaHolds(t *testing.T) {
	f := newFixture(t, func(c *config.Config) { c.UserSendLimit = 1000 })
	alice := f.srv.NewUser("alice@example.com")
	body := func(extra string) map[string]any {
		return map[string]any{"type": 1, "key": testutil.EncSym, "name": testutil.EncSym, "fileLength": 600,
			"file": map[string]any{"fileName": testutil.EncSym, "x": extra}, "deletionDate": f.deletion()}
	}
	for _, bad := range []string{"\x00", "a\x00b"} {
		if st := alice.PostJSON("/api/sends/file/v2", body(bad), nil); st != http.StatusBadRequest {
			t.Fatalf("file Send with %q in its data: %d, want 400", bad, st)
		}
	}
	created := 0
	for range 5 {
		if st := alice.PostJSON("/api/sends/file/v2", body("plain"), nil); st == http.StatusOK {
			created++
		}
	}
	if created != 1 {
		t.Fatalf("a 1000-byte quota allowed %d announced files of 600 bytes", created)
	}

	// Data the server cannot parse (written before this check existed, or
	// by any other path) still counts at the size in file_size.
	now := time.Now().UTC()
	odd := &model.Send{ID: crypto.NewUUID(), UserID: alice.UserID, Name: testutil.EncSym, Type: 1, AuthType: 2,
		Data: `{"id":"f","x":"\u0000","size":"nonsense","validated":true}`, AKey: testutil.EncSym,
		CreationDate: now, RevisionDate: now, DeletionDate: now.Add(time.Hour), FileSize: 300}
	if err := f.srv.Deps.Store.CreateSend(t.Context(), odd); err != nil {
		t.Fatal(err)
	}
	used, err := f.srv.Deps.Store.SendFileBytes(t.Context(), alice.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if used != 900 {
		t.Fatalf("SendFileBytes = %d, want 900 (600 announced + 300)", used)
	}
}

// Text a text column cannot hold is a 400 wherever it comes in, never a
// 500 and never silently dropped: JSON bodies, forms and other strings.
func TestUnstorableTextIsBadRequest(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	// Raw invalid UTF-8 inside a JSON string.
	resp := alice.Do(http.MethodPost, "/api/sends",
		strings.NewReader(`{"type":0,"key":"`+testutil.EncSym+`","name":"`+testutil.EncSym+`","text":{"text":null,"x":"`+"\xff"+`"},"deletionDate":"`+f.deletion()+`"}`))
	resp.Body.Close()
	if st := resp.StatusCode; st != http.StatusBadRequest {
		t.Fatalf("invalid UTF-8 in a JSON body: %d, want 400", st)
	}
	// An escaped backslash before "u0000" is ordinary text.
	if st := alice.PostJSON("/api/sends", map[string]any{"type": 0, "key": testutil.EncSym, "name": testutil.EncSym,
		"text": map[string]any{"text": testutil.EncSym, "x": `\u0000`}, "deletionDate": f.deletion()}, nil); st != http.StatusOK {
		t.Fatalf(`a literal "\u0000" (escaped backslash): %d, want 200`, st)
	}
}
