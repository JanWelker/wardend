package sends_test

import (
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/testutil"
)

// A file send that announces a tiny size must not be able to store a large
// file and so slip past the per-user quota, even when repeated many times.
func TestUploadQuotaUsesRealSize(t *testing.T) {
	const quota = 1000
	f := newFixture(t, func(c *config.Config) { c.UserSendLimit = quota })
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	big := strings.Repeat("A", 1<<20)
	for i := 0; i < 5; i++ {
		resp := f.createFile(alice, k, 1, nil)
		id := resp["sendResponse"].(map[string]any)["id"].(string)
		if st, _ := f.upload(alice, "/api"+resp["url"].(string), big); st != 400 {
			t.Fatalf("upload of 1 MiB announced as 1 byte: %d", st)
		}
		if st := alice.GetJSON("/api/sends/"+id, nil); st != 404 {
			t.Fatalf("send survived the refused upload: %d", st)
		}
	}
	used, err := f.srv.Deps.Store.SendFileBytes(t.Context(), alice.UserID)
	if err != nil {
		t.Fatal(err)
	}
	if used > quota {
		t.Fatalf("quota exceeded: %d bytes recorded with a %d byte quota", used, quota)
	}
	// An upload of exactly the announced size still works under a quota.
	resp := f.createFile(alice, k, 400, nil)
	if st, msg := f.upload(alice, "/api"+resp["url"].(string), strings.Repeat("x", 400)); st != 200 {
		t.Fatalf("exact upload: %d %s", st, msg)
	}
	// So does a slightly smaller one (the downward leeway stays).
	resp = f.createFile(alice, k, 400, nil)
	if st, msg := f.upload(alice, "/api"+resp["url"].(string), strings.Repeat("x", 300)); st != 200 {
		t.Fatalf("smaller upload: %d %s", st, msg)
	}
	if used, _ = f.srv.Deps.Store.SendFileBytes(t.Context(), alice.UserID); used != 700 {
		t.Fatalf("recorded usage %d, want 700", used)
	}
}
