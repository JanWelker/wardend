package sends_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/api/sends"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/store"
	"github.com/JanWelker/wardend/internal/testutil"
)

// A Send written by a session that authenticated before a key rotation
// finished must not land after it: its key would be wrapped with the old user
// key. The hook changes the stamp inside the write transaction, which is what
// a rotation committing between authentication and the write does.
func TestSendWritesRefuseChangedSecurityStamp(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	id := f.createText(alice, k, "secret", nil)["id"].(string)

	sends.SetBeforeStampCheck(func(tx *store.Store, userID string) {
		if userID != alice.UserID {
			return
		}
		ctx := context.Background()
		u, err := tx.GetUser(ctx, userID)
		if err == nil {
			u.SecurityStamp = crypto.NewUUID()
			err = tx.UpdateUser(ctx, u)
		}
		if err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(func() { sends.SetBeforeStampCheck(nil) })

	do := func(method, path string, body any) int {
		resp := alice.Do(method, path, body)
		resp.Body.Close()
		return resp.StatusCode
	}
	if st := do("POST", "/api/sends", f.textBody(alice, k, "new", nil)); st != http.StatusUnauthorized {
		t.Errorf("create with a changed stamp: %d, want 401", st)
	}
	if st := do("PUT", "/api/sends/"+id, f.textBody(alice, k, "changed", nil)); st != http.StatusUnauthorized {
		t.Errorf("update with a changed stamp: %d, want 401", st)
	}
	sends.SetBeforeStampCheck(nil)

	var list struct {
		Data []map[string]any `json:"data"`
	}
	alice.MustGetJSON("/api/sends", &list)
	if len(list.Data) != 1 {
		t.Fatalf("%d sends after refused writes, want 1", len(list.Data))
	}
}
