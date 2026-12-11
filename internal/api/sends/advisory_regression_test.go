package sends_test

import (
	"testing"
	"time"

	"github.com/JanWelker/wardend/internal/testutil"
)

// GHSA-wc45-m6pv-rrf9: with a two-step Send access (a send_access token, then
// the access call) the limits were checked only when the token was issued.
// The access call re-checked nothing and never counted, so one token read the
// Send without limit and after it was disabled or expired.
func TestAdvisoryAccessTokenRechecksSendState(t *testing.T) {
	f := newFixture(t)
	alice := f.srv.NewUser("alice@example.com")
	k := testutil.NewSymmetricKey()
	bearer := func(aid string) map[string]string {
		t.Helper()
		st, tok := f.token(aid, nil)
		if st != 200 {
			t.Fatalf("token: %d", st)
		}
		return map[string]string{"Authorization": "Bearer " + tok["access_token"].(string)}
	}
	access := func(h map[string]string) int { st, _ := f.anon("POST", "/api/sends/access", nil, h); return st }
	in := func(d time.Duration) string { return f.srv.Clock.Now().Add(d).UTC().Format(time.RFC3339) }

	t.Run("one token cannot exceed the access count", func(t *testing.T) {
		s := f.createText(alice, k, "x", map[string]any{"maxAccessCount": 2})
		h := bearer(s["accessId"].(string))
		ok := 0
		for range 10 {
			if access(h) == 200 {
				ok++
			}
		}
		if ok != 2 {
			t.Fatalf("%d reads with one token, want 2", ok)
		}
	})
	t.Run("expiry passes while the token lives", func(t *testing.T) {
		s := f.createText(alice, k, "x", map[string]any{"expirationDate": in(2 * time.Minute)})
		h := bearer(s["accessId"].(string))
		if st := access(h); st != 200 {
			t.Fatalf("before expiry: %d", st)
		}
		f.srv.Clock.Advance(3 * time.Minute)
		if st := access(h); st == 200 {
			t.Fatal("token read an expired send")
		}
	})
	t.Run("deletion date passes while the token lives", func(t *testing.T) {
		s := f.createText(alice, k, "x", map[string]any{"deletionDate": in(2 * time.Minute)})
		h := bearer(s["accessId"].(string))
		f.srv.Clock.Advance(3 * time.Minute)
		if st := access(h); st == 200 {
			t.Fatal("token read a send past its deletion date")
		}
	})
	t.Run("disabled after the token was issued", func(t *testing.T) {
		s := f.createText(alice, k, "x", nil)
		h := bearer(s["accessId"].(string))
		if st := access(h); st != 200 {
			t.Fatalf("before disabling: %d", st)
		}
		body := f.textBody(alice, k, "x", map[string]any{"disabled": true})
		f.srv.Clock.Advance(time.Second)
		alice.MustPutJSON("/api/sends/"+s["id"].(string), body, nil)
		if st := access(h); st == 200 {
			t.Fatal("token read a disabled send")
		}
	})
	t.Run("deleted after the token was issued", func(t *testing.T) {
		s := f.createText(alice, k, "x", nil)
		h := bearer(s["accessId"].(string))
		if st := alice.Delete("/api/sends/"+s["id"].(string), nil); st/100 != 2 {
			t.Fatalf("delete: %d", st)
		}
		if st := access(h); st == 200 {
			t.Fatal("token read a deleted send")
		}
	})
}
