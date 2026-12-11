package orgs_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
)

// A removed or revoked member keeps the org key (no rotation, as
// upstream), so the server must cut every read path at once, also for a
// session whose access token predates the removal.
func TestRemovedAndRevokedMemberLosesAccess(t *testing.T) {
	for _, action := range []string{"revoke", "remove"} {
		t.Run(action, func(t *testing.T) {
			e := newEnv(t)
			owner := e.NewUser("owner@example.com")
			bob := e.NewUser("bob@example.com")
			o := e.newOrg(owner)
			bid := e.add(owner, o, bob, model.MembershipAdmin, nil)
			col := e.newCollection(owner, o, []map[string]any{{"id": bid}})
			var out map[string]any
			c := map[string]any{"type": 2, "name": o.Key.EncryptString("n"), "organizationId": o.ID, "secureNote": map[string]any{"type": 0}}
			if st := owner.PostJSON("/api/ciphers/create", map[string]any{"cipher": c, "collectionIds": []string{col}}, &out); st != http.StatusOK {
				t.Fatalf("create: %d %v", st, out)
			}
			cid := out["id"].(string)
			paths := []string{"/api/ciphers/" + cid, "/api/ciphers/" + cid + "/details", "/api/ciphers/" + cid + "/admin",
				o.path("/export"), "/api/ciphers/organization-details?organizationId=" + o.ID, o.path("/collections"),
				o.path("/users"), o.path("/keys"), "/api/collections"}
			// Before: bob can read.
			if st := status(bob, "GET", "/api/ciphers/"+cid, nil); st != http.StatusOK {
				t.Fatalf("before: %d", st)
			}
			if action == "revoke" {
				if st := status(owner, "PUT", o.path("/users/"+bid+"/revoke"), nil); st != http.StatusOK {
					t.Fatalf("revoke: %d", st)
				}
			} else if st := status(owner, "DELETE", o.path("/users/"+bid), nil); st != http.StatusOK {
				t.Fatalf("remove: %d", st)
			}
			for _, p := range paths {
				resp := bob.Do("GET", p, nil)
				var b strings.Builder
				buf := make([]byte, 4096)
				n, _ := resp.Body.Read(buf)
				b.Write(buf[:n])
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK && (strings.Contains(b.String(), cid) || strings.Contains(b.String(), col)) {
					t.Errorf("after %s: GET %s = 200 and still lists the org object", action, p)
				}
			}
			var sync map[string]any
			bob.MustGetJSON("/api/sync", &sync)
			for _, x := range sync["ciphers"].([]any) {
				if x.(map[string]any)["id"] == cid {
					t.Errorf("after %s: org cipher still in sync", action)
				}
			}
			prof := sync["profile"].(map[string]any)
			for _, x := range prof["organizations"].([]any) {
				m := x.(map[string]any)
				if m["id"] == o.ID && m["key"] != nil && m["key"] != "" {
					t.Errorf("after %s: org key still served in profile", action)
				}
			}
		})
	}
}
