package orgs_test

import (
	"net/http"
	"testing"

	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// An Admin's revoke or remove of a User must not land on someone an Owner
// promoted to Owner after the Admin's request had decided: the write is
// guarded by the role the decision was based on and answers 409 (the bulk
// routes report it per id).
func TestAdminRevokeRemoveDoNotHitPromotedOwner(t *testing.T) {
	promote := map[string]any{"type": model.MembershipOwner, "collections": []any{}, "groups": []any{}}
	cases := []struct {
		name, point string
		bulk        bool
		request     func(c *testutil.Client, o *org, id string, out *map[string]any) int
	}{
		{"revoke", "revoke", false, func(c *testutil.Client, o *org, id string, _ *map[string]any) int {
			return status(c, "PUT", o.path("/users/"+id+"/revoke"), nil)
		}},
		{"bulk revoke", "revoke", true, func(c *testutil.Client, o *org, id string, out *map[string]any) int {
			return c.PutJSON(o.path("/users/revoke"), map[string]any{"ids": []string{id}}, out)
		}},
		{"remove", "remove", false, func(c *testutil.Client, o *org, id string, _ *map[string]any) int {
			return status(c, "DELETE", o.path("/users/"+id), nil)
		}},
		{"bulk remove", "remove", true, func(c *testutil.Client, o *org, id string, out *map[string]any) int {
			return c.PostJSON(o.path("/users/remove"), map[string]any{"ids": []string{id}}, out)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			owner, adm, bob := e.NewUser("owner@example.com"), e.NewUser("admin@example.com"), e.NewUser("bob@example.com")
			o := e.newOrg(owner)
			e.add(owner, o, adm, model.MembershipAdmin, nil)
			bid := e.add(owner, o, bob, model.MembershipUser, nil)

			var out map[string]any
			code := interleave(t, tc.point, bid,
				func() int { return tc.request(adm, o, bid, &out) },
				func() {
					if st := status(owner, "PUT", o.path("/users/"+bid), promote); st != http.StatusOK {
						t.Errorf("promote: %d", st)
					}
				})
			if tc.bulk {
				rows, _ := out["data"].([]any)
				if code != http.StatusOK || len(rows) != 1 || rows[0].(map[string]any)["error"] == "" {
					t.Errorf("bulk answer %d %v, want a per-id error", code, out)
				}
			} else if code != http.StatusConflict {
				t.Errorf("%s of a promoted Owner = %d, want 409", tc.name, code)
			}
			m := e.membership(o, bob.Email)
			if m.Type != model.MembershipOwner || m.Status != model.MembershipConfirmed {
				t.Errorf("bob: status %d type %d, want confirmed Owner", m.Status, m.Type)
			}
		})
	}
}

// An Owner revoking or removing the other Owner while that Owner demotes the
// caller: the last-Owner count runs in the write's transaction, so the
// organization is never left without a confirmed Owner.
func TestRevokeRemoveKeepAConfirmedOwner(t *testing.T) {
	demote := map[string]any{"type": model.MembershipUser, "collections": []any{}, "groups": []any{}}
	for _, tc := range []struct{ name, point, method, suffix string }{
		{"revoke", "revoke", "PUT", "/revoke"},
		{"remove", "remove", "DELETE", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			o1, o2 := e.NewUser("o1@example.com"), e.NewUser("o2@example.com")
			o := e.newOrg(o1)
			id2 := e.add(o1, o, o2, model.MembershipOwner, nil)
			id1 := e.memberID(o, o1.Email)
			st := interleave(t, tc.point, id2,
				func() int { return status(o1, tc.method, o.path("/users/"+id2+tc.suffix), nil) },
				func() {
					if st := status(o2, "PUT", o.path("/users/"+id1), demote); st != http.StatusOK {
						t.Errorf("demote: %d", st)
					}
				})
			if st != http.StatusBadRequest {
				t.Errorf("%s of the last owner = %d, want 400", tc.name, st)
			}
			m := e.membership(o, o2.Email)
			if m.Type != model.MembershipOwner || m.Status != model.MembershipConfirmed {
				t.Errorf("o2: status %d type %d, want confirmed Owner", m.Status, m.Type)
			}
		})
	}
}
