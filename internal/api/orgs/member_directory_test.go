package orgs_test

import (
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/testutil"
)

// roleSpec is a caller of the member-directory matrix.
type roleSpec struct {
	name  string
	typ   int
	perms map[string]any
}

// TestMemberDirectoryPermissions: every endpoint that returns other members'
// data answers the way upstream's requirement for it does, per role and per
// Custom permission. A legacy Manager with access to all collections (shown
// to clients as Custom with the three collection permissions) holds none of
// the member or group permissions.
func TestMemberDirectoryPermissions(t *testing.T) {
	const (
		ok = http.StatusOK
		nf = http.StatusNotFound
		fb = http.StatusForbidden
	)
	collections := map[string]any{"editAnyCollection": true, "deleteAnyCollection": true, "createNewCollections": true}
	envs := []struct {
		env   string
		opts  []func(*config.Config)
		roles []roleSpec
	}{
		{"legacy roles", nil, []roleSpec{
			{"owner", model.MembershipOwner, nil},
			{"admin", model.MembershipAdmin, nil},
			{"manager", model.MembershipManager, nil},
			// Type 4 with the three collection permissions and custom roles
			// off is stored as a Manager with access to all collections.
			{"manager-all", model.MembershipCustom, collections},
			{"user", model.MembershipUser, nil},
		}},
		{"custom roles", []func(*config.Config){customRoles}, []roleSpec{
			{"owner", model.MembershipOwner, nil},
			{"custom-users", model.MembershipCustom, map[string]any{"manageUsers": true}},
			{"custom-groups", model.MembershipCustom, map[string]any{"manageGroups": true}},
			{"custom-recovery", model.MembershipCustom, map[string]any{"manageResetPassword": true}},
			{"custom-collections", model.MembershipCustom, collections},
			{"custom-events", model.MembershipCustom, map[string]any{"accessEventLogs": true}},
			{"user", model.MembershipUser, nil},
		}},
	}
	type endpoint struct {
		name, method, path string
		body               any
		want               map[string]int // by role; owner and admin always 200
	}
	endpoints := func(victimMember, groupID string) []endpoint {
		return []endpoint{
			{"member list", "GET", "/users", nil, map[string]int{"manager": nf, "manager-all": nf, "user": fb,
				"custom-users": ok, "custom-groups": nf, "custom-recovery": ok, "custom-collections": nf, "custom-events": nf}},
			{"member list with groups and collections", "GET", "/users?includeGroups=true&includeCollections=true", nil,
				map[string]int{"manager": nf, "manager-all": nf, "user": fb, "custom-users": ok, "custom-groups": nf,
					"custom-recovery": ok, "custom-collections": nf, "custom-events": nf}},
			{"mini details", "GET", "/users/mini-details", nil, map[string]int{"manager": ok, "manager-all": ok, "user": fb,
				"custom-users": ok, "custom-groups": ok, "custom-recovery": ok, "custom-collections": ok, "custom-events": ok}},
			{"member detail", "GET", "/users/" + victimMember, nil, map[string]int{"manager": fb, "manager-all": fb, "user": fb,
				"custom-users": ok, "custom-groups": fb, "custom-recovery": fb, "custom-collections": fb, "custom-events": fb}},
			{"member public keys", "POST", "/users/public-keys", map[string]any{"ids": []string{victimMember}},
				map[string]int{"manager": fb, "manager-all": fb, "user": fb, "custom-users": ok, "custom-groups": fb,
					"custom-recovery": fb, "custom-collections": fb, "custom-events": fb}},
			{"group list", "GET", "/groups", nil, map[string]int{"manager": ok, "manager-all": ok, "user": fb,
				"custom-users": ok, "custom-groups": ok, "custom-recovery": ok, "custom-collections": ok, "custom-events": nf}},
			{"group details list", "GET", "/groups/details", nil, map[string]int{"manager": fb, "manager-all": fb, "user": fb,
				"custom-users": ok, "custom-groups": ok, "custom-recovery": fb, "custom-collections": fb, "custom-events": fb}},
			{"group details", "GET", "/groups/" + groupID + "/details", nil, map[string]int{"manager": fb, "manager-all": fb, "user": fb,
				"custom-users": fb, "custom-groups": ok, "custom-recovery": fb, "custom-collections": fb, "custom-events": fb}},
			{"group users", "GET", "/groups/" + groupID + "/users", nil, map[string]int{"manager": fb, "manager-all": fb, "user": fb,
				"custom-users": fb, "custom-groups": ok, "custom-recovery": fb, "custom-collections": fb, "custom-events": fb}},
			{"events", "GET", "/events" + evRange, nil, map[string]int{"manager": fb, "manager-all": fb, "user": fb,
				"custom-users": fb, "custom-groups": fb, "custom-recovery": fb, "custom-collections": fb, "custom-events": ok}},
			{"policies", "GET", "/policies", nil, map[string]int{"manager": fb, "manager-all": fb, "user": fb,
				"custom-users": fb, "custom-groups": fb, "custom-recovery": fb, "custom-collections": fb, "custom-events": fb}},
		}
	}
	for _, g := range envs {
		t.Run(g.env, func(t *testing.T) {
			e := newEnv(t, g.opts...)
			owner := e.NewUser("owner@example.com")
			o := e.newOrg(owner)
			victim := e.NewUser("victim@example.com")
			victimMember := e.add(owner, o, victim, model.MembershipUser, nil)
			e.enable2FA(victim.UserID)
			var grp map[string]any
			if st := owner.PostJSON(o.path("/groups"), map[string]any{"name": "g", "collections": []any{}, "users": []string{victimMember}}, &grp); st != ok {
				t.Fatalf("group: %d", st)
			}
			callers := map[string]*testutil.Client{"owner": owner}
			for _, r := range g.roles {
				if r.name == "owner" {
					continue
				}
				c := e.NewUser(r.name + "@example.com")
				extra := map[string]any{}
				if r.perms != nil {
					extra["permissions"] = r.perms
				}
				e.add(owner, o, c, r.typ, extra)
				callers[r.name] = c
			}
			if g.env == "legacy roles" {
				if m := e.membership(o, "manager-all@example.com"); m.Type != model.MembershipManager || !m.AccessAll || m.ManageUsers || m.ManageGroups {
					t.Fatalf("manager-all is type %d accessAll %v", m.Type, m.AccessAll)
				}
			}
			for _, ep := range endpoints(victimMember, grp["id"].(string)) {
				for _, r := range g.roles {
					want, listed := ep.want[r.name]
					if !listed {
						want = ok // owner and admin
					}
					if got := status(callers[r.name], ep.method, o.path(ep.path), ep.body); got != want {
						t.Errorf("%s as %s: got %d, want %d", ep.name, r.name, got, want)
					}
				}
			}
		})
	}
}

// TestMemberDirectoryViews: what the allowed reduced views return. Mini
// details hold exactly the sharing fields; the recovery view of the member
// list holds only recovery-enrolled members.
func TestMemberDirectoryViews(t *testing.T) {
	e := newEnv(t, customRoles)
	owner := e.NewUser("owner@example.com")
	o := e.newOrg(owner)
	rec := e.NewUser("recovery@example.com")
	e.add(owner, o, rec, model.MembershipCustom, map[string]any{"permissions": map[string]any{"manageResetPassword": true}})
	enrolled := e.NewUser("enrolled@example.com")
	e.add(owner, o, enrolled, model.MembershipUser, nil)
	plain := e.NewUser("plain@example.com")
	e.add(owner, o, plain, model.MembershipUser, nil)
	e.enable2FA(plain.UserID)
	// Enrol directly: enrolment through the API needs mail.
	m := e.membership(o, enrolled.Email)
	key := testutil.EncRSA
	if _, err := e.Deps.Store.SetMembershipResetKey(t.Context(), m.ID, o.ID, m.Status, &key); err != nil {
		t.Fatal(err)
	}

	var mini struct {
		Data []map[string]any `json:"data"`
	}
	if st := rec.GetJSON(o.path("/users/mini-details"), &mini); st != http.StatusOK {
		t.Fatalf("mini-details: %d", st)
	}
	const want = "email,id,name,object,status,type,userId"
	for _, d := range mini.Data {
		keys := []string{}
		for k := range d {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		if got := strings.Join(keys, ","); got != want {
			t.Errorf("mini-details fields = %s, want %s", got, want)
		}
	}
	if len(mini.Data) != 4 {
		t.Errorf("mini-details has %d members, want 4", len(mini.Data))
	}

	var list struct {
		Data []map[string]any `json:"data"`
	}
	if st := rec.GetJSON(o.path("/users?includeGroups=true&includeCollections=true"), &list); st != http.StatusOK {
		t.Fatalf("recovery list: %d", st)
	}
	if len(list.Data) != 1 || list.Data[0]["email"] != enrolled.Email || list.Data[0]["resetPasswordEnrolled"] != true {
		t.Errorf("recovery view = %v, want only the enrolled member", list.Data)
	}
}
