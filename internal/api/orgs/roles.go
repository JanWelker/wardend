package orgs

import (
	"context"
	"errors"
	"net/http"

	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Role guards.
//
// Every organization route is wrapped in a guard that loads the caller's
// membership in the organization named by the {orgId} path value and checks
// it before the handler runs. Handlers then only ever look objects up
// scoped to that organization id (WHERE uuid=? AND org_uuid=?), so an id of
// another organization in the path or body is simply "not found".
//
// Roles compare by authority, not by their stored number: User < Custom <
// Manager < Admin < Owner. A Custom member's authority comes only from its
// permissions, which only count while custom roles are enabled.

// perm is a Custom role permission.
type perm int

const (
	permManageUsers perm = iota
	permManageGroups
	permManagePolicies
	permCreateNewCollections
	permEditAnyCollection
	permDeleteAnyCollection
	permAccessEventLogs
	permAccessImportExport
	permAccessReports
	permManageResetPassword
)

var allPerms = []perm{permManageUsers, permManageGroups, permManagePolicies, permCreateNewCollections,
	permEditAnyCollection, permDeleteAnyCollection, permAccessEventLogs, permAccessImportExport, permAccessReports,
	permManageResetPassword}

// jsonKey is the key of the permission in the clients' "permissions" object.
func (p perm) jsonKey() string {
	return [...]string{"manageUsers", "manageGroups", "managePolicies", "createNewCollections", "editAnyCollection",
		"deleteAnyCollection", "accessEventLogs", "accessImportExport", "accessReports", "manageResetPassword"}[p]
}

func permField(m *model.Membership, p perm) *bool {
	switch p {
	case permManageUsers:
		return &m.ManageUsers
	case permManageGroups:
		return &m.ManageGroups
	case permManagePolicies:
		return &m.ManagePolicies
	case permCreateNewCollections:
		return &m.CreateNewCollections
	case permEditAnyCollection:
		return &m.EditAnyCollection
	case permDeleteAnyCollection:
		return &m.DeleteAnyCollection
	case permAccessEventLogs:
		return &m.AccessEventLogs
	case permAccessImportExport:
		return &m.AccessImportExport
	case permAccessReports:
		return &m.AccessReports
	default:
		return &m.ManageResetPassword
	}
}

// rank orders roles by authority; -1 for an unknown stored value, which
// therefore never passes any check.
func rank(t int) int {
	switch t {
	case model.MembershipUser:
		return 0
	case model.MembershipCustom:
		return 1
	case model.MembershipManager:
		return 2
	case model.MembershipAdmin:
		return 3
	case model.MembershipOwner:
		return 4
	}
	return -1
}

func validType(t int) bool { return rank(t) >= 0 }

func confirmed(m *model.Membership) bool { return store.Confirmed(m) }

// atLeast reports whether m is confirmed with at least the authority of role t.
func atLeast(m *model.Membership, t int) bool { return confirmed(m) && rank(m.Type) >= rank(t) }

// hasPerm reports whether m holds Custom permission p (confirmed Custom
// member, custom roles enabled).
func (h *handler) hasPerm(m *model.Membership, p perm) bool {
	return h.cfg.customRoles && confirmed(m) && m.Type == model.MembershipCustom && *permField(m, p)
}

// adminOr reports whether m is a confirmed Owner/Admin or holds p.
func (h *handler) adminOr(m *model.Membership, p perm) bool {
	return atLeast(m, model.MembershipAdmin) || h.hasPerm(m, p)
}

// fullAccess: access to every collection by role or the access_all flag
// (the shared rule in store.FullAccess).
func fullAccess(m *model.Membership) bool { return store.FullAccess(m) }

// shownPerms are the permissions the clients are shown: a legacy Manager
// with access to all collections is shown as a Custom member with the three
// collection permissions.
func (h *handler) shownPerms(m *model.Membership) map[perm]bool {
	out := map[perm]bool{}
	switch {
	case m.Type == model.MembershipManager:
		if m.AccessAll {
			out[permCreateNewCollections], out[permEditAnyCollection], out[permDeleteAnyCollection] = true, true, true
		}
	case m.Type == model.MembershipCustom && h.cfg.customRoles:
		for _, p := range allPerms {
			if *permField(m, p) {
				out[p] = true
			}
		}
	}
	return out
}

func clearPerms(m *model.Membership) {
	for _, p := range allPerms {
		*permField(m, p) = false
	}
}

// clientType is the type shown to clients: they no longer know the legacy
// Manager role and show it as Custom.
func clientType(t int) int {
	if t == model.MembershipManager {
		return model.MembershipCustom
	}
	return t
}

// ---- request context ----

type orgCtx struct {
	OrgID  string
	M      *model.Membership // the caller's membership
	User   *model.User
	Device *model.Device
}

type ctxKey struct{}

func org(r *http.Request) *orgCtx {
	c, _ := r.Context().Value(ctxKey{}).(*orgCtx)
	return c
}

// check decides whether a loaded membership may pass a guard. It returns
// nil or the client error.
type check func(ctx context.Context, r *http.Request, m *model.Membership) error

var errNoOrg = httpx.NotFound("Organization not found.")

// guard returns middleware that loads the caller's membership of {orgId} and
// applies c. Non-members get 404 so organization ids cannot be probed; a
// member lacking the role gets 403 (never 401, which logs clients out).
func (h *handler) guard(c check) httpx.Middleware { return h.guardRevoked(c, false) }

// guardRevoked is guard that can also let a revoked member through. Only the
// routes a member needs to end their own membership use it: a revoked member
// must be able to leave, or an administrator's revoke would keep them tied to
// the organization (and counted by other organizations' Single organization
// policy) for good.
func (h *handler) guardRevoked(c check, allowRevoked bool) httpx.Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			ctx := r.Context()
			orgID := r.PathValue("orgId")
			fail := func(err error) { httpx.WriteError(w, r, h.d.Log, err) }
			if !crypto.IsUUID(orgID) {
				fail(errNoOrg)
				return
			}
			u := auth.User(ctx)
			m, err := h.d.Store.GetMembershipByUser(ctx, u.ID, orgID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					fail(errNoOrg)
				} else {
					fail(httpx.Internal(err))
				}
				return
			}
			// Defence in depth: the row must belong to the organization in the path.
			if m.OrgID != orgID || m.UserID != u.ID || (m.Status == model.MembershipRevoked && !allowRevoked) || !validType(m.Type) {
				fail(httpx.Forbidden("You don't have permission to call this endpoint"))
				return
			}
			if err := c(ctx, r, m); err != nil {
				fail(err)
				return
			}
			oc := &orgCtx{OrgID: orgID, M: m, User: u, Device: auth.Device(ctx)}
			next.ServeHTTP(w, r.WithContext(context.WithValue(ctx, ctxKey{}, oc)))
		})
	}
}

var errForbidden = httpx.Forbidden("You don't have permission to call this endpoint")

// isMember: any non-revoked membership, including invited ones (used while
// joining: policies, public key, enrolment).
func isMember(context.Context, *http.Request, *model.Membership) error { return nil }

func isConfirmed(_ context.Context, _ *http.Request, m *model.Membership) error {
	if !confirmed(m) {
		return errForbidden
	}
	return nil
}

func isAdmin(_ context.Context, _ *http.Request, m *model.Membership) error {
	if !atLeast(m, model.MembershipAdmin) {
		return errForbidden
	}
	return nil
}

func isOwner(_ context.Context, _ *http.Request, m *model.Membership) error {
	if !atLeast(m, model.MembershipOwner) {
		return errForbidden
	}
	return nil
}

// withPerm: Owner, Admin, or a Custom member holding p.
func (h *handler) withPerm(p perm) check {
	return func(_ context.Context, _ *http.Request, m *model.Membership) error {
		if !h.adminOr(m, p) {
			return errForbidden
		}
		return nil
	}
}

// managerLoose: Managers and above, Custom members (their permissions are
// checked by the route), and members who manage at least one collection.
func (h *handler) managerLoose(ctx context.Context, _ *http.Request, m *model.Membership) error {
	if !confirmed(m) {
		return errForbidden
	}
	if rank(m.Type) >= rank(model.MembershipManager) || (h.cfg.customRoles && m.Type == model.MembershipCustom) {
		return nil
	}
	ok, err := h.managesAnyCollection(ctx, m)
	if err != nil {
		return httpx.Internal(err)
	}
	if !ok {
		return errForbidden
	}
	return nil
}

// colAction is what a collection route does with its collection.
type colAction int

const (
	colEdit colAction = iota
	colRead
	colReadAccess
	colDelete
)

// onCollection checks the {colId} path value for action. A collection the
// member may not use answers 404 like upstream (the web vault logs out on 401).
func (h *handler) onCollection(a colAction) check {
	return func(ctx context.Context, r *http.Request, m *model.Membership) error {
		if !confirmed(m) {
			return errForbidden
		}
		colID := r.PathValue("colId")
		if !crypto.IsUUID(colID) {
			return httpx.NotFound("Collection not found.")
		}
		ok, err := h.memberMay(ctx, a, m, colID)
		if err != nil {
			return httpx.Internal(err)
		}
		if !ok {
			return httpx.NotFound("Collection not found.")
		}
		return nil
	}
}
