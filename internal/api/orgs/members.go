package orgs

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

var errMemberNotFound = httpx.NotFound("The specified user isn't a member of the organization.")

// member loads membership id of the caller's organization.
func (h *handler) member(r *http.Request, id string) (*model.Membership, error) {
	if !crypto.IsUUID(id) {
		return nil, errMemberNotFound
	}
	m, err := h.d.Store.GetMembership(r.Context(), id, org(r).OrgID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, errMemberNotFound
		}
		return nil, httpx.Internal(err)
	}
	return m, nil
}

// canManageRole: Owners manage every role, Admins every role but Owner, and
// Custom members with Manage users only Users and Custom members.
func (h *handler) canManageRole(caller *model.Membership, target int) error {
	switch {
	case caller.Type == model.MembershipOwner:
		return nil
	case caller.Type == model.MembershipAdmin && target != model.MembershipOwner:
		return nil
	case caller.Type == model.MembershipCustom && (target == model.MembershipUser || target == model.MembershipCustom):
		return nil
	case target == model.MembershipOwner:
		return httpx.BadRequest("Only Owners can manage Owners")
	default:
		return httpx.BadRequest("You can only manage Users and Custom members")
	}
}

// notSelf refuses an action on the caller's own membership.
func notSelf(r *http.Request, m *model.Membership, msg string) error {
	if m.UserID == org(r).User.ID {
		return httpx.BadRequest(msg)
	}
	return nil
}

// ---- listing ----

// pendingInvite: the member has not accepted (Invited, or revoked before
// confirmation, which may have been while Invited). Its user is not
// identified to the organization.
func pendingInvite(m *model.Membership) bool {
	return m.Status == model.MembershipInvited || (m.Status == model.MembershipRevoked && m.AKey == "")
}

func (h *handler) memberDetailsJSON(ctx context.Context, m *model.Membership, withCollections, withGroups bool) (map[string]any, error) {
	u, err := h.d.Store.GetUser(ctx, m.UserID)
	if err != nil {
		return nil, err
	}
	tf, err := h.d.Hooks.TwoFactor().Enabled(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	groups := []string{}
	fullGroup := false
	if h.cfg.groups {
		if withGroups {
			if groups, err = h.d.Store.ListMemberGroupIDs(ctx, m.ID); err != nil {
				return nil, err
			}
			if groups == nil {
				groups = []string{}
			}
		}
		if fullGroup, err = h.d.Store.MemberInFullAccessGroup(ctx, m.ID); err != nil {
			return nil, err
		}
	}
	cols := []any{}
	if withCollections && !fullGroup && !m.AccessAll {
		direct, err := h.d.Store.ListUserCollectionAccess(ctx, m.UserID, m.OrgID)
		if err != nil {
			return nil, err
		}
		for _, a := range direct {
			cols = append(cols, memberCollectionJSON(access{a.ReadOnly, a.HidePasswords, a.Manage}, a.CollectionID))
		}
	}
	var name any
	if !pendingInvite(m) && u.HasMasterPassword() {
		name = u.Name
	}
	// Until the invitation is accepted the member is only an address, as
	// upstream (no user id before acceptance): nothing tells the inviter
	// whether an account exists or how it is set up.
	var userID, avatar any = m.UserID, u.AvatarColor
	hasPassword := u.HasMasterPassword()
	if pendingInvite(m) {
		userID, avatar, tf, hasPassword = nil, nil, false, false
	}
	var permissions any
	if len(h.shownPerms(m)) > 0 {
		permissions = h.permissionsJSON(m)
	}
	return map[string]any{
		"id":                    m.ID,
		"userId":                userID,
		"name":                  name,
		"email":                 u.Email,
		"externalId":            m.ExternalID,
		"avatarColor":           avatar,
		"groups":                groups,
		"collections":           cols,
		"status":                m.Status,
		"type":                  clientType(m.Type),
		"accessAll":             m.AccessAll,
		"twoFactorEnabled":      tf,
		"resetPasswordEnrolled": m.ResetPasswordKey != nil,
		"hasMasterPassword":     hasPassword,
		"permissions":           permissions,
		"ssoBound":              false,
		"claimedByOrganization": false,
		"managedByOrganization": false,
		"usesKeyConnector":      false,
		"accessSecretsManager":  false,
		"object":                "organizationUserUserDetails",
	}, nil
}

func boolQuery(r *http.Request, k string) bool {
	v := strings.ToLower(r.URL.Query().Get(k))
	return v == "true" || v == "1"
}

func (h *handler) listMembers(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	me := org(r).M
	// Upstream: Manage users (Owner, Admin, Custom with the permission) sees
	// everyone, Manage account recovery only the enrolled members, anyone else
	// 404. Access to all collections is not a member-directory permission.
	recoveryOnly := !h.adminOr(me, permManageUsers)
	if recoveryOnly && !h.hasPerm(me, permManageResetPassword) {
		return httpx.NotFound("")
	}
	ms, err := h.d.Store.ListOrgMemberships(ctx, org(r).OrgID)
	if err != nil {
		return httpx.Internal(err)
	}
	out := []any{}
	for _, m := range ms {
		if recoveryOnly && (!confirmed(m) || m.ResetPasswordKey == nil) {
			continue
		}
		j, err := h.memberDetailsJSON(ctx, m, boolQuery(r, "includeCollections"), boolQuery(r, "includeGroups"))
		if err != nil {
			return httpx.Internal(err)
		}
		out = append(out, j)
	}
	return httpx.JSON(w, list(out))
}

func (h *handler) miniDetails(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	me := org(r).M
	if me.Type == model.MembershipCustom && !h.hasPerm(me, permAccessEventLogs) && !h.hasPerm(me, permAccessReports) && !h.hasPerm(me, permManageResetPassword) &&
		!h.mayAssignCollectionAccess(ctx, me) {
		return httpx.NotFound("")
	}
	ms, err := h.d.Store.ListOrgMemberships(ctx, org(r).OrgID)
	if err != nil {
		return httpx.Internal(err)
	}
	out := []any{}
	for _, m := range ms {
		u, err := h.d.Store.GetUser(ctx, m.UserID)
		if err != nil {
			return httpx.Internal(err)
		}
		var userID, name any = m.UserID, u.Name
		if pendingInvite(m) {
			userID, name = nil, nil
		}
		out = append(out, map[string]any{"id": m.ID, "userId": userID, "type": clientType(m.Type),
			"status": m.Status, "name": name, "email": u.Email, "object": "organizationUserUserMiniDetails"})
	}
	return httpx.JSON(w, list(out))
}

// mayAssignCollectionAccess: a member who may give others access to
// collections and so needs to see members and groups.
func (h *handler) mayAssignCollectionAccess(ctx context.Context, m *model.Membership) bool {
	if fullAccess(m) || rank(m.Type) >= rank(model.MembershipManager) {
		return true
	}
	for _, p := range []perm{permEditAnyCollection, permDeleteAnyCollection, permCreateNewCollections,
		permManageUsers, permManageGroups} {
		if h.hasPerm(m, p) {
			return true
		}
	}
	ok, err := h.managesAnyCollection(ctx, m)
	return err == nil && ok
}

func (h *handler) getMember(w http.ResponseWriter, r *http.Request) error {
	m, err := h.member(r, r.PathValue("memberId"))
	if err != nil {
		return err
	}
	withGroups := boolQuery(r, "includeGroups")
	j, err := h.memberDetailsJSON(r.Context(), m, boolQuery(r, "includeCollections") || withGroups, withGroups)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, j)
}

// ---- grants (invite / edit) ----

type collectionAssignment struct {
	ID            string `json:"id"`
	ReadOnly      bool   `json:"readOnly"`
	HidePasswords bool   `json:"hidePasswords"`
	Manage        bool   `json:"manage"`
}

// check refuses the combination upstream refuses with 400: a manager can
// rewrite the collection's access, so manage together with read only or hide
// passwords would let the member lift both restrictions on themselves. Every
// path that accepts access selections (collections, bulk access, member
// invite and edit, groups) calls it.
func (a collectionAssignment) check() error {
	if a.Manage && (a.ReadOnly || a.HidePasswords) {
		return httpx.BadRequest("The Manage property is mutually exclusive and cannot be true while the ReadOnly or HidePasswords properties are also true.")
	}
	return nil
}

type grantReq struct {
	Type        httpx.NumberOrString       `json:"type"`
	Collections []collectionAssignment     `json:"collections"`
	Groups      []string                   `json:"groups"`
	Permissions map[string]json.RawMessage `json:"permissions"`
}

type grants struct {
	typ         int
	accessAll   bool
	perms       map[perm]bool // nil unless a Custom role is granted
	collections []collectionAssignment
	groups      []string
}

func parseType(s string) (int, bool) {
	switch strings.TrimSpace(s) {
	case "0", "Owner":
		return model.MembershipOwner, true
	case "1", "Admin":
		return model.MembershipAdmin, true
	case "2", "User":
		return model.MembershipUser, true
	case "3", "Manager":
		return model.MembershipManager, true
	case "4", "Custom":
		return model.MembershipCustom, true
	}
	return 0, false
}

// requestedPerms parses the permissions object. Only true grants; anything
// but a boolean is refused because the result replaces the member's
// permissions. Unknown keys (manageSso, ...) are ignored.
func requestedPerms(raw map[string]json.RawMessage) (map[perm]bool, error) {
	out := map[perm]bool{}
	for _, p := range allPerms {
		v, ok := raw[p.jsonKey()]
		if !ok || string(v) == "null" {
			continue
		}
		var b bool
		if err := json.Unmarshal(v, &b); err != nil {
			return nil, httpx.BadRequest(fmt.Sprintf("The Custom role permission '%s' must be true or false", p.jsonKey()))
		}
		if b {
			out[p] = true
		}
	}
	return out, nil
}

// checkGrants validates an invite (current == nil) or edit request: the
// role the caller may give, the permissions they may give, and that every
// collection and group belongs to the organization and may be handed out
// by the caller.
func (h *handler) checkGrants(ctx context.Context, r *http.Request, current *model.Membership, req *grantReq) (*grants, error) {
	caller := org(r).M
	orgID := org(r).OrgID
	requested, ok := parseType(string(req.Type))
	if !ok {
		return nil, httpx.BadRequest("Invalid type")
	}
	var perms map[perm]bool
	if requested == model.MembershipCustom && h.cfg.customRoles {
		var err error
		if perms, err = requestedPerms(req.Permissions); err != nil {
			return nil, err
		}
	}
	g := &grants{typ: requested, perms: perms}
	if requested == model.MembershipCustom {
		// The clients show the legacy Manager role as Custom: without custom
		// roles a requested Custom is a Manager; an existing Manager stays one
		// unless their shown permissions are changed.
		switch {
		case current != nil && current.Type == model.MembershipCustom && h.cfg.customRoles:
			g.typ = model.MembershipCustom
		case current != nil && current.Type == model.MembershipManager && perms != nil && !samePerms(perms, h.shownPerms(current)):
			g.typ = model.MembershipCustom
		case perms != nil && (current == nil || current.Type != model.MembershipManager):
			g.typ = model.MembershipCustom
		default:
			g.typ = model.MembershipManager
		}
	}
	if err := h.canManageRole(caller, g.typ); err != nil {
		return nil, err
	}
	if caller.Type == model.MembershipCustom {
		for p := range perms {
			if !h.hasPerm(caller, p) {
				return nil, httpx.BadRequest("Custom users can only grant the same custom permissions that they have")
			}
		}
	}
	// "Manage all collections" of a Manager is sent as the three collection
	// permissions; only Owners and Admins may grant it.
	allThree := func() bool {
		for _, k := range []string{"editAnyCollection", "deleteAnyCollection", "createNewCollections"} {
			if string(req.Permissions[k]) != "true" {
				return false
			}
		}
		return true
	}
	g.accessAll = rank(g.typ) >= rank(model.MembershipAdmin) ||
		(g.typ == model.MembershipManager && strings.TrimSpace(string(req.Type)) == "4" && allThree())
	if g.accessAll && g.typ == model.MembershipManager && !atLeast(caller, model.MembershipAdmin) {
		return nil, httpx.BadRequest("You can't grant access to all collections")
	}

	// Collections
	if len(req.Collections) > maxBulkIDs || len(req.Groups) > maxBulkIDs {
		return nil, httpx.BadRequest("Too many collections or groups.")
	}
	orgCols, err := h.d.Store.ListOrgCollections(ctx, orgID)
	if err != nil {
		return nil, httpx.Internal(err)
	}
	byID := map[string]*model.Collection{}
	for _, c := range orgCols {
		byID[c.ID] = c
	}
	seen := map[string]bool{}
	for _, c := range req.Collections {
		if err := c.check(); err != nil {
			return nil, err
		}
		col, ok := byID[c.ID]
		if !ok || col.DefaultUserID != nil {
			return nil, httpx.BadRequest("Invalid collection")
		}
		if seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		g.collections = append(g.collections, c)
	}
	// Below Admin, the caller may only change access to collections they
	// manage themselves (upstream lets a Custom member with Manage users hand
	// out any collection, including to themselves).
	if !atLeast(caller, model.MembershipAdmin) {
		changed := map[string]bool{}
		for _, c := range g.collections {
			changed[c.ID] = true
		}
		if current != nil {
			old, err := h.d.Store.ListUserCollectionAccess(ctx, current.UserID, orgID)
			if err != nil {
				return nil, httpx.Internal(err)
			}
			newBy := map[string]collectionAssignment{}
			for _, c := range g.collections {
				newBy[c.ID] = c
			}
			for _, o := range old {
				n, ok := newBy[o.CollectionID]
				if ok && n.ReadOnly == o.ReadOnly && n.HidePasswords == o.HidePasswords && n.Manage == o.Manage {
					delete(changed, o.CollectionID)
				} else if byID[o.CollectionID] != nil && byID[o.CollectionID].DefaultUserID == nil {
					changed[o.CollectionID] = true
				}
			}
		}
		for id := range changed {
			ok, err := h.memberMay(ctx, colEdit, caller, id)
			if err != nil {
				return nil, httpx.Internal(err)
			}
			if !ok {
				return nil, httpx.BadRequest("You can't give access to a collection you don't manage")
			}
		}
	}

	// Groups
	if len(req.Groups) > 0 && h.cfg.groups {
		orgGroups, err := h.d.Store.ListOrgGroups(ctx, orgID)
		if err != nil {
			return nil, httpx.Internal(err)
		}
		gset := map[string]bool{}
		for _, og := range orgGroups {
			gset[og.ID] = true
		}
		for _, id := range req.Groups {
			if !gset[id] {
				return nil, httpx.BadRequest("Invalid group")
			}
			if !slices.Contains(g.groups, id) {
				g.groups = append(g.groups, id)
			}
		}
	}
	if !atLeast(caller, model.MembershipAdmin) && !h.hasPerm(caller, permManageGroups) {
		// Group membership grants the group's collections: only callers who
		// may manage groups may change it.
		var cur []string
		if current != nil && h.cfg.groups {
			if cur, err = h.d.Store.ListMemberGroupIDs(ctx, current.ID); err != nil {
				return nil, httpx.Internal(err)
			}
		}
		if !sameSet(cur, g.groups) {
			return nil, httpx.BadRequest("You don't have permission to change group membership")
		}
	} else if !atLeast(caller, model.MembershipAdmin) {
		// A Custom member with Manage groups may only add members to groups
		// whose access they hold themselves: no group with access to all
		// collections, only groups of collections they manage (upstream
		// does not check this).
		var cur []string
		if current != nil {
			if cur, err = h.d.Store.ListMemberGroupIDs(ctx, current.ID); err != nil {
				return nil, httpx.Internal(err)
			}
		}
		for _, id := range g.groups {
			if slices.Contains(cur, id) {
				continue
			}
			if err := h.mayHandOutGroup(ctx, caller, id); err != nil {
				return nil, err
			}
		}
	}
	return g, nil
}

// mayHandOutGroup: the caller (below Admin) may add members to group id.
func (h *handler) mayHandOutGroup(ctx context.Context, caller *model.Membership, id string) error {
	grp, err := h.d.Store.GetGroup(ctx, id, caller.OrgID)
	if err != nil {
		return httpx.BadRequest("Invalid group")
	}
	if grp.AccessAll {
		return httpx.BadRequest("Only Owners and Admins can add members to a group with access to all collections")
	}
	as, err := h.d.Store.ListGroupCollectionAccess(ctx, id)
	if err != nil {
		return httpx.Internal(err)
	}
	for _, a := range as {
		ok, err := h.memberMay(ctx, colEdit, caller, a.CollectionID)
		if err != nil {
			return httpx.Internal(err)
		}
		if !ok {
			return httpx.BadRequest("You can't give access to a collection you don't manage")
		}
	}
	return nil
}

func samePerms(a, b map[perm]bool) bool {
	for _, p := range allPerms {
		if a[p] != b[p] {
			return false
		}
	}
	return true
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	as, bs := slices.Clone(a), slices.Clone(b)
	slices.Sort(as)
	slices.Sort(bs)
	return slices.Equal(as, bs)
}

// applyType sets role, access_all and permissions. Nothing the old role
// carried survives a role change.
func applyType(m *model.Membership, g *grants) {
	if m.Type != g.typ {
		clearPerms(m)
	}
	m.Type = g.typ
	m.AccessAll = g.accessAll
	if g.typ == model.MembershipCustom {
		m.AccessAll = false
		clearPerms(m)
		for p := range g.perms {
			*permField(m, p) = true
		}
	}
}

// saveAssignments replaces the member's direct collections and groups.
func (h *handler) saveAssignments(ctx context.Context, tx *store.Store, m *model.Membership, g *grants) error {
	if err := tx.DeleteUserCollectionsInOrg(ctx, m.UserID, m.OrgID); err != nil {
		return err
	}
	if !m.AccessAll {
		for _, c := range g.collections {
			if err := tx.UpsertCollectionUser(ctx, &model.CollectionUser{UserID: m.UserID, CollectionID: c.ID,
				ReadOnly: c.ReadOnly, HidePasswords: c.HidePasswords, Manage: c.Manage}); err != nil {
				return err
			}
		}
	}
	if !h.cfg.groups {
		return nil
	}
	if err := tx.DeleteMemberGroups(ctx, m.ID); err != nil {
		return err
	}
	for _, id := range g.groups {
		if err := tx.AddGroupMember(ctx, id, m.ID); err != nil {
			return err
		}
	}
	return nil
}

// ---- invite / accept ----

func (h *handler) inviteToken(u *model.User, orgID, memberID string, invitedBy *string) (string, error) {
	c := &auth.InviteClaims{Email: u.Email, OrgID: orgID, MemberID: memberID, InvitedByEmail: invitedBy}
	c.Subject = u.ID
	return h.d.Auth.Sign(auth.KindInvite, c, h.d.Config.InvitationLifetime)
}

func (h *handler) sendInvite(ctx context.Context, u *model.User, o *model.Organization, memberID string, invitedBy *string) error {
	tok, err := h.inviteToken(u, o.ID, memberID, invitedBy)
	if err != nil {
		return err
	}
	return h.d.Mailer.SendOrgInvite(ctx, app.OrgInvite{To: u.Email, UserID: u.ID, OrgID: o.ID, MemberID: memberID,
		OrgName: o.Name, InvitedByEmail: invitedBy, Token: tok, ExistingUser: u.PrivateKey != nil})
}

func domainAllowed(cfg interface{ SignupAllowedFor(string) bool }, allowList []string, email string) bool {
	if len(allowList) == 0 {
		return true
	}
	return cfg.SignupAllowedFor(email)
}

func (h *handler) invite(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var req struct {
		grantReq
		Emails []string `json:"emails"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if len(req.Emails) == 0 || len(req.Emails) > maxInviteEmails {
		return httpx.BadRequest(fmt.Sprintf("You can invite between 1 and %d users at a time.", maxInviteEmails))
	}
	g, err := h.checkGrants(ctx, r, nil, &req.grantReq)
	if err != nil {
		return err
	}
	o, err := h.loadOrg(r)
	if err != nil {
		return err
	}
	if err := h.allowInvites(r, len(req.Emails)); err != nil {
		return err
	}
	cfg := h.d.Config
	mail := cfg.MailEnabled()
	inviter := org(r).User.Email
	for _, raw := range req.Emails {
		email := store.NormalizeEmail(raw)
		if !accounts.ValidEmail(email) {
			return httpx.BadRequest("Invalid email address.")
		}
		var u *model.User
		created := false
		m := &model.Membership{ID: crypto.NewUUID(), OrgID: o.ID, InvitedByEmail: &inviter, Status: model.MembershipInvited}
		applyType(m, g)
		err := h.tx(ctx, func(tx *store.Store) error {
			var err error
			u, err = tx.GetUserByEmail(ctx, email)
			switch {
			case errors.Is(err, store.ErrNotFound):
				// With invitations of new addresses off the address is still
				// invited, as one with an account: no "user does not exist"
				// answer (and no domain check, which only matters for
				// registering), so the answer does not tell the inviter
				// whether the address has an account. No mail goes out and
				// the invitation does not let the address register
				// (identity's invitePermits); vaultwarden answers "User does
				// not exist".
				if cfg.InvitationsAllowed && !domainAllowed(cfg, cfg.SignupsDomainsAllowed, email) {
					return httpx.BadRequest("Email domain not eligible for invitations")
				}
				// A placeholder account without a password; registering with
				// this email completes it.
				u = accounts.NewUser(h.d, email)
				if err := tx.CreateUser(ctx, u); err != nil {
					return err
				}
				created = true
				if !mail && cfg.InvitationsAllowed {
					if err := tx.AddInvitation(ctx, email); err != nil {
						return err
					}
				}
			case err != nil:
				return err
			default:
				if _, err := tx.GetMembershipByUser(ctx, u.ID, o.ID); err == nil {
					return httpx.BadRequest("User already in organization: " + email)
				} else if !errors.Is(err, store.ErrNotFound) {
					return err
				}
				// The membership stays Invited with or without mail: only the
				// invited user accepts it (invite_link.go). An account without
				// a password gets the invitation row that lets it register.
				if !mail && !u.HasMasterPassword() && cfg.InvitationsAllowed {
					if err := tx.AddInvitation(ctx, email); err != nil {
						return err
					}
				}
			}
			m.UserID = u.ID
			if err := tx.CreateMembership(ctx, m); err != nil {
				return err
			}
			return h.saveAssignments(ctx, tx, m, g)
		})
		if err != nil {
			var he *httpx.Error
			if errors.As(err, &he) {
				return he
			}
			return httpx.Internal(err)
		}
		if mail && (cfg.InvitationsAllowed || !created) {
			if err := h.sendInvite(ctx, u, o, m.ID, &inviter); err != nil {
				// Undo, as upstream: the invitation could not be delivered.
				app.Compensate(ctx, h.d.Log, "remove undelivered invitation", func(ctx context.Context) error {
					if created {
						return h.d.Store.DeleteUser(ctx, u.ID)
					}
					return h.d.Store.DeleteMembership(ctx, m.ID, o.ID)
				})
				return httpx.BadRequest("Error sending invite").WithErr(err)
			}
		}
		h.logEvent(r, app.Event{Type: evOrgUserInvited, OrgUserID: m.ID})
		h.touch(ctx, u.ID)
	}
	return httpx.NoContent(w)
}

func (h *handler) reinviteOne(r *http.Request, id string) error {
	ctx := r.Context()
	m, err := h.member(r, id)
	if err != nil {
		return err
	}
	if m.Status != model.MembershipInvited {
		return httpx.BadRequest("The user is already accepted or confirmed to the organization")
	}
	if err := h.canManageRole(org(r).M, m.Type); err != nil {
		return err
	}
	u, err := h.d.Store.GetUser(ctx, m.UserID)
	if err != nil {
		return httpx.Internal(err)
	}
	o, err := h.loadOrg(r)
	if err != nil {
		return err
	}
	if err := h.allowInvites(r, 1); err != nil {
		return err
	}
	inviter := org(r).User.Email
	switch {
	case !h.d.Config.InvitationsAllowed && !u.HasMasterPassword():
		// An address without a usable account gets nothing while invitations
		// of new addresses are off, and the answer is the same as for an
		// account (no "not allowed" that would tell them apart).
	case h.d.Config.MailEnabled():
		if err := h.sendInvite(ctx, u, o, m.ID, &inviter); err != nil {
			return httpx.BadRequest("Error sending invite").WithErr(err)
		}
	case !u.HasMasterPassword():
		if err := h.d.Store.AddInvitation(ctx, u.Email); err != nil {
			return httpx.Internal(err)
		}
	}
	// Without mail an existing account is not accepted on the inviter's
	// word: the membership stays Invited until its user opens the link
	// (GET .../invite-link or the admin page).
	return nil
}

func (h *handler) reinvite(w http.ResponseWriter, r *http.Request) error {
	if err := h.reinviteOne(r, r.PathValue("memberId")); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

type idsReq struct {
	IDs []string `json:"ids"`
}

func (h *handler) decodeIDs(w http.ResponseWriter, r *http.Request) ([]string, error) {
	var req idsReq
	if err := h.decode(w, r, &req); err != nil {
		return nil, err
	}
	if len(req.IDs) > maxBulkIDs {
		return nil, httpx.BadRequest("Too many ids.")
	}
	return req.IDs, nil
}

// bulk runs fn for each id and answers the per-id results.
func bulk(w http.ResponseWriter, object string, ids []string, fn func(id string) error) error {
	out := []any{}
	for _, id := range ids {
		err := fn(id)
		var he *httpx.Error
		if err != nil && !errors.As(err, &he) {
			return err
		}
		out = append(out, bulkResult(object, id, err))
	}
	return httpx.JSON(w, list(out))
}

func (h *handler) bulkReinvite(w http.ResponseWriter, r *http.Request) error {
	ids, err := h.decodeIDs(w, r)
	if err != nil {
		return err
	}
	return bulk(w, "OrganizationBulkConfirmResponseModel", ids, func(id string) error { return h.reinviteOne(r, id) })
}

func (h *handler) accept(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		Token            string  `json:"token"`
		ResetPasswordKey *string `json:"resetPasswordKey"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	c := &auth.InviteClaims{}
	if err := h.d.Auth.Verify(auth.KindInvite, req.Token, c); err != nil {
		return httpx.BadRequest("Invalid invitation token.").WithErr(err)
	}
	if store.NormalizeEmail(c.Email) != u.Email {
		return httpx.BadRequest("Invitation was issued to a different account")
	}
	orgID, memberID := r.PathValue("orgId"), r.PathValue("memberId")
	if c.OrgID != orgID || c.MemberID != memberID {
		return httpx.BadRequest("Error accepting the invitation")
	}
	if memberID == app.AdminInviteID && orgID == app.AdminInviteID {
		if _, err := h.d.Store.TakeInvitation(ctx, u.Email); err != nil {
			return httpx.Internal(err)
		}
		if h.d.Config.MailEnabled() {
			if err := h.d.Mailer.SendOrgInviteConfirmed(ctx, u.Email, h.d.Config.InvitationOrgName); err != nil {
				h.d.Log.Error("send invite confirmed", "err", err)
			}
		}
		return httpx.NoContent(w)
	}
	if !crypto.IsUUID(orgID) || !crypto.IsUUID(memberID) {
		return httpx.BadRequest("Error accepting the invitation")
	}
	m, err := h.d.Store.GetMembership(ctx, memberID, orgID)
	if err != nil || m.UserID != u.ID || c.Subject != u.ID {
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return httpx.Internal(err)
		}
		return httpx.BadRequest("Error accepting the invitation")
	}
	if m.Status != model.MembershipInvited {
		return httpx.BadRequest("User already accepted the invitation")
	}
	auto, err := h.resetPasswordAutoEnroll(ctx, orgID)
	if err != nil {
		return httpx.Internal(err)
	}
	var resetKey *string
	if auto {
		if req.ResetPasswordKey == nil || !accounts.ValidEncString(*req.ResetPasswordKey, accounts.MaxKeyLen) {
			return httpx.BadRequest("Reset password key is required, but not provided.")
		}
		resetKey = req.ResetPasswordKey
	}
	if m.InvitedByEmail == nil {
		m.InvitedByEmail = c.InvitedByEmail
	}
	m.Status = model.MembershipAccepted
	if err := h.checkUserAllowed(ctx, h.d.Store, m, "join"); err != nil {
		return err
	}
	memberWriteHook("accept", m.ID)
	if err := guarded(h.d.Store.AcceptMembership(ctx, m.ID, orgID, m.Type, c.InvitedByEmail, resetKey)); err != nil {
		return err
	}
	if _, err := h.d.Store.TakeInvitation(ctx, u.Email); err != nil {
		h.d.Log.Error("take invitation", "err", err)
	}
	h.touch(ctx, u.ID)
	if h.d.Config.MailEnabled() {
		if o, err := h.d.Store.GetOrganization(ctx, orgID); err == nil {
			to := o.BillingEmail
			if m.InvitedByEmail != nil && *m.InvitedByEmail != "" {
				to = *m.InvitedByEmail
			}
			if err := h.d.Mailer.SendOrgInviteAccepted(ctx, to, u.Email, o.Name); err != nil {
				h.d.Log.Error("send invite accepted", "err", err)
			}
		}
	}
	return httpx.NoContent(w)
}

// beforeUserDelete refuses to delete the last confirmed owner of an organization.
func (h *handler) beforeUserDelete(ctx context.Context, tx *store.Store, u *model.User) error {
	ms, err := tx.ListUserMemberships(ctx, u.ID)
	if err != nil {
		return err
	}
	for _, m := range ms {
		if m.Type != model.MembershipOwner || m.Status != model.MembershipConfirmed {
			continue
		}
		n, err := tx.CountConfirmedOwners(ctx, m.OrgID)
		if err != nil {
			return err
		}
		if n <= 1 {
			return httpx.BadRequest("Can't delete last owner")
		}
	}
	return nil
}

// ---- confirm ----

// checkDefaultCollectionName validates the encrypted name the clients send
// for a member's My Items collection (empty: none sent). The collection
// cannot be renamed afterwards, so a value that is no EncString is refused.
func checkDefaultCollectionName(name string) error {
	if name != "" && !accounts.ValidEncString(name, store.MaxCollectionNameLen) {
		return httpx.BadRequest("DefaultUserCollectionName is not a valid encrypted string.")
	}
	return nil
}

// confirmOne confirms member id. colName, when not empty, is the encrypted
// name of the member's My Items collection: it is created in the same
// transaction when the organization data ownership policy applies to the
// member, so a confirmed member never lacks it for a missing second request.
func (h *handler) confirmOne(r *http.Request, id, key, colName string) error {
	ctx := r.Context()
	if !accounts.ValidEncString(key, accounts.MaxKeyLen) {
		return httpx.BadRequest("Key or UserId is not set, unable to process request")
	}
	m, err := h.member(r, id)
	if err != nil {
		return err
	}
	if m.Status != model.MembershipAccepted {
		return httpx.BadRequest("User in invalid state")
	}
	if err := notSelf(r, m, "You cannot confirm yourself"); err != nil {
		return err
	}
	// Confirming hands the member the organization key, so it follows the
	// same role hierarchy as every other member action: only Owners confirm
	// Owners, and a Custom member with Manage users only Users and Custom
	// members. bitwarden/server lets anyone who manages users confirm any
	// role; vaultwarden restricts it (to Owners for every role but User).
	if err := h.canManageRole(org(r).M, m.Type); err != nil {
		return err
	}
	m.Status, m.AKey = model.MembershipConfirmed, key
	if err := h.checkUserAllowed(ctx, h.d.Store, m, "confirm"); err != nil {
		return err
	}
	memberWriteHook("confirm", m.ID)
	if err := h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if err := guarded(tx.ConfirmMembership(ctx, m.ID, m.OrgID, m.Type, key)); err != nil {
			return err
		}
		if colName == "" {
			return nil
		}
		if _, err := tx.CreateDefaultCollections(ctx, m.OrgID, colName, []string{m.UserID}); err != nil {
			return httpx.Internal(err)
		}
		return nil
	}); err != nil {
		return err
	}
	h.logEvent(r, app.Event{Type: evOrgUserConfirmed, OrgUserID: m.ID})
	h.touch(ctx, m.UserID)
	h.notifyOrgKeys(r, m.UserID)
	if h.d.Config.MailEnabled() {
		u, err1 := h.d.Store.GetUser(ctx, m.UserID)
		o, err2 := h.d.Store.GetOrganization(ctx, m.OrgID)
		if err1 == nil && err2 == nil {
			if err := h.d.Mailer.SendOrgInviteConfirmed(ctx, u.Email, o.Name); err != nil {
				h.d.Log.Error("send invite confirmed", "err", err)
			}
		}
	}
	return nil
}

func (h *handler) confirm(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Key                   string `json:"key"`
		DefaultUserCollection string `json:"defaultUserCollectionName"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if err := checkDefaultCollectionName(req.DefaultUserCollection); err != nil {
		return err
	}
	if err := h.confirmOne(r, r.PathValue("memberId"), req.Key, req.DefaultUserCollection); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func (h *handler) bulkConfirm(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Keys []struct {
			ID                    string `json:"id"`
			Key                   string `json:"key"`
			DefaultUserCollection string `json:"defaultUserCollectionName"`
		} `json:"keys"`
		DefaultUserCollection string `json:"defaultUserCollectionName"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if err := checkDefaultCollectionName(req.DefaultUserCollection); err != nil {
		return err
	}
	if len(req.Keys) > maxBulkIDs {
		return httpx.BadRequest("Too many ids.")
	}
	keys, names := map[string]string{}, map[string]string{}
	ids := []string{}
	for _, k := range req.Keys {
		// A name on the entry wins over the one for the whole request.
		if err := checkDefaultCollectionName(k.DefaultUserCollection); err != nil {
			return err
		}
		keys[k.ID], names[k.ID] = k.Key, cmp.Or(k.DefaultUserCollection, req.DefaultUserCollection)
		ids = append(ids, k.ID)
	}
	return bulk(w, "OrganizationBulkConfirmResponseModel", ids, func(id string) error {
		return h.confirmOne(r, id, keys[id], names[id])
	})
}

// ---- edit ----

func (h *handler) editMember(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var req grantReq
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	m, err := h.member(r, r.PathValue("memberId"))
	if err != nil {
		return err
	}
	caller := org(r).M
	if !atLeast(caller, model.MembershipAdmin) {
		if err := notSelf(r, m, "You cannot edit yourself"); err != nil {
			return err
		}
	}
	if err := h.canManageRole(caller, m.Type); err != nil {
		return err
	}
	g, err := h.checkGrants(ctx, r, m, &req)
	if err != nil {
		return err
	}
	if g.typ != model.MembershipOwner {
		if err := h.ensureNotLastOwner(r, m, "Can't change the type of the last owner"); err != nil {
			return err
		}
	}
	oldGroups := []string{}
	if h.cfg.groups {
		if oldGroups, err = h.d.Store.ListMemberGroupIDs(ctx, m.ID); err != nil {
			return httpx.Internal(err)
		}
	}
	// The checks above were made against the member's status and role as
	// loaded; the write is guarded by both, so a revoke or a role change by
	// another request in between (an Admin may edit themselves) is not undone.
	fromStatus, fromType := m.Status, m.Type
	applyType(m, g)
	memberWriteHook("edit", m.ID)
	err = h.keepingOwner(ctx, m.OrgID, "Can't change the type of the last owner", func(tx *store.Store) error {
		if err := h.checkUserAllowed(ctx, tx, m, "modify"); err != nil {
			return err
		}
		if err := guarded(tx.SetMembershipRole(ctx, m, fromStatus, fromType)); err != nil {
			return err
		}
		return h.saveAssignments(ctx, tx, m, g)
	})
	if err != nil {
		return err
	}
	h.logEvent(r, app.Event{Type: evOrgUserUpdated, OrgUserID: m.ID})
	if h.cfg.groups && !sameSet(oldGroups, g.groups) {
		h.logEvent(r, app.Event{Type: evOrgUserUpdatedGroups, OrgUserID: m.ID})
	}
	h.touch(ctx, m.UserID)
	return httpx.NoContent(w)
}

// ---- remove ----

func (h *handler) deleteOne(r *http.Request, id string) error {
	ctx := r.Context()
	m, err := h.member(r, id)
	if err != nil {
		return err
	}
	if err := notSelf(r, m, "You cannot remove yourself"); err != nil {
		return err
	}
	if err := h.canManageRole(org(r).M, m.Type); err != nil {
		return err
	}
	if err := h.ensureNotLastOwner(r, m, "Can't delete the last owner"); err != nil {
		return err
	}
	// The checks above used the status and role as loaded; the delete is
	// guarded by both (an Admin may not remove an Owner who was promoted in
	// between), and the last-Owner count runs in the same transaction.
	memberWriteHook("remove", m.ID)
	if err := h.keepingOwner(ctx, m.OrgID, "Can't delete the last owner", func(tx *store.Store) error {
		return guarded(tx.DeleteMembershipFrom(ctx, m.ID, m.OrgID, m.Status, m.Type))
	}); err != nil {
		return err
	}
	h.logEvent(r, app.Event{Type: evOrgUserRemoved, OrgUserID: m.ID})
	h.touch(ctx, m.UserID)
	h.notifyOrgKeys(r, m.UserID)
	if !h.d.Config.MailEnabled() {
		// A leftover invitation would let the email register although nobody
		// invites it any more.
		if n, err := h.d.Store.CountInvitedMemberships(ctx, m.UserID); err == nil && n == 0 {
			if u, err := h.d.Store.GetUser(ctx, m.UserID); err == nil && !u.HasMasterPassword() {
				_, _ = h.d.Store.TakeInvitation(ctx, u.Email)
			}
		}
	}
	return nil
}

func (h *handler) deleteMember(w http.ResponseWriter, r *http.Request) error {
	if err := h.deleteOne(r, r.PathValue("memberId")); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func (h *handler) bulkDeleteMembers(w http.ResponseWriter, r *http.Request) error {
	ids, err := h.decodeIDs(w, r)
	if err != nil {
		return err
	}
	return bulk(w, "OrganizationBulkConfirmResponseModel", ids, func(id string) error { return h.deleteOne(r, id) })
}

func (h *handler) publicKeys(w http.ResponseWriter, r *http.Request) error {
	ids, err := h.decodeIDs(w, r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	out := []any{}
	for _, id := range ids {
		m, err := h.member(r, id)
		if err != nil || pendingInvite(m) {
			// Invited members have no account as far as the organization
			// knows (upstream: no user id before acceptance).
			continue
		}
		u, err := h.d.Store.GetUser(ctx, m.UserID)
		if err != nil {
			continue
		}
		out = append(out, map[string]any{"object": "organizationUserPublicKeyResponseModel", "id": m.ID,
			"userId": u.ID, "key": u.PublicKey})
	}
	return httpx.JSON(w, list(out))
}

// ---- revoke / restore ----

func (h *handler) revokeOne(r *http.Request, id string) error {
	ctx := r.Context()
	m, err := h.member(r, id)
	if err != nil {
		return err
	}
	if m.Status == model.MembershipRevoked {
		return httpx.BadRequest("User is already revoked")
	}
	if err := notSelf(r, m, "You cannot revoke yourself"); err != nil {
		return err
	}
	if err := h.canManageRole(org(r).M, m.Type); err != nil {
		return err
	}
	if err := h.ensureNotLastOwner(r, m, "Organization must have at least one confirmed owner"); err != nil {
		return err
	}
	// Guarded like remove: by the status and role the checks above saw, with
	// the last-Owner count in the same transaction.
	memberWriteHook("revoke", m.ID)
	if err := h.keepingOwner(ctx, m.OrgID, "Organization must have at least one confirmed owner", func(tx *store.Store) error {
		return guarded(tx.RevokeMembership(ctx, m.ID, m.OrgID, m.Status, m.Type))
	}); err != nil {
		return err
	}
	h.logEvent(r, app.Event{Type: evOrgUserRevoked, OrgUserID: m.ID})
	h.touch(ctx, m.UserID)
	h.notifyOrgKeys(r, m.UserID)
	return nil
}

func (h *handler) revoke(w http.ResponseWriter, r *http.Request) error {
	if err := h.revokeOne(r, r.PathValue("memberId")); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func (h *handler) bulkRevoke(w http.ResponseWriter, r *http.Request) error {
	ids, err := h.decodeIDs(w, r)
	if err != nil {
		return err
	}
	return bulk(w, "OrganizationUserBulkResponseModel", ids, func(id string) error { return h.revokeOne(r, id) })
}

// revokeSelf is what the clients call when a member declines to move their
// personal items into the organization as the data ownership policy (type 5)
// demands. Like upstream it works only while that policy is enabled for the
// caller's organization and applies to them (Owners and Admins are exempt,
// so the last owner can never lock the organization this way). The caller's
// own membership is the only one it can touch: there is no id in the request.
func (h *handler) revokeSelf(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	oc := org(r)
	m := oc.M
	p, err := h.orgPolicy(ctx, oc.OrgID, int(app.PolicyPersonalOwnership))
	if err != nil {
		return httpx.Internal(err)
	}
	if !confirmed(m) || !p.Enabled || (adminExempt(p.Type) && rank(m.Type) >= rank(model.MembershipAdmin)) {
		return httpx.BadRequest("User is not eligible for self-revocation. The organization data ownership policy must be enabled and the user must be a confirmed member.")
	}
	revoked, err := h.d.Store.RevokeMembership(ctx, m.ID, m.OrgID, m.Status, m.Type)
	if err != nil {
		return httpx.Internal(err)
	}
	if !revoked {
		return httpx.BadRequest("User is already revoked")
	}
	h.logEvent(r, app.Event{Type: evOrgUserSelfRevoked, OrgUserID: m.ID})
	h.touch(ctx, m.UserID)
	h.notifyOrgKeys(r, m.UserID)
	return httpx.NoContent(w)
}

func (h *handler) restoreOne(r *http.Request, id string) error {
	ctx := r.Context()
	m, err := h.member(r, id)
	if err != nil {
		return err
	}
	if m.Status != model.MembershipRevoked {
		return httpx.BadRequest("User is already active")
	}
	if err := notSelf(r, m, "You cannot restore yourself"); err != nil {
		return err
	}
	if err := h.canManageRole(org(r).M, m.Type); err != nil {
		return err
	}
	st, err := h.d.Store.RestoredStatus(ctx, m.ID, m.OrgID)
	if err != nil {
		return httpx.Internal(err)
	}
	m.Status = st
	if err := h.checkUserAllowed(ctx, h.d.Store, m, "restore"); err != nil {
		return err
	}
	memberWriteHook("restore", m.ID)
	if err := guarded(h.d.Store.RestoreMembership(ctx, m.ID, m.OrgID, m.Type, st)); err != nil {
		return err
	}
	h.logEvent(r, app.Event{Type: evOrgUserRestored, OrgUserID: m.ID})
	h.touch(ctx, m.UserID)
	h.notifyOrgKeys(r, m.UserID)
	return nil
}

func (h *handler) restore(w http.ResponseWriter, r *http.Request) error {
	if err := h.restoreOne(r, r.PathValue("memberId")); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func (h *handler) bulkRestore(w http.ResponseWriter, r *http.Request) error {
	ids, err := h.decodeIDs(w, r)
	if err != nil {
		return err
	}
	return bulk(w, "OrganizationUserBulkResponseModel", ids, func(id string) error { return h.restoreOne(r, id) })
}
