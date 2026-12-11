package orgs

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

var errGroupsDisabled = httpx.BadRequest("Group support is disabled")

func (h *handler) loadGroup(r *http.Request) (*model.Group, error) {
	if !h.cfg.groups {
		return nil, errGroupsDisabled
	}
	id := r.PathValue("groupId")
	if !crypto.IsUUID(id) {
		return nil, httpx.NotFound("Group not found.")
	}
	g, err := h.d.Store.GetGroup(r.Context(), id, org(r).OrgID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, httpx.NotFound("Group not found.")
		}
		return nil, httpx.Internal(err)
	}
	return g, nil
}

func (h *handler) groupDetailsJSON(ctx context.Context, g *model.Group) (map[string]any, error) {
	as, err := h.d.Store.ListGroupCollectionAccess(ctx, g.ID)
	if err != nil {
		return nil, err
	}
	cols := []any{}
	for _, a := range as {
		cols = append(cols, memberCollectionJSON(access{a.ReadOnly, a.HidePasswords, a.Manage}, a.CollectionID))
	}
	j := groupJSON(g)
	j["collections"], j["object"] = cols, "groupDetails"
	return j, nil
}

func (h *handler) listGroupsImpl(w http.ResponseWriter, r *http.Request, details bool) error {
	ctx := r.Context()
	m := org(r).M
	full := fullAccess(m)
	if !full && rank(m.Type) >= rank(model.MembershipManager) && h.cfg.groups {
		inFull, err := h.d.Store.MemberInFullAccessGroup(ctx, m.ID)
		if err != nil {
			return httpx.Internal(err)
		}
		full = inFull
	}
	var allowed bool
	if details {
		// Upstream: Manage users or Manage groups; access to all collections
		// does not show who is in which group.
		allowed = h.adminOr(m, permManageUsers) || h.adminOr(m, permManageGroups)
	} else {
		allowed = full || h.hasPerm(m, permAccessReports) || h.hasPerm(m, permManageResetPassword) ||
			h.mayAssignCollectionAccess(ctx, m)
	}
	if !allowed {
		if details {
			return errForbidden
		}
		return httpx.NotFound("")
	}
	out := []any{}
	if h.cfg.groups {
		gs, err := h.d.Store.ListOrgGroups(ctx, m.OrgID)
		if err != nil {
			return httpx.Internal(err)
		}
		for _, g := range gs {
			if details {
				j, err := h.groupDetailsJSON(ctx, g)
				if err != nil {
					return httpx.Internal(err)
				}
				out = append(out, j)
			} else {
				out = append(out, groupJSON(g))
			}
		}
	}
	return httpx.JSON(w, list(out))
}

func (h *handler) listGroups(w http.ResponseWriter, r *http.Request) error {
	return h.listGroupsImpl(w, r, false)
}

func (h *handler) listGroupDetails(w http.ResponseWriter, r *http.Request) error {
	return h.listGroupsImpl(w, r, true)
}

type groupReq struct {
	Name        string                 `json:"name"`
	AccessAll   *bool                  `json:"accessAll"`
	ExternalID  *string                `json:"externalId"`
	Collections []collectionAssignment `json:"collections"`
	Users       []string               `json:"users"`
}

// validateGroupReq checks names and that every collection and member belongs
// to the organization. Callers below Admin (Custom members with Manage
// groups) may only change a group's access to collections they manage
// themselves, may not touch a group with access to all collections, and may
// not add themselves: each would hand them access they don't have
// (upstream does not check this).
func (h *handler) validateGroupReq(ctx context.Context, r *http.Request, cur *model.Group, req *groupReq) error {
	m := org(r).M
	if strings.TrimSpace(req.Name) == "" || len([]rune(req.Name)) > 100 {
		return httpx.BadRequest("The Name field is required and must be at most 100 characters.")
	}
	if len(req.Collections) > maxBulkIDs || len(req.Users) > maxBulkIDs {
		return httpx.BadRequest("Too many collections or users.")
	}
	for _, c := range req.Collections {
		if err := c.check(); err != nil {
			return err
		}
		if !crypto.IsUUID(c.ID) {
			return httpx.BadRequest("Invalid collection")
		}
		col, err := h.d.Store.GetCollection(ctx, c.ID, m.OrgID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return httpx.BadRequest("Invalid collection")
			}
			return httpx.Internal(err)
		}
		if col.DefaultUserID != nil {
			return httpx.BadRequest("You cannot modify group access for collections with the type as DefaultUserCollection.")
		}
	}
	for _, id := range req.Users {
		if !crypto.IsUUID(id) {
			return httpx.BadRequest("Invalid member")
		}
		if _, err := h.d.Store.GetMembership(ctx, id, m.OrgID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return httpx.BadRequest("Invalid member")
			}
			return httpx.Internal(err)
		}
	}
	if atLeast(m, model.MembershipAdmin) {
		return nil
	}
	req.AccessAll, req.ExternalID = nil, nil
	if cur != nil && cur.AccessAll {
		return httpx.BadRequest("Only Owners and Admins can change a group with access to all collections")
	}
	var curMembers []string
	old := map[string]access{}
	if cur != nil {
		var err error
		if curMembers, err = h.d.Store.ListGroupMemberIDs(ctx, cur.ID); err != nil {
			return httpx.Internal(err)
		}
		as, err := h.d.Store.ListGroupCollectionAccess(ctx, cur.ID)
		if err != nil {
			return httpx.Internal(err)
		}
		for _, a := range as {
			old[a.CollectionID] = access{a.ReadOnly, a.HidePasswords, a.Manage}
		}
	}
	if slices.Contains(req.Users, m.ID) && !slices.Contains(curMembers, m.ID) {
		return httpx.BadRequest("You cannot add yourself to a group")
	}
	changed := map[string]bool{}
	// New members get every collection of the group: all must be managed by
	// the caller.
	addsMembers := false
	for _, id := range req.Users {
		if !slices.Contains(curMembers, id) {
			addsMembers = true
		}
	}
	for _, c := range req.Collections {
		if addsMembers {
			changed[c.ID] = true
		}
		if o, ok := old[c.ID]; !ok || o != (access{c.ReadOnly, c.HidePasswords, c.Manage}) {
			changed[c.ID] = true
		}
		delete(old, c.ID)
	}
	for id := range old {
		changed[id] = true
	}
	for id := range changed {
		ok, err := h.memberMay(ctx, colEdit, m, id)
		if err != nil {
			return httpx.Internal(err)
		}
		if !ok {
			return httpx.BadRequest("You can't give access to a collection you don't manage")
		}
	}
	return nil
}

// saveGroup writes the group's collections and members (replacing them).
func (h *handler) saveGroup(r *http.Request, g *model.Group, req *groupReq, create bool) error {
	ctx := r.Context()
	oldMembers := []string{}
	if !create {
		var err error
		if oldMembers, err = h.d.Store.ListGroupMemberIDs(ctx, g.ID); err != nil {
			return httpx.Internal(err)
		}
	}
	err := h.tx(ctx, func(tx *store.Store) error {
		if create {
			if err := tx.CreateGroup(ctx, g); err != nil {
				return err
			}
		} else if err := tx.UpdateGroup(ctx, g); err != nil {
			return err
		}
		if err := tx.DeleteGroupCollections(ctx, g.ID); err != nil {
			return err
		}
		for _, c := range req.Collections {
			if err := tx.UpsertCollectionGroup(ctx, &model.CollectionGroup{CollectionID: c.ID, GroupID: g.ID,
				ReadOnly: c.ReadOnly, HidePasswords: c.HidePasswords, Manage: c.Manage}); err != nil {
				return err
			}
		}
		if err := tx.DeleteGroupMembers(ctx, g.ID); err != nil {
			return err
		}
		for _, id := range req.Users {
			if err := tx.AddGroupMember(ctx, g.ID, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return httpx.Internal(err)
	}
	h.touchGroupMembers(ctx, g.OrgID, append(oldMembers, req.Users...))
	for _, id := range req.Users {
		if !slices.Contains(oldMembers, id) {
			h.logEvent(r, app.Event{Type: evOrgUserUpdatedGroups, OrgUserID: id})
		}
	}
	for _, id := range oldMembers {
		if !slices.Contains(req.Users, id) {
			h.logEvent(r, app.Event{Type: evOrgUserUpdatedGroups, OrgUserID: id})
		}
	}
	return nil
}

func (h *handler) touchGroupMembers(ctx context.Context, orgID string, memberIDs []string) {
	var uids []string
	for _, id := range memberIDs {
		if m, err := h.d.Store.GetMembership(ctx, id, orgID); err == nil {
			uids = append(uids, m.UserID)
		}
	}
	h.touch(ctx, uids...)
}

func (h *handler) createGroup(w http.ResponseWriter, r *http.Request) error {
	if !h.cfg.groups {
		return errGroupsDisabled
	}
	var req groupReq
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if err := h.validateGroupReq(r.Context(), r, nil, &req); err != nil {
		return err
	}
	ext, err := cleanExternalID(req.ExternalID)
	if err != nil {
		return err
	}
	now := h.d.Now()
	g := &model.Group{ID: crypto.NewUUID(), OrgID: org(r).OrgID, Name: strings.TrimSpace(req.Name),
		AccessAll: req.AccessAll != nil && *req.AccessAll, ExternalID: ext, CreationDate: now, RevisionDate: now}
	if err := h.saveGroup(r, g, &req, true); err != nil {
		return err
	}
	h.logEvent(r, app.Event{Type: evGroupCreated, GroupID: g.ID})
	return httpx.JSON(w, groupJSON(g))
}

func (h *handler) updateGroup(w http.ResponseWriter, r *http.Request) error {
	g, err := h.loadGroup(r)
	if err != nil {
		return err
	}
	var req groupReq
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if err := h.validateGroupReq(r.Context(), r, g, &req); err != nil {
		return err
	}
	g.Name, g.RevisionDate = strings.TrimSpace(req.Name), h.d.Now()
	if req.AccessAll != nil {
		g.AccessAll = *req.AccessAll
	}
	// The external id is only set by the directory import, like upstream.
	if err := h.saveGroup(r, g, &req, false); err != nil {
		return err
	}
	h.logEvent(r, app.Event{Type: evGroupUpdated, GroupID: g.ID})
	return httpx.JSON(w, groupJSON(g))
}

func (h *handler) getGroup(w http.ResponseWriter, r *http.Request) error {
	g, err := h.loadGroup(r)
	if err != nil {
		return err
	}
	return httpx.JSON(w, groupJSON(g))
}

func (h *handler) getGroupDetails(w http.ResponseWriter, r *http.Request) error {
	g, err := h.loadGroup(r)
	if err != nil {
		return err
	}
	j, err := h.groupDetailsJSON(r.Context(), g)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, j)
}

func (h *handler) getGroupUsers(w http.ResponseWriter, r *http.Request) error {
	g, err := h.loadGroup(r)
	if err != nil {
		return err
	}
	ids, err := h.d.Store.ListGroupMemberIDs(r.Context(), g.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	if ids == nil {
		ids = []string{}
	}
	return httpx.JSON(w, ids)
}

func (h *handler) deleteGroupOne(r *http.Request, g *model.Group) error {
	ctx := r.Context()
	if g.AccessAll && !atLeast(org(r).M, model.MembershipAdmin) {
		return httpx.BadRequest("Only Owners and Admins can delete a group with access to all collections")
	}
	members, err := h.d.Store.ListGroupMemberIDs(ctx, g.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	if err := h.d.Store.DeleteGroup(ctx, g.ID, g.OrgID); err != nil {
		return httpx.Internal(err)
	}
	h.logEvent(r, app.Event{Type: evGroupDeleted, GroupID: g.ID})
	h.touchGroupMembers(ctx, g.OrgID, members)
	return nil
}

func (h *handler) deleteGroup(w http.ResponseWriter, r *http.Request) error {
	g, err := h.loadGroup(r)
	if err != nil {
		return err
	}
	if err := h.deleteGroupOne(r, g); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func (h *handler) bulkDeleteGroups(w http.ResponseWriter, r *http.Request) error {
	if !h.cfg.groups {
		return errGroupsDisabled
	}
	ids, err := h.decodeIDs(w, r)
	if err != nil {
		return err
	}
	var gs []*model.Group
	for _, id := range ids {
		if !crypto.IsUUID(id) {
			return httpx.NotFound("Group not found.")
		}
		g, err := h.d.Store.GetGroup(r.Context(), id, org(r).OrgID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return httpx.NotFound("Group not found.")
			}
			return httpx.Internal(err)
		}
		gs = append(gs, g)
	}
	for _, g := range gs {
		if err := h.deleteGroupOne(r, g); err != nil {
			return err
		}
	}
	return httpx.NoContent(w)
}
