package orgs

import (
	"context"
	"errors"
	"net/http"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

type collectionReq struct {
	Name       *string                `json:"name"`
	ExternalID *string                `json:"externalId"`
	Groups     []collectionAssignment `json:"groups"`
	Users      []collectionAssignment `json:"users"`
}

func cleanExternalID(s *string) (*string, error) {
	v := store.NormalizeExternalID(s)
	if v != nil && len(*v) > store.MaxExternalIDLen {
		return nil, httpx.BadRequest("The ExternalId field is too long.")
	}
	return v, nil
}

// resolvedAccess are the validated assignments of a collection request.
type resolvedAccess struct {
	users  []model.CollectionUser // UserID set, CollectionID filled in later
	groups []model.CollectionGroup
}

// resolveAccess checks that every member and group belongs to the
// organization and maps membership ids to user ids. Members with access to
// all collections need no assignment and are skipped.
func (h *handler) resolveAccess(ctx context.Context, orgID string, users, groups []collectionAssignment) (*resolvedAccess, error) {
	if len(users) > maxBulkIDs || len(groups) > maxBulkIDs {
		return nil, httpx.BadRequest("Too many users or groups.")
	}
	ra := &resolvedAccess{}
	seen := map[string]bool{}
	for _, a := range append(append([]collectionAssignment{}, users...), groups...) {
		if err := a.check(); err != nil {
			return nil, err
		}
	}
	for _, u := range users {
		if !crypto.IsUUID(u.ID) {
			return nil, httpx.BadRequest("Invalid member")
		}
		m, err := h.d.Store.GetMembership(ctx, u.ID, orgID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return nil, httpx.BadRequest("Invalid member")
			}
			return nil, httpx.Internal(err)
		}
		if m.AccessAll || seen[m.UserID] {
			continue
		}
		seen[m.UserID] = true
		ra.users = append(ra.users, model.CollectionUser{UserID: m.UserID, ReadOnly: u.ReadOnly,
			HidePasswords: u.HidePasswords, Manage: u.Manage})
	}
	if len(groups) > 0 && h.cfg.groups {
		for _, g := range groups {
			if !crypto.IsUUID(g.ID) {
				return nil, httpx.BadRequest("Invalid group")
			}
			if _, err := h.d.Store.GetGroup(ctx, g.ID, orgID); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return nil, httpx.BadRequest("Invalid group")
				}
				return nil, httpx.Internal(err)
			}
			if seen["g:"+g.ID] {
				continue
			}
			seen["g:"+g.ID] = true
			ra.groups = append(ra.groups, model.CollectionGroup{GroupID: g.ID, ReadOnly: g.ReadOnly,
				HidePasswords: g.HidePasswords, Manage: g.Manage})
		}
	}
	return ra, nil
}

// saveAccess writes the assignments of collection colID; with replace the
// existing ones are removed first.
func saveAccess(ctx context.Context, tx *store.Store, colID string, ra *resolvedAccess, replace, groups bool) error {
	if replace {
		if err := tx.DeleteCollectionUsers(ctx, colID); err != nil {
			return err
		}
		if groups {
			if err := tx.DeleteCollectionGroups(ctx, colID); err != nil {
				return err
			}
		}
	}
	for _, u := range ra.users {
		u.CollectionID = colID
		if err := tx.UpsertCollectionUser(ctx, &u); err != nil {
			return err
		}
	}
	for _, g := range ra.groups {
		g.CollectionID = colID
		if err := tx.UpsertCollectionGroup(ctx, &g); err != nil {
			return err
		}
	}
	return nil
}

func (h *handler) touchCollection(ctx context.Context, orgID, colID string) {
	ids, err := h.d.Store.CollectionMemberUserIDs(ctx, orgID, colID)
	if err != nil {
		h.d.Log.Error("collection members", "err", err)
		return
	}
	h.touch(ctx, ids...)
}

// callerDetails returns the collection with the caller's own access.
func (h *handler) callerDetails(ctx context.Context, m *model.Membership, c *model.Collection) (map[string]any, error) {
	ma, err := h.loadMemberAccess(ctx, m)
	if err != nil {
		return nil, err
	}
	a := access(ma.DetailsAccess(c))
	return collectionDetailsJSON(c, a), nil
}

func (h *handler) loadCollection(r *http.Request) (*model.Collection, error) {
	c, err := h.d.Store.GetCollection(r.Context(), r.PathValue("colId"), org(r).OrgID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, httpx.NotFound("Collection not found.")
		}
		return nil, httpx.Internal(err)
	}
	return c, nil
}

func (h *handler) listCollections(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m := org(r).M
	cols, err := h.d.Store.ListOrgCollections(ctx, m.OrgID)
	if err != nil {
		return httpx.Internal(err)
	}
	all := fullAccess(m) || h.hasPerm(m, permEditAnyCollection) || h.hasPerm(m, permDeleteAnyCollection) ||
		h.hasPerm(m, permManageGroups) || h.hasPerm(m, permAccessImportExport)
	var ma *store.MemberAccess
	if !all {
		if ma, err = h.loadMemberAccess(ctx, m); err != nil {
			return httpx.Internal(err)
		}
	}
	out := []any{}
	for _, c := range cols {
		if c.DefaultUserID != nil {
			continue
		}
		if !all {
			if rank(m.Type) >= rank(model.MembershipManager) {
				if !managedByRole(m, ma, c.ID) {
					continue
				}
			} else if !ma.ExplicitManage(c.ID) {
				continue
			}
		}
		out = append(out, collectionJSON(c))
	}
	return httpx.JSON(w, list(out))
}

// accessDetails builds the users and groups arrays of a collection.
func (h *handler) accessDetails(ctx context.Context, orgID string) (users map[string][]any, groups map[string][]any, manageAll []any, err error) {
	users, groups = map[string][]any{}, map[string][]any{}
	ms, err := h.d.Store.ListOrgMemberships(ctx, orgID)
	if err != nil {
		return nil, nil, nil, err
	}
	all := map[string]bool{}
	for _, m := range ms {
		if fullAccess(m) && rank(m.Type) >= rank(model.MembershipManager) {
			all[m.ID] = true
			manageAll = append(manageAll, map[string]any{"id": m.ID, "readOnly": false, "hidePasswords": false, "manage": true})
		}
	}
	ua, err := h.d.Store.ListOrgCollectionMemberAccess(ctx, orgID)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, a := range ua {
		if all[a.ID] {
			continue
		}
		users[a.CollectionID] = append(users[a.CollectionID],
			map[string]any{"id": a.ID, "readOnly": a.ReadOnly, "hidePasswords": a.HidePasswords, "manage": a.Manage})
	}
	if h.cfg.groups {
		ga, err := h.d.Store.ListOrgCollectionGroupAccess(ctx, orgID)
		if err != nil {
			return nil, nil, nil, err
		}
		for _, a := range ga {
			groups[a.CollectionID] = append(groups[a.CollectionID],
				map[string]any{"id": a.ID, "readOnly": a.ReadOnly, "hidePasswords": a.HidePasswords, "manage": a.Manage})
		}
	}
	return users, groups, manageAll, nil
}

func (h *handler) listCollectionDetails(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m := org(r).M
	ma, err := h.loadMemberAccess(ctx, m)
	if err != nil {
		return httpx.Internal(err)
	}
	cols, err := h.d.Store.ListOrgCollections(ctx, m.OrgID)
	if err != nil {
		return httpx.Internal(err)
	}
	users, groups, manageAll, err := h.accessDetails(ctx, m.OrgID)
	if err != nil {
		return httpx.Internal(err)
	}
	orgWide := fullAccess(m) || ma.GroupFull
	readsAll := h.hasPerm(m, permEditAnyCollection) || h.hasPerm(m, permDeleteAnyCollection) ||
		h.hasPerm(m, permManageUsers) || h.hasPerm(m, permManageGroups)
	out := []any{}
	for _, c := range cols {
		if c.DefaultUserID != nil {
			continue
		}
		_, isAssigned := ma.Assigned(c.ID)
		assigned := orgWide || isAssigned
		var listed bool
		if rank(m.Type) < rank(model.MembershipManager) {
			listed = readsAll || ma.ExplicitManage(c.ID)
			if fullAccess(m) && !readsAll {
				// A User's access to all collections is no admin-console access.
				listed = ma.ExplicitManage(c.ID)
			}
		} else {
			listed = assigned || atLeast(m, model.MembershipAdmin)
		}
		if !listed {
			continue
		}
		a := access(ma.DetailsAccess(c))
		j := collectionDetailsJSON(c, a)
		us := append(append([]any{}, users[c.ID]...), manageAll...)
		gs := groups[c.ID]
		if gs == nil {
			gs = []any{}
		}
		j["assigned"], j["users"], j["groups"] = assigned, us, gs
		j["object"], j["unmanaged"] = "collectionAccessDetails", false
		out = append(out, j)
	}
	return httpx.JSON(w, list(out))
}

func (h *handler) createCollection(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m := org(r).M
	var req collectionReq
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	allowed := atLeast(m, model.MembershipAdmin) ||
		(m.Type == model.MembershipManager && m.AccessAll) || h.hasPerm(m, permCreateNewCollections)
	if !allowed {
		return httpx.Forbidden("You don't have permission to create collections")
	}
	if req.Name == nil || !accounts.ValidEncString(*req.Name, store.MaxCollectionNameLen) {
		return httpx.BadRequest("The Name field is required.")
	}
	ext, err := cleanExternalID(req.ExternalID)
	if err != nil {
		return err
	}
	ra, err := h.resolveAccess(ctx, m.OrgID, req.Users, req.Groups)
	if err != nil {
		return err
	}
	// A creator who would not manage the new collection by role gets the
	// manage option on it, as upstream's server does.
	if !fullAccess(m) {
		found := false
		for i := range ra.users {
			if ra.users[i].UserID == m.UserID {
				ra.users[i] = model.CollectionUser{UserID: m.UserID, Manage: true}
				found = true
			}
		}
		if !found {
			ra.users = append(ra.users, model.CollectionUser{UserID: m.UserID, Manage: true})
		}
	}
	c := &model.Collection{ID: crypto.NewUUID(), OrgID: m.OrgID, Name: *req.Name, ExternalID: ext}
	err = h.tx(ctx, func(tx *store.Store) error {
		if err := tx.CreateCollection(ctx, c); err != nil {
			return err
		}
		return saveAccess(ctx, tx, c.ID, ra, false, h.cfg.groups)
	})
	if err != nil {
		return httpx.Internal(err)
	}
	h.logEvent(r, app.Event{Type: evCollectionCreated, CollectionID: c.ID})
	h.touchCollection(ctx, m.OrgID, c.ID)
	j, err := h.callerDetails(ctx, m, c)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, j)
}

func (h *handler) bulkAccess(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m := org(r).M
	var req struct {
		CollectionIDs []string               `json:"collectionIds"`
		Groups        []collectionAssignment `json:"groups"`
		Users         []collectionAssignment `json:"users"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	notFound := httpx.NotFound("One or more collections not found.")
	if len(req.CollectionIDs) == 0 || len(req.CollectionIDs) > maxBulkIDs {
		return notFound
	}
	seen := map[string]bool{}
	var cols []*model.Collection
	for _, id := range req.CollectionIDs {
		if seen[id] || !crypto.IsUUID(id) {
			return notFound
		}
		seen[id] = true
		c, err := h.d.Store.GetCollection(ctx, id, m.OrgID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return notFound
			}
			return httpx.Internal(err)
		}
		ok, err := h.memberMay(ctx, colEdit, m, id)
		if err != nil {
			return httpx.Internal(err)
		}
		// Upstream also lets a Custom member with Manage users and Manage
		// groups use collections they don't manage, which hands them any
		// collection (themselves included); not here.
		if !ok {
			return notFound
		}
		if c.DefaultUserID != nil {
			return httpx.BadRequest("You cannot add access to collections with the type as DefaultUserCollection.")
		}
		cols = append(cols, c)
	}
	ra, err := h.resolveAccess(ctx, m.OrgID, req.Users, req.Groups)
	if err != nil {
		return err
	}
	err = h.tx(ctx, func(tx *store.Store) error {
		for _, c := range cols {
			if err := saveAccess(ctx, tx, c.ID, ra, false, h.cfg.groups); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return httpx.Internal(err)
	}
	for _, c := range cols {
		h.logEvent(r, app.Event{Type: evCollectionUpdated, CollectionID: c.ID})
		h.touchCollection(ctx, m.OrgID, c.ID)
	}
	return httpx.NoContent(w)
}

func (h *handler) updateCollection(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m := org(r).M
	var req collectionReq
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	c, err := h.loadCollection(r)
	if err != nil {
		return err
	}
	if c.DefaultUserID != nil {
		return httpx.BadRequest("You cannot edit a collection with the type as DefaultUserCollection.")
	}
	if req.Name != nil && *req.Name != "" {
		if !accounts.ValidEncString(*req.Name, store.MaxCollectionNameLen) {
			return httpx.BadRequest("The Name field is not a valid encrypted string.")
		}
		c.Name = *req.Name
	}
	if c.ExternalID, err = cleanExternalID(req.ExternalID); err != nil {
		return err
	}
	ra, err := h.resolveAccess(ctx, m.OrgID, req.Users, req.Groups)
	if err != nil {
		return err
	}
	h.touchCollection(ctx, m.OrgID, c.ID) // members losing access sync too
	err = h.tx(ctx, func(tx *store.Store) error {
		if err := tx.UpdateCollection(ctx, c); err != nil {
			return err
		}
		return saveAccess(ctx, tx, c.ID, ra, true, h.cfg.groups)
	})
	if err != nil {
		return httpx.Internal(err)
	}
	h.logEvent(r, app.Event{Type: evCollectionUpdated, CollectionID: c.ID})
	h.touchCollection(ctx, m.OrgID, c.ID)
	j, err := h.callerDetails(ctx, m, c)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, j)
}

func (h *handler) deleteCollectionByID(r *http.Request, c *model.Collection) error {
	ctx := r.Context()
	h.touchCollection(ctx, c.OrgID, c.ID)
	if err := h.d.Store.DeleteCollection(ctx, c.ID, c.OrgID); err != nil {
		return httpx.Internal(err)
	}
	h.logEvent(r, app.Event{Type: evCollectionDeleted, CollectionID: c.ID})
	return nil
}

func (h *handler) deleteCollection(w http.ResponseWriter, r *http.Request) error {
	c, err := h.loadCollection(r)
	if err != nil {
		return err
	}
	if c.DefaultUserID != nil {
		return httpx.BadRequest("You cannot delete a collection with the type as DefaultUserCollection.")
	}
	if err := h.deleteCollectionByID(r, c); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func (h *handler) bulkDeleteCollections(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m := org(r).M
	ids, err := h.decodeIDs(w, r)
	if err != nil {
		return err
	}
	// Check them all before deleting any.
	var cols []*model.Collection
	for _, id := range ids {
		if !crypto.IsUUID(id) {
			return httpx.BadRequest("Collection Id is malformed!")
		}
		ok, err := h.memberMay(ctx, colDelete, m, id)
		if err != nil {
			return httpx.Internal(err)
		}
		if !ok {
			return httpx.NotFound("Collection not found.")
		}
		c, err := h.d.Store.GetCollection(ctx, id, m.OrgID)
		if err != nil {
			return httpx.NotFound("Collection not found.")
		}
		if c.DefaultUserID != nil {
			return httpx.BadRequest("You cannot delete collections with the type as DefaultUserCollection.")
		}
		cols = append(cols, c)
	}
	for _, c := range cols {
		if err := h.deleteCollectionByID(r, c); err != nil {
			return err
		}
	}
	return httpx.NoContent(w)
}

func (h *handler) getCollection(w http.ResponseWriter, r *http.Request) error {
	c, err := h.loadCollection(r)
	if err != nil {
		return err
	}
	return httpx.JSON(w, collectionJSON(c))
}

func (h *handler) getCollectionDetails(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	m := org(r).M
	c, err := h.loadCollection(r)
	if err != nil {
		return err
	}
	ma, err := h.loadMemberAccess(ctx, m)
	if err != nil {
		return httpx.Internal(err)
	}
	users, groups, _, err := h.accessDetails(ctx, m.OrgID)
	if err != nil {
		return httpx.Internal(err)
	}
	a := access(ma.DetailsAccess(c))
	_, isAssigned := ma.Assigned(c.ID)
	j := collectionDetailsJSON(c, a)
	us, gs := users[c.ID], groups[c.ID]
	if us == nil {
		us = []any{}
	}
	if gs == nil {
		gs = []any{}
	}
	j["assigned"] = fullAccess(m) || ma.GroupFull || isAssigned
	j["users"], j["groups"], j["object"] = us, gs, "collectionAccessDetails"
	return httpx.JSON(w, j)
}

func (h *handler) getCollectionUsers(w http.ResponseWriter, r *http.Request) error {
	c, err := h.loadCollection(r)
	if err != nil {
		return err
	}
	as, err := h.d.Store.ListCollectionMemberAccess(r.Context(), c.OrgID, c.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	out := []any{}
	for _, a := range as {
		out = append(out, map[string]any{"id": a.ID, "readOnly": a.ReadOnly, "hidePasswords": a.HidePasswords, "manage": a.Manage})
	}
	return httpx.JSON(w, out)
}
