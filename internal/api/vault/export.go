package vault

import (
	"net/http"

	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

var errNoOrgExport = httpx.NotFound("Resource not found.")

// GET /api/organizations/{orgId}/export: the organization export of the web
// vault (upstream OrganizationExportController).
//
//   - Owners, Admins and Custom members with "access import/export" (custom
//     roles enabled) export the whole organization: every shared collection
//     and every item except those only in members' My Items collections.
//   - Any other confirmed member exports only the collections they manage,
//     and the items in them. Deliberately stricter than upstream: a managed
//     collection assigned with "hide passwords" is left out, so an export can
//     never reveal passwords the member cannot see in the vault. Only the
//     exported collections' ids are listed on an item.
//
// Non-members and revoked or unconfirmed members get 404.
func (h *handler) orgExport(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	orgID := r.PathValue("orgId")
	if !crypto.IsUUID(orgID) {
		return errNoOrgExport
	}
	ua, err := h.userAccess(ctx, auth.User(ctx).ID)
	if err != nil {
		return err
	}
	ma := ua.Members[orgID]
	if ma == nil || !store.Confirmed(ma.Member) || ma.Member.OrgID != orgID {
		return errNoOrgExport
	}
	s := h.d.Store
	cols, err := s.ListOrgCollections(ctx, orgID)
	if err != nil {
		return httpx.Internal(err)
	}
	whole := store.IsAdminType(ma.Member.Type) || ma.CustomPerm(ma.Member.AccessImportExport)
	exported := map[string]bool{}
	outCols := []any{}
	for _, c := range cols {
		if c.DefaultUserID != nil || c.OrgID != orgID {
			continue
		}
		if !whole {
			f := ma.DetailsAccess(c)
			if _, assigned := ma.Assigned(c.ID); (!assigned && !ma.OrgWide()) || !f.Manage || f.HidePasswords {
				continue
			}
		}
		exported[c.ID] = true
		outCols = append(outCols, map[string]any{
			"id": c.ID, "organizationId": c.OrgID, "name": c.Name, "externalId": c.ExternalID,
			"type": 0, "defaultUserCollectionEmail": nil, "object": "collection",
		})
	}
	ciphers, err := s.ListOrgCiphers(ctx, orgID)
	if err != nil {
		return httpx.Internal(err)
	}
	links, err := s.CipherCollectionsOfOrgs(ctx, []string{orgID})
	if err != nil {
		return httpx.Internal(err)
	}
	// Exported collection ids per item, and whether it is in any collection.
	ids := map[string][]string{}
	linked := map[string]bool{}
	for _, l := range links {
		linked[l.CipherID] = true
		if exported[l.CollectionID] {
			ids[l.CipherID] = append(ids[l.CipherID], l.CollectionID)
		}
	}
	atts, err := s.ListAttachmentsForUserAndOrgs(ctx, "", []string{orgID})
	if err != nil {
		return httpx.Internal(err)
	}
	attsBy := map[string][]*model.Attachment{}
	for _, a := range atts {
		attsBy[a.CipherID] = append(attsBy[a.CipherID], a)
	}
	outCiphers := []any{}
	for _, c := range ciphers {
		// Items that are only in My Items collections are the members' own;
		// a member exports only what is in a collection they export.
		if len(ids[c.ID]) == 0 && (!whole || linked[c.ID]) {
			continue
		}
		cid := ids[c.ID]
		if cid == nil {
			cid = []string{}
		}
		outCiphers = append(outCiphers, cipherJSON(c, cipherView{Attachments: attsBy[c.ID], CollectionIDs: cid,
			OrgView: true, BaseURL: h.baseURL(), ObjectName: "cipherMiniDetails"}))
	}
	return httpx.JSON(w, map[string]any{"object": "organizationExport", "collections": outCols, "ciphers": outCiphers})
}
