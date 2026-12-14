package vault

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

const (
	maxImportCiphers     = 50_000
	maxImportFolders     = 10_000
	maxImportCollections = 10_000
)

type relation struct {
	Key   int `json:"key"`
	Value int `json:"value"`
}

type importFolder struct {
	Name string  `json:"name"`
	ID   *string `json:"id"`
}

type importCollection struct {
	Name       string  `json:"name"`
	ID         *string `json:"id"`
	ExternalID *string `json:"externalId"`
}

// validateImport checks every cipher first: like upstream, one invalid
// item rejects the whole import, with all problems listed.
func validateImport(ciphers []cipherRequest) error {
	errs := map[string][]string{}
	for i := range ciphers {
		ciphers[i].normalize()
		if v := ciphers[i].validate(); v != nil {
			errs[fmt.Sprintf("Ciphers[%d].%s", i, v.Field)] = []string{v.Message}
		}
	}
	if len(errs) == 0 {
		return nil
	}
	return &httpx.Error{Status: http.StatusBadRequest, Message: "The model state is invalid.", Body: map[string]any{
		"message": "The model state is invalid.", "validationErrors": errs,
		"errorModel": map[string]any{"message": "The model state is invalid.", "object": "error"}, "object": "error",
	}}
}

// importFolders creates the folders of an import the user does not have
// yet and returns the folder id of each cipher index.
func (h *handler) importFolders(ctx context.Context, tx *store.Store, userID string, folders []importFolder, rels []relation) (map[int]string, error) {
	existing, err := tx.ListFolders(ctx, userID)
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, f := range existing {
		have[f.ID] = true
	}
	ids := make([]string, len(folders))
	now := h.d.Now()
	var created []*model.Folder
	for i, f := range folders {
		if f.ID != nil && have[*f.ID] {
			ids[i] = *f.ID
			continue
		}
		if err := validFolderName(f.Name); err != nil {
			return nil, err
		}
		nf := &model.Folder{ID: crypto.NewUUID(), CreatedAt: now, UpdatedAt: now, UserID: userID, Name: f.Name}
		created = append(created, nf)
		ids[i] = nf.ID
	}
	if err := tx.CreateFolders(ctx, created); err != nil {
		return nil, err
	}
	out := map[int]string{}
	for _, r := range rels {
		if r.Value >= 0 && r.Value < len(ids) {
			out[r.Key] = ids[r.Value]
		}
	}
	return out, nil
}

// POST /api/ciphers/import: personal import; every item lands in the
// personal vault, an organizationId in the file is ignored like upstream.
func (h *handler) importPersonal(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Ciphers             []cipherRequest `json:"ciphers"`
		Folders             []importFolder  `json:"folders"`
		FolderRelationships []relation      `json:"folderRelationships"`
	}
	if err := httpx.DecodeJSON(w, r, h.maxImportBody, &req); err != nil {
		return err
	}
	if len(req.Ciphers) > maxImportCiphers || len(req.Folders) > maxImportFolders {
		return httpx.BadRequest("You cannot import this much data at once.")
	}
	ctx := r.Context()
	u := auth.User(ctx)
	if err := h.personalOwnershipBlocked(ctx, u.ID); err != nil {
		return err
	}
	if err := validateImport(req.Ciphers); err != nil {
		return err
	}
	var ua *userAccess
	err := h.accessTx(ctx, u.ID, &ua, func(tx *store.Store) error {
		if err := requireStamp(ctx, tx, u); err != nil {
			return err
		}
		folders, err := h.importFolders(ctx, tx, u.ID, req.Folders, req.FolderRelationships)
		if err != nil {
			return err
		}
		// The stamp was checked above and the folders are the user's
		// (importFolders), both in this transaction: each cipher does not
		// read them again, and all are written in multi-row statements.
		ws := make([]cipherWrite, 0, len(req.Ciphers))
		for i := range req.Ciphers {
			cr := &req.Ciphers[i]
			cr.OrganizationID, cr.FolderID, cr.LastKnownRevisionDate = nil, nil, nil
			if f, ok := folders[i]; ok {
				cr.FolderID = &f
			}
			c := newCipher(h.d.Now(), cr.Type)
			if _, err := h.prepareCipher(ctx, tx, ua, u, c, cr, saveOpts{isNew: true, stampChecked: true, foldersChecked: true}); err != nil {
				return err
			}
			ws = append(ws, cipherWrite{c: c, req: cr})
		}
		if err := h.writeCiphers(ctx, tx, u.ID, ws, true); err != nil {
			return err
		}
		return tx.TouchUser(ctx, u.ID, h.d.Now())
	})
	if err != nil {
		return txError(err)
	}
	h.notifyUser(r, app.SyncVault, u.ID)
	return httpx.NoContent(w)
}

// POST /api/ciphers/import-organization?organizationId=: import into an
// organization. New collections need the right to create collections,
// existing ones the right to write to (or manage) them, and every item must
// land in a collection unless the member may edit any collection or has
// the import/export permission.
//
// It writes collection rows itself (with its own SQL on the fixed schema)
// so the import stays one transaction.
func (h *handler) importOrganization(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Ciphers                 []cipherRequest    `json:"ciphers"`
		Collections             []importCollection `json:"collections"`
		CollectionRelationships []relation         `json:"collectionRelationships"`
		Folders                 []importFolder     `json:"folders"`
		FolderRelationships     []relation         `json:"folderRelationships"`
	}
	if err := httpx.DecodeJSON(w, r, h.maxImportBody, &req); err != nil {
		return err
	}
	if len(req.Ciphers) > maxImportCiphers || len(req.Folders) > maxImportFolders || len(req.Collections) > maxImportCollections {
		return httpx.BadRequest("You cannot import this much data at once.")
	}
	ctx := r.Context()
	u := auth.User(ctx)
	orgID := r.URL.Query().Get("organizationId")
	ua, err := h.userAccess(ctx, u.ID)
	if err != nil {
		return err
	}
	m := ua.Members[orgID]
	if m == nil {
		return httpx.NotFound("Organization not found")
	}
	if err := validateImport(req.Ciphers); err != nil {
		return err
	}
	seen := map[relation]bool{}
	assigned := make([][]int, len(req.Ciphers))
	for _, rel := range req.CollectionRelationships {
		if rel.Key < 0 || rel.Key >= len(req.Ciphers) || rel.Value < 0 || rel.Value >= len(req.Collections) {
			return &httpx.Error{Status: http.StatusBadRequest, Message: "Invalid collection relationship", Compact: true}
		}
		if !seen[rel] {
			seen[rel] = true
			assigned[rel.Key] = append(assigned[rel.Key], rel.Value)
		}
	}
	// The member's rights come from the shared access rules (store.MemberAccess),
	// the same the orgs module applies to its collection routes.
	importExport := m.CustomPerm(m.Member.AccessImportExport)
	elevated := isAdminType(m.Member.Type) || canEditAny(m)
	var members []string
	err = h.accessTx(ctx, u.ID, &ua, func(tx *store.Store) error {
		// The check above answers early; this one, on the membership as
		// committed under the writer lock, decides.
		if m = ua.Members[orgID]; m == nil {
			return httpx.NotFound("Organization not found")
		}
		importExport = m.CustomPerm(m.Member.AccessImportExport)
		elevated = isAdminType(m.Member.Type) || canEditAny(m)
		existing, err := tx.ListOrgCollections(ctx, orgID)
		if err != nil {
			return err
		}
		byID := map[string]*model.Collection{}
		for _, c := range existing {
			byID[c.ID] = c
		}
		colIDs := make([]string, len(req.Collections))
		for i, ic := range req.Collections {
			if ic.ID != nil {
				if col := byID[*ic.ID]; col != nil {
					// Not even an elevated caller imports into another member's My Items.
					if !ua.collectionAssignable(orgID, col) {
						return &httpx.Error{Status: http.StatusBadRequest, Message: "The current user isn't allowed to manage this collection", Compact: true}
					}
					if !elevated {
						ok := ua.collectionWritable(orgID, col)
						if m.Member.Type != model.MembershipManager {
							ok = ua.collectionManageable(orgID, col) || (col.DefaultUserID != nil && ok)
						}
						if !ok {
							return &httpx.Error{Status: http.StatusBadRequest, Message: "The current user isn't allowed to manage this collection", Compact: true}
						}
					}
					colIDs[i] = col.ID
					continue
				}
			}
			if !elevated && !m.CanCreateCollections() {
				return &httpx.Error{Status: http.StatusBadRequest, Message: "The current user isn't allowed to create new collections", Compact: true}
			}
			// The same limits as the orgs collection routes: an encrypted
			// name, and a trimmed external id (nil when empty).
			if !accounts.ValidEncString(ic.Name, store.MaxCollectionNameLen) {
				return httpx.BadRequest("Invalid collection name.")
			}
			ext := store.NormalizeExternalID(ic.ExternalID)
			if ext != nil && len(*ext) > store.MaxExternalIDLen {
				return httpx.BadRequest("Invalid collection external id.")
			}
			nc := &model.Collection{ID: crypto.NewUUID(), OrgID: orgID, Name: ic.Name, ExternalID: ext}
			if err := tx.CreateCollection(ctx, nc); err != nil {
				return err
			}
			// Like upstream, a Custom member gets the manage option on the
			// collections they create, so they keep reaching them; other
			// creators reach them by role or access_all.
			if m.Member.Type == model.MembershipCustom {
				if err := tx.UpsertCollectionUser(ctx, &model.CollectionUser{UserID: u.ID, CollectionID: nc.ID, Manage: true}); err != nil {
					return err
				}
			}
			colIDs[i] = nc.ID
		}
		folders, err := h.importFolders(ctx, tx, u.ID, req.Folders, req.FolderRelationships)
		if err != nil {
			return err
		}
		ws := make([]cipherWrite, 0, len(req.Ciphers))
		var links []store.CipherCollection
		for i := range req.Ciphers {
			cr := &req.Ciphers[i]
			org := orgID
			cr.OrganizationID, cr.FolderID, cr.LastKnownRevisionDate = &org, nil, nil
			if f, ok := folders[i]; ok {
				cr.FolderID = &f
			}
			var shared []string
			for _, idx := range assigned[i] {
				shared = append(shared, colIDs[idx])
			}
			c := newCipher(h.d.Now(), cr.Type)
			if _, err := h.prepareCipher(ctx, tx, ua, u, c, cr,
				saveOpts{isNew: true, sharedTo: shared, importExport: importExport, foldersChecked: true}); err != nil {
				return err
			}
			ws = append(ws, cipherWrite{c: c, req: cr})
			for _, id := range shared {
				links = append(links, store.CipherCollection{CipherID: c.ID, CollectionID: id})
			}
		}
		if err := h.writeCiphers(ctx, tx, u.ID, ws, true); err != nil {
			return err
		}
		if err := tx.AddCiphersToCollections(ctx, links); err != nil {
			return err
		}
		if members, err = tx.OrgMemberUserIDs(ctx, orgID); err != nil {
			return err
		}
		return h.touch(ctx, tx, append(members, u.ID))
	})
	if err != nil {
		return txError(err)
	}
	for _, id := range members {
		h.d.Notifier.UserUpdate(ctx, app.SyncVault, id, h.d.Now(), deviceID(r))
	}
	return httpx.NoContent(w)
}

// ---- organization listings ----

// GET /api/ciphers/organization-details?organizationId=: every cipher of
// the organization for the admin console, to members who may list them.
func (h *handler) orgDetails(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	orgID := r.URL.Query().Get("organizationId")
	ua, err := h.userAccess(ctx, u.ID)
	if err != nil {
		return err
	}
	if m := ua.Members[orgID]; m == nil || !canListAll(m) {
		return httpx.NotFound("Resource not found.")
	}
	includeMember := strings.EqualFold(r.URL.Query().Get("includeMemberItems"), "true")
	s := h.d.Store
	ciphers, err := s.ListOrgCiphers(ctx, orgID)
	if err != nil {
		return httpx.Internal(err)
	}
	links, err := s.CipherCollectionsOfOrgs(ctx, []string{orgID})
	if err != nil {
		return httpx.Internal(err)
	}
	byCipher := map[string][]store.VaultCipherCollection{}
	for _, l := range links {
		byCipher[l.CipherID] = append(byCipher[l.CipherID], l)
	}
	atts, err := s.ListAttachmentsForUserAndOrgs(ctx, "", []string{orgID})
	if err != nil {
		return httpx.Internal(err)
	}
	attsBy := map[string][]*model.Attachment{}
	for _, a := range atts {
		attsBy[a.CipherID] = append(attsBy[a.CipherID], a)
	}
	out := []any{}
	for _, c := range ciphers {
		ls := byCipher[c.ID]
		onlyMine := len(ls) > 0
		ids := []string{}
		for _, l := range ls {
			if l.DefaultUserID == nil {
				onlyMine = false
				ids = append(ids, l.CollectionID)
			} else if includeMember {
				ids = append(ids, l.CollectionID)
			}
		}
		if onlyMine && !includeMember {
			continue
		}
		out = append(out, cipherJSON(c, cipherView{Attachments: attsBy[c.ID], CollectionIDs: ids, OrgView: true, BaseURL: h.baseURL()}))
	}
	return httpx.JSON(w, listJSON(out))
}

// GET /api/ciphers/organization-details/assigned?organizationId=: the
// organization's ciphers in the member's own vault, plus (for members who
// may edit any collection) the ones in no collection.
func (h *handler) orgDetailsAssigned(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	orgID := r.URL.Query().Get("organizationId")
	ua, err := h.userAccess(ctx, u.ID)
	if err != nil {
		return err
	}
	m := ua.Members[orgID]
	if m == nil {
		return httpx.NotFound("Resource not found.")
	}
	all, err := h.vaultCiphers(ctx, u.ID, true)
	if err != nil {
		return httpx.Internal(err)
	}
	out := []any{}
	listed := map[string]bool{}
	for _, v := range all {
		cm, isMap := v.(map[string]any)
		if !isMap {
			continue
		}
		if org, ok := cm["organizationId"].(*string); ok && org != nil && *org == orgID {
			out = append(out, cm)
			id, _ := cm["id"].(string)
			listed[id] = true
		}
	}
	if canEditAny(m) {
		ciphers, err := h.d.Store.ListOrgCiphers(ctx, orgID)
		if err != nil {
			return httpx.Internal(err)
		}
		links, err := h.d.Store.CipherCollectionsOfOrgs(ctx, []string{orgID})
		if err != nil {
			return httpx.Internal(err)
		}
		inCol := map[string]bool{}
		for _, l := range links {
			inCol[l.CipherID] = true
		}
		for _, c := range ciphers {
			if inCol[c.ID] || listed[c.ID] {
				continue
			}
			resp, err := h.cipherResponse(ctx, h.d.Store, ua, c, nil, scopeAdmin)
			if err != nil {
				return err
			}
			out = append(out, resp)
		}
	}
	return httpx.JSON(w, listJSON(out))
}
