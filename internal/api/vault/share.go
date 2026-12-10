package vault

import (
	"context"
	"errors"
	"net/http"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Moving ciphers into organizations and between collections. The rule is
// the same everywhere: a cipher only enters an organization through
// collections the user may write to (or, on the admin routes, with "edit
// any collection"), and nobody but its owner puts items into a member's My
// Items collection.

type shareRequest struct {
	Cipher        cipherRequest `json:"cipher"`
	CollectionIDs []string      `json:"collectionIds"`
}

func uniq(ids []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// checkMyItemsAssignment: an item only in shared collections cannot be put
// (back) into a My Items collection, nor can an item of another member's My
// Items (upstream Collection::check_cipher_assignment).
func checkMyItemsAssignment(col *model.Collection, current []string, cipherMyItems []string) error {
	if col.DefaultUserID == nil {
		return nil
	}
	if len(current) > 0 && !containsStr(current, col.ID) {
		return httpx.BadRequest("The cipher(s) cannot be assigned to a default collection when only assigned to non-default collections.")
	}
	for _, id := range cipherMyItems {
		if id != col.ID {
			return httpx.BadRequest("The cipher(s) cannot be assigned to a default collection when in another member's default collection.")
		}
	}
	return nil
}

func defaultCols(cols []colAccess) (ids []string, owners []string) {
	for _, c := range cols {
		if c.Default {
			ids = append(ids, c.ID)
			owners = append(owners, c.DefaultOwner)
		}
	}
	return ids, owners
}

type shareResult struct {
	cipher   *model.Cipher
	sharedTo []string
	transfer bool
	users    []string
}

// shareInto saves a (new or existing) cipher into the organization of the
// request with the given collections (upstream share_cipher_by_uuid). It
// runs inside tx.
func (h *handler) shareInto(ctx context.Context, tx *store.Store, ua *userAccess, u *model.User, c *model.Cipher,
	isNew bool, req *shareRequest, sc scope) (*shareResult, error) {
	var before []string
	var cols []colAccess
	if !isNew {
		var err error
		if cols, err = cipherCols(ctx, tx, ua, c); err != nil {
			return nil, err
		}
		if !ua.access(c, cols, scopeUser).writable() {
			return nil, httpx.BadRequest("Cipher is not write accessible")
		}
		if before, err = affectedUsers(ctx, tx, c); err != nil {
			return nil, err
		}
	}
	data := &req.Cipher
	if c.OrgID != nil && (data.OrganizationID == nil || *c.OrgID != *data.OrganizationID) {
		return nil, httpx.BadRequest("Organization mismatch. Please resync the client before updating the cipher")
	}
	var sharedTo []string
	if data.OrganizationID != nil {
		org := *data.OrganizationID
		m := ua.Members[org]
		adminEditAny := sc == scopeAdmin && m != nil && canEditAny(m)
		if sc == scopeAdmin && !adminEditAny {
			return nil, httpx.BadRequest("Cipher is not write accessible")
		}
		var current, myItems []string
		if c.OrgID != nil {
			current = ua.visibleCollections(c, cols, scopeUser)
			myItems, _ = defaultCols(cols)
		}
		for _, id := range uniq(req.CollectionIDs) {
			col, err := tx.GetCollection(ctx, id, org)
			if errors.Is(err, store.ErrNotFound) {
				return nil, httpx.BadRequest("Invalid collection ID provided")
			}
			if err != nil {
				return nil, err
			}
			if !adminEditAny && !ua.collectionWritable(org, col) {
				return nil, httpx.BadRequest("No rights to modify the collection")
			}
			// "Edit any collection" does not reach into another member's My Items.
			if col.DefaultUserID != nil && *col.DefaultUserID != u.ID {
				return nil, httpx.BadRequest("You do not have permissions to edit this.")
			}
			if err := checkMyItemsAssignment(col, current, myItems); err != nil {
				return nil, err
			}
			sharedTo = append(sharedTo, col.ID)
		}
	}
	transfer, err := h.saveCipher(ctx, tx, ua, u, c, data, saveOpts{
		sharedTo: sharedTo, enforcePolicy: true, checkStale: true, isNew: isNew,
	})
	if err != nil {
		return nil, err
	}
	if transfer && !isNew {
		// The moved attachments now count against the organization's limit.
		atts, err := tx.ListAttachments(ctx, c.ID)
		if err != nil {
			return nil, err
		}
		var moved int64
		for _, a := range atts {
			moved += a.FileSize
		}
		if moved > 0 {
			if err := h.checkAttachmentSpace(ctx, tx, c, moved, moved); err != nil {
				return nil, err
			}
		}
	}
	for _, id := range sharedTo {
		if err := tx.AddCipherToCollection(ctx, c.ID, id); err != nil {
			return nil, err
		}
	}
	after, err := affectedUsers(ctx, tx, c)
	if err != nil {
		return nil, err
	}
	users := union(before, after)
	if err := h.touch(ctx, tx, users); err != nil {
		return nil, err
	}
	return &shareResult{cipher: c, sharedTo: sharedTo, transfer: transfer, users: users}, nil
}

func (h *handler) afterShare(r *http.Request, res *shareResult, ut app.UpdateType) {
	ev := evCipherUpdated
	switch {
	case ut == app.SyncCipherCreate && res.transfer:
		ev = evCipherCreated
	case ut == app.SyncCipherUpdate && res.transfer:
		ev = evCipherShared
	}
	h.event(r, ev, res.cipher)
	h.notifyCipher(r, ut, res.cipher, res.users, res.sharedTo)
}

// POST /api/ciphers/create and /api/ciphers/admin: a new cipher, possibly
// directly into organization collections (also used when cloning).
func (h *handler) createCipherShared(sc scope) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		var req shareRequest
		if err := h.decode(w, r, &req); err != nil {
			return err
		}
		req.Cipher.normalize()
		// Cloning sends the source's revision date; a new cipher has none.
		req.Cipher.LastKnownRevisionDate = nil
		ctx := r.Context()
		u := auth.User(ctx)
		if err := checkEncryptedFor(&req.Cipher, u, req.Cipher.OrganizationID != nil); err != nil {
			return err
		}
		if sc == scopeAdmin && req.Cipher.OrganizationID == nil {
			return httpx.BadRequest("Cipher is not owned by an organization")
		}
		ua, err := h.userAccess(ctx, u.ID)
		if err != nil {
			return err
		}
		c := newCipher(h.d.Now(), req.Cipher.Type)
		uid := u.ID
		c.UserID = &uid
		var res *shareResult
		err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
			var err error
			res, err = h.shareInto(ctx, tx, ua, u, c, true, &req, sc)
			return err
		})
		if err != nil {
			return txError(err)
		}
		h.afterShare(r, res, app.SyncCipherCreate)
		return h.respondCipher(w, r, ua, c, sc)
	}
}

// PUT /api/ciphers/{id}/share: move a personal cipher into an organization.
func (h *handler) shareCipher(w http.ResponseWriter, r *http.Request) error {
	var req shareRequest
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	req.Cipher.normalize()
	if req.Cipher.OrganizationID == nil {
		return httpx.BadRequest("Cipher OrganizationId is required.")
	}
	if len(req.CollectionIDs) == 0 {
		return httpx.BadRequest("You must select at least one collection.")
	}
	ctx := r.Context()
	u := auth.User(ctx)
	if err := checkEncryptedFor(&req.Cipher, u, true); err != nil {
		return err
	}
	ua, err := h.userAccess(ctx, u.ID)
	if err != nil {
		return err
	}
	var res *shareResult
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		c, err := tx.GetCipher(ctx, r.PathValue("id"))
		if err != nil || c.UserID == nil || *c.UserID != u.ID {
			return errNoCipher()
		}
		res, err = h.shareInto(ctx, tx, ua, u, c, false, &req, scopeUser)
		return err
	})
	if err != nil {
		return txError(err)
	}
	ut := app.SyncCipherCreate
	if req.Cipher.LastKnownRevisionDate != nil {
		ut = app.SyncCipherUpdate
	}
	h.afterShare(r, res, ut)
	return h.respondCipher(w, r, ua, res.cipher, scopeUser)
}

// cipherMini keeps the fields of upstream's cipherMini model.
func cipherMini(full map[string]any) map[string]any {
	keep := []string{"id", "organizationId", "type", "data", "name", "notes", "fields", "passwordHistory",
		"attachments", "organizationUseTotp", "revisionDate", "creationDate", "deletedDate", "reprompt", "key"}
	out := map[string]any{"object": "cipherMini"}
	for _, k := range keep {
		out[k] = full[k]
	}
	for _, k := range typeKeys {
		out[k] = full[k]
	}
	return out
}

// PUT /api/ciphers/share: move several personal ciphers into one
// organization; all or nothing.
func (h *handler) shareMany(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Ciphers       []cipherRequest `json:"ciphers"`
		CollectionIDs []string        `json:"collectionIds"`
	}
	if err := httpx.DecodeJSON(w, r, h.maxImportBody, &req); err != nil {
		return err
	}
	if len(req.Ciphers) == 0 {
		return httpx.BadRequest("You must select at least one cipher.")
	}
	for i := range req.Ciphers {
		req.Ciphers[i].normalize()
		if req.Ciphers[i].ID == nil || req.Ciphers[i].OrganizationID == nil {
			return httpx.BadRequest("All Ciphers must have an Id and OrganizationId.")
		}
		if *req.Ciphers[i].OrganizationID != *req.Ciphers[0].OrganizationID {
			return httpx.BadRequest("All ciphers must be for the same organization.")
		}
	}
	if len(req.CollectionIDs) == 0 {
		return httpx.BadRequest("You must select at least one collection.")
	}
	ctx := r.Context()
	u := auth.User(ctx)
	for i := range req.Ciphers {
		if v := req.Ciphers[i].validate(); v != nil {
			return v.httpError()
		}
		if err := checkEncryptedFor(&req.Ciphers[i], u, true); err != nil {
			return err
		}
	}
	ua, err := h.userAccess(ctx, u.ID)
	if err != nil {
		return err
	}
	var results []*shareResult
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		for i := range req.Ciphers {
			c, err := tx.GetCipher(ctx, *req.Ciphers[i].ID)
			if err != nil || c.UserID == nil || *c.UserID != u.ID {
				return httpx.BadRequest("Trying to share ciphers that you do not own.")
			}
			res, err := h.shareInto(ctx, tx, ua, u, c, false, &shareRequest{Cipher: req.Ciphers[i], CollectionIDs: req.CollectionIDs}, scopeUser)
			if err != nil {
				return err
			}
			results = append(results, res)
		}
		return nil
	})
	if err != nil {
		return txError(err)
	}
	ua, err = h.userAccess(ctx, u.ID)
	if err != nil {
		return err
	}
	out := []any{}
	for _, res := range results {
		h.event(r, evCipherShared, res.cipher)
		cols, err := cipherCols(ctx, h.d.Store, ua, res.cipher)
		if err != nil {
			return httpx.Internal(err)
		}
		// Withhold ciphers the user lost access to by sharing them.
		if !ua.access(res.cipher, cols, scopeUser).ok() {
			continue
		}
		full, err := h.cipherResponse(ctx, h.d.Store, ua, res.cipher, cols, scopeUser)
		if err != nil {
			return err
		}
		out = append(out, cipherMini(full))
	}
	h.notifyUser(r, app.SyncCiphers, u.ID)
	return httpx.JSON(w, listJSON(out))
}

type collectionsVariant int

const (
	collectionsV1 collectionsVariant = iota
	collectionsV2
	sharedFoldersV1
	sharedFoldersV2
)

// updateCollections sets the collections of an organization cipher
// (upstream update_collections_by_scope). On the personal routes the
// collections the user may not change are left as they are; on the admin
// route they are an error.
func (h *handler) updateCollections(sc scope, variant collectionsVariant) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		var req struct {
			CollectionIDs   []string `json:"collectionIds"`
			SharedFolderIDs []string `json:"sharedFolderIds"`
		}
		if err := h.decode(w, r, &req); err != nil {
			return err
		}
		ids := req.CollectionIDs
		if variant == sharedFoldersV1 || variant == sharedFoldersV2 || ids == nil {
			if req.SharedFolderIDs != nil {
				ids = req.SharedFolderIDs
			}
		}
		ctx := r.Context()
		u := auth.User(ctx)
		ua, err := h.userAccess(ctx, u.ID)
		if err != nil {
			return err
		}
		var c *model.Cipher
		var users, posted []string
		err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
			var cols []colAccess
			var acc cipherAccess
			var err error
			c, cols, acc, err = h.loadCipher(ctx, tx, ua, r.PathValue("id"), sc)
			if err != nil {
				return err
			}
			if !acc.collectionsEditable() {
				return httpx.BadRequest("Collection cannot be changed")
			}
			if c.OrgID == nil {
				return httpx.BadRequest("Cipher is not owned by an organization")
			}
			org := *c.OrgID
			// Another member's item that is only in their My Items may not
			// be shared, not even by an admin.
			if myItemsOnly(cols) {
				for _, col := range cols {
					if col.DefaultOwner != u.ID {
						return errNoCipher()
					}
				}
			}
			posted = uniq(ids)
			current := ua.writableCurrentCollections(c, cols, sc)
			m := ua.Members[org]
			adminEditAny := sc == scopeAdmin && m != nil && canEditAny(m)
			loaded := map[string]*model.Collection{}
			for _, id := range posted {
				col, err := tx.GetCollection(ctx, id, org)
				if errors.Is(err, store.ErrNotFound) {
					return httpx.BadRequest("Invalid collection ID provided")
				}
				if err != nil {
					return err
				}
				loaded[id] = col
			}
			visible := ua.visibleCollections(c, cols, scopeUser)
			myItems, _ := defaultCols(cols)
			type change struct {
				id  string
				add bool
			}
			var changes []change
			var diff []string
			for _, id := range posted {
				if !containsStr(current, id) {
					diff = append(diff, id)
				}
			}
			for _, id := range current {
				if !containsStr(posted, id) {
					diff = append(diff, id)
				}
			}
			for _, id := range diff {
				col := loaded[id]
				if col == nil {
					if col, err = tx.GetCollection(ctx, id, org); err != nil {
						return httpx.BadRequest("Invalid collection ID provided")
					}
				}
				// The admin console never sees My Items collections and never
				// changes them.
				if sc == scopeAdmin && col.DefaultUserID != nil {
					continue
				}
				add := containsStr(posted, id)
				if add {
					if err := checkMyItemsAssignment(col, visible, myItems); err != nil {
						return err
					}
				}
				if !adminEditAny && !ua.collectionWritable(org, col) {
					if sc == scopeUser {
						continue
					}
					return httpx.BadRequest("No rights to modify the collection")
				}
				changes = append(changes, change{id, add})
			}
			before, err := affectedUsers(ctx, tx, c)
			if err != nil {
				return err
			}
			for _, ch := range changes {
				if ch.add {
					err = tx.AddCipherToCollection(ctx, c.ID, ch.id)
				} else {
					err = tx.RemoveCipherFromCollection(ctx, c.ID, ch.id)
				}
				if err != nil {
					return err
				}
			}
			after, err := affectedUsers(ctx, tx, c)
			if err != nil {
				return err
			}
			users = union(before, after)
			return h.touch(ctx, tx, users)
		})
		if err != nil {
			return txError(err)
		}
		h.notifyCipher(r, app.SyncCipherUpdate, c, users, posted)
		h.event(r, evCipherUpdatedCollections, c)

		// Reload: the change may have changed the caller's access.
		ua, err = h.userAccess(ctx, u.ID)
		if err != nil {
			return err
		}
		cols, err := cipherCols(ctx, h.d.Store, ua, c)
		if err != nil {
			return httpx.Internal(err)
		}
		if !ua.access(c, cols, sc).ok() {
			if sc == scopeUser && (variant == collectionsV2 || variant == sharedFoldersV2) {
				return httpx.JSON(w, map[string]any{"object": "optionalCipherDetails", "unavailable": true, "cipher": nil})
			}
			return httpx.BadRequest("The cipher is no longer accessible after changing its collections")
		}
		resp, err := h.cipherResponse(ctx, h.d.Store, ua, c, cols, sc)
		if err != nil {
			return err
		}
		if variant == sharedFoldersV1 || variant == sharedFoldersV2 {
			resp["sharedFolderIds"] = resp["collectionIds"]
		}
		if variant == collectionsV2 || variant == sharedFoldersV2 {
			return httpx.JSON(w, map[string]any{"object": "optionalCipherDetails", "unavailable": false, "cipher": resp})
		}
		return httpx.JSON(w, resp)
	}
}
