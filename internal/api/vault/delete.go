package vault

import (
	"context"
	"errors"
	"net/http"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

const maxBulkIDs = 5000

type idsRequest struct {
	IDs []string `json:"ids"`
}

func (h *handler) decodeIDs(w http.ResponseWriter, r *http.Request) ([]string, error) {
	var req idsRequest
	if err := h.decode(w, r, &req); err != nil {
		return nil, err
	}
	if len(req.IDs) > maxBulkIDs {
		return nil, httpx.BadRequest("Too many items.")
	}
	return uniq(req.IDs), nil
}

// deleteOne trashes (soft) or deletes (hard) one cipher inside tx and
// returns the affected users.
func (h *handler) deleteOne(ctx context.Context, tx *store.Store, ua *userAccess, id string, sc scope, soft bool) (*model.Cipher, []string, error) {
	c, _, acc, err := h.loadCipher(ctx, tx, ua, id, sc)
	if err != nil {
		return nil, nil, err
	}
	if !acc.deletable() {
		return nil, nil, httpx.BadRequest("Cipher can't be deleted by user")
	}
	// Collected before the delete removes the links that decide who sees it.
	users, err := affectedUsers(ctx, tx, c)
	if err != nil {
		return nil, nil, err
	}
	now := h.d.Now()
	if soft {
		c.DeletedAt, c.UpdatedAt = &now, now
		err = tx.UpdateCipher(ctx, c)
	} else {
		err = tx.DeleteCipher(ctx, c.ID)
	}
	if err != nil {
		return nil, nil, err
	}
	return c, users, h.touch(ctx, tx, users)
}

func (h *handler) deleteCipher(sc scope, soft bool) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		ctx := r.Context()
		ua, err := h.userAccess(ctx, auth.User(ctx).ID)
		if err != nil {
			return err
		}
		var c *model.Cipher
		var users []string
		var rm *app.Removal
		err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
			var err error
			if c, users, err = h.deleteOne(ctx, tx, ua, r.PathValue("id"), sc, soft); err != nil || soft {
				return err
			}
			rm, err = h.markCipherFiles(c.ID)
			return err
		})
		if err != nil {
			rm.Cancel()
			return txError(err)
		}
		rm.Done()
		if soft {
			h.event(r, evCipherSoftDeleted, c)
			h.notifyCipher(r, app.SyncCipherUpdate, c, users, nil)
		} else {
			h.event(r, evCipherDeleted, c)
			h.notifyCipher(r, app.SyncLoginDelete, c, users, nil)
		}
		return httpx.NoContent(w)
	}
}

// deleteMany deletes all listed ciphers or none.
func (h *handler) deleteMany(sc scope, soft bool) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		ids, err := h.decodeIDs(w, r)
		if err != nil {
			return err
		}
		ctx := r.Context()
		u := auth.User(ctx)
		ua, err := h.userAccess(ctx, u.ID)
		if err != nil {
			return err
		}
		var deleted []*model.Cipher
		var rm *app.Removal
		err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
			var gone []string
			for _, id := range ids {
				c, _, err := h.deleteOne(ctx, tx, ua, id, sc, soft)
				if err != nil {
					return err
				}
				deleted = append(deleted, c)
				gone = append(gone, c.ID)
			}
			if soft {
				return nil
			}
			var err error
			rm, err = h.markCipherFiles(gone...)
			return err
		})
		if err != nil {
			rm.Cancel()
			return txError(err)
		}
		rm.Done()
		for _, c := range deleted {
			if soft {
				h.event(r, evCipherSoftDeleted, c)
			} else {
				h.event(r, evCipherDeleted, c)
			}
		}
		h.notifyUser(r, app.SyncCiphers, u.ID)
		return httpx.NoContent(w)
	}
}

func (h *handler) restoreOne(ctx context.Context, tx *store.Store, ua *userAccess, id string, sc scope) (*model.Cipher, []string, error) {
	c, _, acc, err := h.loadCipher(ctx, tx, ua, id, sc)
	if err != nil {
		return nil, nil, err
	}
	if !acc.deletable() {
		return nil, nil, httpx.BadRequest("Cipher can't be restored by user")
	}
	c.DeletedAt, c.UpdatedAt = nil, h.d.Now()
	if err := tx.UpdateCipher(ctx, c); err != nil {
		return nil, nil, err
	}
	users, err := affectedUsers(ctx, tx, c)
	if err != nil {
		return nil, nil, err
	}
	return c, users, h.touch(ctx, tx, users)
}

func (h *handler) restoreCipher(sc scope) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		ctx := r.Context()
		ua, err := h.userAccess(ctx, auth.User(ctx).ID)
		if err != nil {
			return err
		}
		var c *model.Cipher
		var users []string
		err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
			var err error
			c, users, err = h.restoreOne(ctx, tx, ua, r.PathValue("id"), sc)
			return err
		})
		if err != nil {
			return txError(err)
		}
		h.event(r, evCipherRestored, c)
		h.notifyCipher(r, app.SyncCipherUpdate, c, users, nil)
		return h.respondCipher(w, r, ua, c, sc)
	}
}

func (h *handler) restoreMany(sc scope) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		ids, err := h.decodeIDs(w, r)
		if err != nil {
			return err
		}
		ctx := r.Context()
		u := auth.User(ctx)
		ua, err := h.userAccess(ctx, u.ID)
		if err != nil {
			return err
		}
		var restored []*model.Cipher
		err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
			for _, id := range ids {
				c, _, err := h.restoreOne(ctx, tx, ua, id, sc)
				if err != nil {
					return err
				}
				restored = append(restored, c)
			}
			return nil
		})
		if err != nil {
			return txError(err)
		}
		out := []any{}
		for _, c := range restored {
			h.event(r, evCipherRestored, c)
			cols, err := cipherCols(ctx, h.d.Store, ua, c)
			if err != nil {
				return httpx.Internal(err)
			}
			resp, err := h.cipherResponse(ctx, h.d.Store, ua, c, cols, sc)
			if err != nil {
				return err
			}
			out = append(out, resp)
		}
		h.notifyUser(r, app.SyncCiphers, u.ID)
		return httpx.JSON(w, listJSON(out))
	}
}

// PUT /api/ciphers/move: folders are per-user, so read access suffices.
func (h *handler) moveCiphers(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		FolderID *string  `json:"folderId"`
		IDs      []string `json:"ids"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if len(req.IDs) > maxBulkIDs {
		return httpx.BadRequest("Too many items.")
	}
	ids := uniq(req.IDs)
	for _, id := range ids {
		if !crypto.IsUUID(id) {
			return httpx.BadRequest("Invalid cipher ID provided")
		}
	}
	folder := ""
	if req.FolderID != nil {
		folder = *req.FolderID
	}
	ctx := r.Context()
	u := auth.User(ctx)
	ua, err := h.userAccess(ctx, u.ID)
	if err != nil {
		return err
	}
	var moved []*model.Cipher
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if folder != "" {
			if _, err := tx.GetFolder(ctx, folder, u.ID); err != nil {
				return httpx.BadRequest("Invalid folder")
			}
		}
		for _, id := range ids {
			c, _, _, err := h.loadCipher(ctx, tx, ua, id, scopeUser)
			if err != nil {
				var he *httpx.Error
				if errors.As(err, &he) && he.Status == http.StatusNotFound {
					continue // inaccessible ciphers are skipped and reported below
				}
				return err
			}
			if err := tx.SetCipherFolder(ctx, c.ID, u.ID, folder); err != nil {
				return err
			}
			moved = append(moved, c)
		}
		if len(moved) == 0 {
			return nil
		}
		return tx.TouchUser(ctx, u.ID, h.d.Now())
	})
	if err != nil {
		return txError(err)
	}
	if len(ids) == 1 && len(moved) == 1 {
		h.notifyCipher(r, app.SyncCipherUpdate, moved[0], []string{u.ID}, nil)
	} else if len(moved) > 0 {
		h.notifyUser(r, app.SyncCiphers, u.ID)
	}
	if len(moved) != len(ids) {
		return httpx.Errorf(http.StatusBadRequest, "Not all ciphers are moved! %d of the selected %d were moved.", len(moved), len(ids))
	}
	return httpx.NoContent(w)
}

// archive state is per user and needs read access only.
func (h *handler) archiveOne(ctx context.Context, tx *store.Store, ua *userAccess, id string, archive bool) (*model.Cipher, error) {
	c, _, _, err := h.loadCipher(ctx, tx, ua, id, scopeUser)
	if err != nil {
		return nil, err
	}
	var t = h.d.Now()
	tp := &t
	if !archive {
		tp = nil
	}
	if err := tx.SetArchived(ctx, c.ID, ua.UserID, tp); err != nil {
		return nil, err
	}
	return c, tx.TouchUser(ctx, ua.UserID, t)
}

func (h *handler) archiveCipher(archive bool) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		ctx := r.Context()
		u := auth.User(ctx)
		ua, err := h.userAccess(ctx, u.ID)
		if err != nil {
			return err
		}
		var c *model.Cipher
		err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
			var err error
			c, err = h.archiveOne(ctx, tx, ua, r.PathValue("id"), archive)
			return err
		})
		if err != nil {
			return txError(err)
		}
		h.notifyCipher(r, app.SyncCipherUpdate, c, []string{u.ID}, nil)
		return h.respondCipher(w, r, ua, c, scopeUser)
	}
}

func (h *handler) archiveMany(archive bool) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		ids, err := h.decodeIDs(w, r)
		if err != nil {
			return err
		}
		ctx := r.Context()
		u := auth.User(ctx)
		ua, err := h.userAccess(ctx, u.ID)
		if err != nil {
			return err
		}
		var done []*model.Cipher
		err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
			for _, id := range ids {
				c, err := h.archiveOne(ctx, tx, ua, id, archive)
				if err != nil {
					return err
				}
				done = append(done, c)
			}
			return nil
		})
		if err != nil {
			return txError(err)
		}
		out := []any{}
		for _, c := range done {
			cols, err := cipherCols(ctx, h.d.Store, ua, c)
			if err != nil {
				return httpx.Internal(err)
			}
			resp, err := h.cipherResponse(ctx, h.d.Store, ua, c, cols, scopeUser)
			if err != nil {
				return err
			}
			out = append(out, resp)
		}
		h.notifyUser(r, app.SyncCiphers, u.ID)
		return httpx.JSON(w, listJSON(out))
	}
}

// POST /api/ciphers/purge[?organizationId=]: delete the whole personal
// vault, or as an organization owner the organization's vault. Needs the
// master password or the protected-action OTP (accounts.CheckSecret).
func (h *handler) purge(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		MasterPasswordHash string `json:"masterPasswordHash"`
		OTP                string `json:"otp"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.User(ctx)
	if err := accounts.CheckSecret(ctx, h.d, u, req.MasterPasswordHash, req.OTP); err != nil {
		return err
	}
	if org := r.URL.Query().Get("organizationId"); org != "" {
		return h.purgeOrg(w, r, u, org)
	}
	var rm *app.Removal
	err := h.d.Store.Tx(ctx, func(tx *store.Store) error {
		var ids []string
		cs, err := tx.ListOwnedCiphers(ctx, u.ID)
		if err != nil {
			return err
		}
		for _, c := range cs {
			if err := tx.DeleteCipher(ctx, c.ID); err != nil {
				return err
			}
			ids = append(ids, c.ID)
		}
		if _, err := tx.DeleteAllFolders(ctx, u.ID); err != nil {
			return err
		}
		if err := tx.TouchUser(ctx, u.ID, h.d.Now()); err != nil {
			return err
		}
		rm, err = h.markCipherFiles(ids...)
		return err
	})
	if err != nil {
		rm.Cancel()
		return txError(err)
	}
	rm.Done()
	h.notifyUser(r, app.SyncVault, u.ID)
	return httpx.NoContent(w)
}

// purgeOrg deletes every organization cipher except those in members' My
// Items collections, which only leave the shared collections (upstream
// Cipher_DeleteByOrganizationId). Owners only.
func (h *handler) purgeOrg(w http.ResponseWriter, r *http.Request, u *model.User, orgID string) error {
	ctx := r.Context()
	m, err := h.d.Store.GetMembershipByUser(ctx, u.ID, orgID)
	if err != nil || !store.Confirmed(m) || m.Type != model.MembershipOwner {
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return httpx.Internal(err)
		}
		return httpx.NotFound("You don't have permission to purge the organization vault")
	}
	var members []string
	var rm *app.Removal
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		var ids []string
		cs, err := tx.ListOrgCiphers(ctx, orgID)
		if err != nil {
			return err
		}
		links, err := tx.CipherCollectionsOfOrgs(ctx, []string{orgID})
		if err != nil {
			return err
		}
		inMyItems := map[string]bool{}
		for _, l := range links {
			if l.DefaultUserID != nil {
				inMyItems[l.CipherID] = true
			}
		}
		for _, c := range cs {
			if inMyItems[c.ID] {
				if err := tx.RemoveCipherFromSharedCollections(ctx, c.ID); err != nil {
					return err
				}
				continue
			}
			if err := tx.DeleteCipher(ctx, c.ID); err != nil {
				return err
			}
			ids = append(ids, c.ID)
		}
		if members, err = tx.OrgMemberUserIDs(ctx, orgID); err != nil {
			return err
		}
		if err := h.touch(ctx, tx, members); err != nil {
			return err
		}
		rm, err = h.markCipherFiles(ids...)
		return err
	})
	if err != nil {
		rm.Cancel()
		return txError(err)
	}
	rm.Done()
	for _, id := range members {
		h.d.Notifier.UserUpdate(ctx, app.SyncVault, id, h.d.Now(), deviceID(r))
	}
	h.logEvent(r, evOrganizationPurgedVault, orgID, "")
	return httpx.NoContent(w)
}
