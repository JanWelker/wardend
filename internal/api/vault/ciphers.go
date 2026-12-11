package vault

import (
	"context"
	"net/http"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// ---- read ----

func (h *handler) listCiphers(w http.ResponseWriter, r *http.Request) error {
	u := auth.User(r.Context())
	list, err := h.vaultCiphers(r.Context(), u.ID, true)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, listJSON(list))
}

func (h *handler) getCipher(sc scope) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		ctx := r.Context()
		ua, err := h.userAccess(ctx, auth.User(ctx).ID)
		if err != nil {
			return err
		}
		c, cols, _, err := h.loadCipher(ctx, h.d.Store, ua, r.PathValue("id"), sc)
		if err != nil {
			return err
		}
		if sc == scopeAdmin && c.OrgID == nil {
			return errNoCipher()
		}
		resp, err := h.cipherResponse(ctx, h.d.Store, ua, c, cols, sc)
		if err != nil {
			return err
		}
		return httpx.JSON(w, resp)
	}
}

// ---- save (upstream update_cipher_from_data) ----

type saveOpts struct {
	// sharedTo are the collections the caller validated write access to;
	// non-empty they allow moving the cipher into the organization.
	sharedTo []string
	// enforcePolicy applies the personal ownership policy.
	enforcePolicy bool
	// checkStale compares lastKnownRevisionDate with the stored cipher.
	checkStale bool
	// importExport: a Custom member with "import/export" may import
	// unassigned organization items.
	importExport bool
	isNew        bool
	// scope is the access the caller was authorized with; it decides
	// whether the caller is a hide-passwords editor (keepHidden).
	scope scope
}

var errStale = httpx.BadRequest("The client copy of this cipher is out of date. Resync the client and try again.")

func (h *handler) personalOwnershipBlocked(ctx context.Context, userID string) error {
	blocked, err := h.d.Hooks.Policies().Applies(ctx, userID, app.PolicyPersonalOwnership)
	if err != nil {
		return httpx.Internal(err)
	}
	if blocked {
		return httpx.BadRequest("Due to an Enterprise Policy, you are restricted from saving items to your personal vault.")
	}
	return nil
}

// checkEncryptedFor rejects data encrypted for another user (or, for a
// personal cipher, with another user key), when the client says so.
func checkEncryptedFor(req *cipherRequest, u *model.User, orgCipher bool) error {
	if req.EncryptedFor != nil && *req.EncryptedFor != "" && *req.EncryptedFor != u.ID {
		return httpx.BadRequest("Cipher was not encrypted for the current user. Please try again.")
	}
	if !orgCipher && req.EncryptedByKeyID != nil && u.KeyID != nil && *req.EncryptedByKeyID != *u.KeyID {
		return httpx.BadRequest("Cipher was not encrypted with the current user key. Please try again.")
	}
	return nil
}

// preCheck runs the checks of saving that need no writes: content, stale
// data, folder ownership.
func preCheck(ctx context.Context, s *store.Store, u *model.User, c *model.Cipher, req *cipherRequest, o saveOpts) error {
	if v := req.validate(); v != nil {
		return v.httpError()
	}
	if o.checkStale && !o.isNew && req.LastKnownRevisionDate != nil {
		if t, err := time.Parse(time.RFC3339Nano, *req.LastKnownRevisionDate); err == nil {
			if c.UpdatedAt.Sub(t) > time.Second {
				return errStale
			}
		}
	}
	if req.FolderID != nil {
		if _, err := s.GetFolder(ctx, *req.FolderID, u.ID); err != nil {
			return httpx.BadRequest("Invalid folder")
		}
	}
	return nil
}

// saveCipher validates req against c and writes it, with folder, favorite
// and archive state of the acting user. It runs inside a transaction.
// It returns whether the cipher moved from a personal vault into an
// organization.
func (h *handler) saveCipher(ctx context.Context, tx *store.Store, ua *userAccess, u *model.User, c *model.Cipher,
	req *cipherRequest, o saveOpts) (bool, error) {
	if o.enforcePolicy && req.OrganizationID == nil {
		if err := h.personalOwnershipBlocked(ctx, u.ID); err != nil {
			return false, err
		}
	}
	if err := preCheck(ctx, tx, u, c, req, o); err != nil {
		return false, err
	}
	if c.OrgID != nil && (req.OrganizationID == nil || *c.OrgID != *req.OrganizationID) {
		return false, httpx.BadRequest("Organization mismatch. Please resync the client before updating the cipher")
	}
	transfer := c.OrgID == nil && req.OrganizationID != nil
	if req.OrganizationID != nil {
		org := *req.OrganizationID
		m := ua.Members[org]
		if m == nil {
			return false, httpx.BadRequest("You don't have permission to add item to organization")
		}
		allowed := len(o.sharedTo) > 0 || canEditAny(m) ||
			(o.importExport && m.CustomPerm(m.Member.AccessImportExport))
		if !allowed && !transfer && !o.isNew {
			cols, err := cipherCols(ctx, tx, ua, c)
			if err != nil {
				return false, err
			}
			allowed = ua.access(c, cols, scopeUser).writable()
		}
		if !allowed {
			return false, httpx.BadRequest("You don't have permission to add cipher directly to organization")
		}
		c.OrgID, c.UserID = &org, nil
	} else {
		uid := u.ID
		c.UserID, c.OrgID = &uid, nil
	}
	// A member who may edit but not see passwords keeps none of the hidden
	// values they send (hidden.go). Decided from the same access the
	// response's viewPassword comes from.
	var stored *model.Cipher
	if !o.isNew && !transfer && c.OrgID != nil {
		cols, err := cipherCols(ctx, tx, ua, c)
		if err != nil {
			return false, err
		}
		if acc := ua.access(c, cols, o.scope); !acc.ok() || acc.best().HidePasswords {
			snapshot := *c
			stored = &snapshot
		}
	}
	if err := req.apply(c); err != nil {
		return false, err
	}
	if stored != nil {
		if err := keepHidden(stored, c); err != nil {
			return false, err
		}
	}
	c.UpdatedAt = h.d.Now()
	if c.OrgID == nil {
		if err := requireStamp(ctx, tx, u); err != nil {
			return false, err
		}
	}
	if o.isNew {
		if err := tx.CreateCipher(ctx, c); err != nil {
			return false, err
		}
	} else if err := tx.UpdateCipher(ctx, c); err != nil {
		return false, err
	}
	// Re-keyed attachments (key rotation, sharing). Unknown ids are skipped
	// like upstream: another client may have removed the attachment.
	for id, a := range req.Attachments2 {
		att, err := tx.GetAttachment(ctx, id, c.ID)
		if err != nil {
			continue
		}
		key := a.Key
		att.FileName, att.AKey = a.FileName, &key
		if err := tx.UpdateAttachment(ctx, att); err != nil {
			return false, err
		}
	}
	folder := ""
	if req.FolderID != nil {
		folder = *req.FolderID
	}
	if err := tx.SetCipherFolder(ctx, c.ID, u.ID, folder); err != nil {
		return false, err
	}
	if req.Favorite != nil {
		if err := tx.SetFavorite(ctx, c.ID, u.ID, *req.Favorite); err != nil {
			return false, err
		}
	}
	if req.ArchivedDate != nil {
		if t, err := time.Parse(time.RFC3339Nano, *req.ArchivedDate); err == nil {
			if err := tx.SetArchived(ctx, c.ID, u.ID, &t); err != nil {
				return false, err
			}
		}
	} else if err := tx.SetArchived(ctx, c.ID, u.ID, nil); err != nil {
		return false, err
	}
	return transfer, nil
}

func newCipher(now time.Time, typ int) *model.Cipher {
	return &model.Cipher{ID: crypto.NewUUID(), CreatedAt: now, UpdatedAt: now, Type: typ}
}

// POST /api/ciphers: a new cipher, personal unless organizationId is set
// and the user may edit any collection there.
func (h *handler) createCipher(w http.ResponseWriter, r *http.Request) error {
	var req cipherRequest
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	req.normalize()
	ctx := r.Context()
	u := auth.User(ctx)
	if err := checkEncryptedFor(&req, u, req.OrganizationID != nil); err != nil {
		return err
	}
	ua, err := h.userAccess(ctx, u.ID)
	if err != nil {
		return err
	}
	c := newCipher(h.d.Now(), req.Type)
	var users []string
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if _, err := h.saveCipher(ctx, tx, ua, u, c, &req, saveOpts{enforcePolicy: true, isNew: true}); err != nil {
			return err
		}
		var err error
		if users, err = affectedUsers(ctx, tx, c); err != nil {
			return err
		}
		return h.touch(ctx, tx, users)
	})
	if err != nil {
		return txError(err)
	}
	h.event(r, evCipherCreated, c)
	h.notifyCipher(r, app.SyncCipherCreate, c, users, nil)
	return h.respondCipher(w, r, ua, c, scopeUser)
}

func (h *handler) respondCipher(w http.ResponseWriter, r *http.Request, ua *userAccess, c *model.Cipher, sc scope) error {
	ctx := r.Context()
	cols, err := cipherCols(ctx, h.d.Store, ua, c)
	if err != nil {
		return httpx.Internal(err)
	}
	resp, err := h.cipherResponse(ctx, h.d.Store, ua, c, cols, sc)
	if err != nil {
		return err
	}
	return httpx.JSON(w, resp)
}

// PUT /api/ciphers/{id}: update; moving into an organization only goes
// through the share endpoints.
func (h *handler) updateCipher(sc scope) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		var req cipherRequest
		if err := h.decode(w, r, &req); err != nil {
			return err
		}
		req.normalize()
		ctx := r.Context()
		u := auth.User(ctx)
		if sc == scopeAdmin && req.OrganizationID == nil {
			return errNoCipher()
		}
		ua, err := h.userAccess(ctx, u.ID)
		if err != nil {
			return err
		}
		var c *model.Cipher
		var before, after []string
		err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
			var acc cipherAccess
			var err error
			c, _, acc, err = h.loadCipher(ctx, tx, ua, r.PathValue("id"), sc)
			if err != nil {
				return err
			}
			if !acc.writable() {
				return httpx.BadRequest("Cipher is not write accessible")
			}
			if err := checkEncryptedFor(&req, u, c.OrgID != nil); err != nil {
				return err
			}
			if (c.OrgID == nil) != (req.OrganizationID == nil) || (c.OrgID != nil && *c.OrgID != *req.OrganizationID) {
				return httpx.BadRequest("Organization mismatch. Please resync the client before updating the cipher")
			}
			if before, err = affectedUsers(ctx, tx, c); err != nil {
				return err
			}
			if _, err := h.saveCipher(ctx, tx, ua, u, c, &req, saveOpts{enforcePolicy: true, checkStale: true, scope: sc}); err != nil {
				return err
			}
			if after, err = affectedUsers(ctx, tx, c); err != nil {
				return err
			}
			return h.touch(ctx, tx, union(before, after))
		})
		if err != nil {
			return txError(err)
		}
		h.event(r, evCipherUpdated, c)
		h.notifyCipher(r, app.SyncCipherUpdate, c, union(before, after), nil)
		return h.respondCipher(w, r, ua, c, sc)
	}
}

// PUT /api/ciphers/{id}/partial: folder and favorite are per-user and need
// read access only.
func (h *handler) partialUpdate(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		FolderID *string `json:"folderId"`
		Favorite bool    `json:"favorite"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.User(ctx)
	ua, err := h.userAccess(ctx, u.ID)
	if err != nil {
		return err
	}
	c, cols, _, err := h.loadCipher(ctx, h.d.Store, ua, r.PathValue("id"), scopeUser)
	if err != nil {
		return err
	}
	folder := ""
	if req.FolderID != nil {
		folder = *req.FolderID
	}
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if folder != "" {
			if _, err := tx.GetFolder(ctx, folder, u.ID); err != nil {
				return httpx.BadRequest("Invalid folder")
			}
		}
		if err := tx.SetCipherFolder(ctx, c.ID, u.ID, folder); err != nil {
			return err
		}
		if err := tx.SetFavorite(ctx, c.ID, u.ID, req.Favorite); err != nil {
			return err
		}
		return h.touch(ctx, tx, []string{u.ID})
	})
	if err != nil {
		return txError(err)
	}
	resp, err := h.cipherResponse(ctx, h.d.Store, ua, c, cols, scopeUser)
	if err != nil {
		return err
	}
	return httpx.JSON(w, resp)
}
