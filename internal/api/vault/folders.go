package vault

import (
	"context"
	"errors"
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

// Folders are per-user; every lookup is scoped to the authenticated user,
// so another user's folder id answers 404.

func folderJSON(f *model.Folder) map[string]any {
	return map[string]any{"id": f.ID, "name": f.Name, "revisionDate": formatDate(f.UpdatedAt), "object": "folder"}
}

func (h *handler) folderList(ctx context.Context, userID string) ([]any, error) {
	fs, err := h.d.Store.ListFolders(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(fs))
	for _, f := range fs {
		out = append(out, folderJSON(f))
	}
	return out, nil
}

type folderRequest struct {
	Name string  `json:"name"`
	ID   *string `json:"id"`
}

func validFolderName(name string) error {
	if strings.TrimSpace(name) == "" {
		return httpx.BadRequest("The Name field is required.")
	}
	if len(name) > maxFolderNameLen {
		return httpx.BadRequest("The field Name exceeds the maximum encrypted value length.")
	}
	if !accounts.ValidEncString(name, maxFolderNameLen) {
		return httpx.BadRequest("The field Name is not a valid encrypted string.")
	}
	return nil
}

func errNoFolder() error { return httpx.NotFound("Invalid folder") }

func (h *handler) listFolders(w http.ResponseWriter, r *http.Request) error {
	list, err := h.folderList(r.Context(), auth.User(r.Context()).ID)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, listJSON(list))
}

func (h *handler) getFolder(w http.ResponseWriter, r *http.Request) error {
	f, err := h.d.Store.GetFolder(r.Context(), r.PathValue("id"), auth.User(r.Context()).ID)
	if errors.Is(err, store.ErrNotFound) {
		return errNoFolder()
	}
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, folderJSON(f))
}

func (h *handler) createFolder(w http.ResponseWriter, r *http.Request) error {
	var req folderRequest
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if err := validFolderName(req.Name); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.User(ctx)
	now := h.d.Now()
	f := &model.Folder{ID: crypto.NewUUID(), CreatedAt: now, UpdatedAt: now, UserID: u.ID, Name: req.Name}
	err := h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if err := requireStamp(ctx, tx, u); err != nil {
			return err
		}
		if err := tx.CreateFolder(ctx, f); err != nil {
			return err
		}
		return tx.TouchUser(ctx, u.ID, now)
	})
	if err != nil {
		return txError(err)
	}
	h.d.Notifier.FolderUpdate(ctx, app.SyncFolderCreate, f.ID, u.ID, f.UpdatedAt, deviceID(r))
	return httpx.JSON(w, folderJSON(f))
}

func (h *handler) updateFolder(w http.ResponseWriter, r *http.Request) error {
	var req folderRequest
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if err := validFolderName(req.Name); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.User(ctx)
	var f *model.Folder
	err := h.d.Store.Tx(ctx, func(tx *store.Store) error {
		var err error
		if f, err = tx.GetFolder(ctx, r.PathValue("id"), u.ID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errNoFolder()
			}
			return err
		}
		f.Name, f.UpdatedAt = req.Name, h.d.Now()
		if err := requireStamp(ctx, tx, u); err != nil {
			return err
		}
		if err := tx.UpdateFolder(ctx, f); err != nil {
			return err
		}
		return tx.TouchUser(ctx, u.ID, f.UpdatedAt)
	})
	if err != nil {
		return txError(err)
	}
	h.d.Notifier.FolderUpdate(ctx, app.SyncFolderUpdate, f.ID, u.ID, f.UpdatedAt, deviceID(r))
	return httpx.JSON(w, folderJSON(f))
}

func (h *handler) deleteFolder(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	id := r.PathValue("id")
	err := h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if err := tx.DeleteFolder(ctx, id, u.ID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errNoFolder()
			}
			return err
		}
		return tx.TouchUser(ctx, u.ID, h.d.Now())
	})
	if err != nil {
		return txError(err)
	}
	h.d.Notifier.FolderUpdate(ctx, app.SyncFolderDelete, id, u.ID, h.d.Now(), deviceID(r))
	return httpx.NoContent(w)
}

// DELETE /api/folders {"ids": [...]}: deletes the listed folders of the
// user; ids of other users' folders are ignored like upstream.
func (h *handler) deleteFolders(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if len(req.IDs) > 5000 {
		return httpx.BadRequest("Too many folders.")
	}
	ctx := r.Context()
	u := auth.User(ctx)
	var deleted []string
	err := h.d.Store.Tx(ctx, func(tx *store.Store) error {
		for _, id := range req.IDs {
			err := tx.DeleteFolder(ctx, id, u.ID)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			deleted = append(deleted, id)
		}
		return tx.TouchUser(ctx, u.ID, h.d.Now())
	})
	if err != nil {
		return txError(err)
	}
	if len(deleted) > 0 {
		h.notifyUser(r, app.SyncVault, u.ID)
	}
	return httpx.NoContent(w)
}

func (h *handler) deleteAllFolders(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	err := h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if _, err := tx.DeleteAllFolders(ctx, u.ID); err != nil {
			return err
		}
		return tx.TouchUser(ctx, u.ID, h.d.Now())
	})
	if err != nil {
		return httpx.Internal(err)
	}
	h.notifyUser(r, app.SyncVault, u.ID)
	return httpx.NoContent(w)
}
