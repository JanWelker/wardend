// Package vault implements ciphers, folders, sync, attachments, favorites,
// archives, import, equivalent domains and the user key rotation
// (POST /api/accounts/key-management/rotate-user-account-keys,
// GET /api/accounts/key-management/key-rotation-data).
//
// Behaviour follows vaultwarden (src/api/core/ciphers.rs, folders.rs) with
// JSON shapes cross-checked against bitwarden/server src/Api/Vault. Who may
// do what with a cipher is decided in access.go; every handler loads the
// object, computes the caller's access to exactly that object and answers
// 404 when there is none, so other users' ids are not revealed.
//
// Configuration read here (all optional):
//
//	WARDEND_ORG_ATTACHMENT_LIMIT    total attachment bytes per organization, 0 = unlimited
//	WARDEND_TRASH_AUTO_DELETE_DAYS  purge trashed ciphers after this many days, 0 = never
//	WARDEND_MAX_IMPORT_BODY         request body limit of imports and key rotation (bytes)
package vault

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/store"
)

type handler struct {
	d                  *app.Deps
	orgAttachmentLimit int64
	trashDays          int
	// pendingAttachmentTTL is how long an announced attachment may wait for
	// its file before the purge job removes it.
	pendingAttachmentTTL time.Duration
	maxImportBody        int64
	// uploadLocks serialise uploads per attachment (key: file path).
	uploadLocks keyedMutex
}

// Register adds the vault routes and installs its hooks.
func Register(r *httpx.Router, d *app.Deps) error {
	cr := config.NewReader(d.Config.Lookup)
	h := &handler{
		d:                    d,
		orgAttachmentLimit:   cr.Int64("WARDEND_ORG_ATTACHMENT_LIMIT", 0, 0, 1<<50),
		trashDays:            cr.Int("WARDEND_TRASH_AUTO_DELETE_DAYS", 0, 0, 36500),
		pendingAttachmentTTL: cr.Duration("WARDEND_ATTACHMENT_PENDING_TTL", 24*time.Hour, time.Hour, 30*24*time.Hour),
		maxImportBody:        cr.Int64("WARDEND_MAX_IMPORT_BODY", 64<<20, 64<<10, 1<<30),
	}
	if err := cr.Err(); err != nil {
		return err
	}
	if h.maxImportBody < d.Config.MaxJSONBody {
		h.maxImportBody = d.Config.MaxJSONBody
	}
	a := r.With(d.RequireAuth())

	// sync and settings
	a.Handle("GET /api/sync", h.sync)
	a.Handle("GET /api/settings/domains", h.getDomains)
	a.Handle("PUT /api/settings/domains", h.putDomains)
	a.Handle("POST /api/settings/domains", h.putDomains)

	// folders
	a.Handle("GET /api/folders", h.listFolders)
	a.Handle("POST /api/folders", h.createFolder)
	a.Handle("DELETE /api/folders", h.deleteFolders)
	a.Handle("DELETE /api/folders/all", h.deleteAllFolders)
	a.Handle("GET /api/folders/{id}", h.getFolder)
	a.Handle("PUT /api/folders/{id}", h.updateFolder)
	a.Handle("POST /api/folders/{id}", h.updateFolder)
	a.Handle("DELETE /api/folders/{id}", h.deleteFolder)
	a.Handle("POST /api/folders/{id}/delete", h.deleteFolder)

	// ciphers: create, read, update
	a.Handle("GET /api/ciphers", h.listCiphers)
	a.Handle("POST /api/ciphers", h.createCipher)
	a.Handle("POST /api/ciphers/create", h.createCipherShared(scopeUser))
	a.Handle("POST /api/ciphers/admin", h.createCipherShared(scopeAdmin))
	a.Handle("GET /api/organizations/{orgId}/export", h.orgExport)
	a.Handle("GET /api/ciphers/organization-details", h.orgDetails)
	a.Handle("GET /api/ciphers/organization-details/assigned", h.orgDetailsAssigned)
	a.Handle("GET /api/ciphers/{id}", h.getCipher(scopeUser))
	a.Handle("GET /api/ciphers/{id}/details", h.getCipher(scopeUser))
	a.Handle("GET /api/ciphers/{id}/full-details", h.getCipher(scopeUser))
	a.Handle("GET /api/ciphers/{id}/admin", h.getCipher(scopeAdmin))
	a.Handle("PUT /api/ciphers/{id}", h.updateCipher(scopeUser))
	a.Handle("POST /api/ciphers/{id}", h.updateCipher(scopeUser))
	a.Handle("PUT /api/ciphers/{id}/admin", h.updateCipher(scopeAdmin))
	a.Handle("POST /api/ciphers/{id}/admin", h.updateCipher(scopeAdmin))
	a.Handle("PUT /api/ciphers/{id}/partial", h.partialUpdate)
	a.Handle("POST /api/ciphers/{id}/partial", h.partialUpdate)

	// sharing and collections
	a.Handle("PUT /api/ciphers/{id}/share", h.shareCipher)
	a.Handle("POST /api/ciphers/{id}/share", h.shareCipher)
	a.Handle("PUT /api/ciphers/share", h.shareMany)
	a.Handle("POST /api/ciphers/share", h.shareMany)
	a.Handle("PUT /api/ciphers/{id}/collections", h.updateCollections(scopeUser, collectionsV1))
	a.Handle("POST /api/ciphers/{id}/collections", h.updateCollections(scopeUser, collectionsV1))
	a.Handle("PUT /api/ciphers/{id}/collections_v2", h.updateCollections(scopeUser, collectionsV2))
	a.Handle("POST /api/ciphers/{id}/collections_v2", h.updateCollections(scopeUser, collectionsV2))
	a.Handle("PUT /api/ciphers/{id}/collections-admin", h.updateCollections(scopeAdmin, collectionsV1))
	a.Handle("POST /api/ciphers/{id}/collections-admin", h.updateCollections(scopeAdmin, collectionsV1))
	a.Handle("PUT /api/ciphers/{id}/shared-folders", h.updateCollections(scopeUser, sharedFoldersV1))
	a.Handle("PUT /api/ciphers/{id}/shared-folders_v2", h.updateCollections(scopeUser, sharedFoldersV2))
	a.Handle("PUT /api/ciphers/{id}/shared-folders-admin", h.updateCollections(scopeAdmin, sharedFoldersV1))

	// delete, restore, move, archive, purge
	a.Handle("DELETE /api/ciphers/{id}", h.deleteCipher(scopeUser, false))
	a.Handle("POST /api/ciphers/{id}/delete", h.deleteCipher(scopeUser, false))
	a.Handle("DELETE /api/ciphers/{id}/admin", h.deleteCipher(scopeAdmin, false))
	a.Handle("POST /api/ciphers/{id}/delete-admin", h.deleteCipher(scopeAdmin, false))
	a.Handle("PUT /api/ciphers/{id}/delete", h.deleteCipher(scopeUser, true))
	a.Handle("PUT /api/ciphers/{id}/delete-admin", h.deleteCipher(scopeAdmin, true))
	a.Handle("DELETE /api/ciphers", h.deleteMany(scopeUser, false))
	a.Handle("POST /api/ciphers/delete", h.deleteMany(scopeUser, false))
	a.Handle("PUT /api/ciphers/delete", h.deleteMany(scopeUser, true))
	a.Handle("DELETE /api/ciphers/admin", h.deleteMany(scopeAdmin, false))
	a.Handle("POST /api/ciphers/delete-admin", h.deleteMany(scopeAdmin, false))
	a.Handle("PUT /api/ciphers/delete-admin", h.deleteMany(scopeAdmin, true))
	a.Handle("PUT /api/ciphers/{id}/restore", h.restoreCipher(scopeUser))
	a.Handle("PUT /api/ciphers/{id}/restore-admin", h.restoreCipher(scopeAdmin))
	a.Handle("PUT /api/ciphers/restore", h.restoreMany(scopeUser))
	a.Handle("PUT /api/ciphers/restore-admin", h.restoreMany(scopeAdmin))
	a.Handle("PUT /api/ciphers/move", h.moveCiphers)
	a.Handle("POST /api/ciphers/move", h.moveCiphers)
	a.Handle("PUT /api/ciphers/{id}/archive", h.archiveCipher(true))
	a.Handle("PUT /api/ciphers/{id}/unarchive", h.archiveCipher(false))
	a.Handle("PUT /api/ciphers/archive", h.archiveMany(true))
	a.Handle("PUT /api/ciphers/unarchive", h.archiveMany(false))
	a.Handle("POST /api/ciphers/purge", h.purge)

	// import
	a.Handle("POST /api/ciphers/import", h.importPersonal, httpx.LongBodyRead)
	a.Handle("POST /api/ciphers/import-organization", h.importOrganization, httpx.LongBodyRead)

	// attachments
	a.Handle("POST /api/ciphers/{id}/attachment/v2", h.attachmentV2)
	a.Handle("POST /api/ciphers/{id}/attachment/{attachmentId}", h.uploadAttachmentData)
	a.Handle("GET /api/ciphers/{id}/attachment/{attachmentId}/renew", h.renewAttachment)
	a.Handle("POST /api/ciphers/{id}/attachment", h.uploadAttachmentLegacy(scopeUser))
	a.Handle("POST /api/ciphers/{id}/attachment-admin", h.uploadAttachmentLegacy(scopeAdmin))
	a.Handle("POST /api/ciphers/{id}/attachment/{attachmentId}/share", h.shareAttachment)
	a.Handle("GET /api/ciphers/{id}/attachment/{attachmentId}", h.getAttachment(scopeUser))
	a.Handle("GET /api/ciphers/{id}/attachment/{attachmentId}/admin", h.getAttachment(scopeAdmin))
	a.Handle("DELETE /api/ciphers/{id}/attachment/{attachmentId}", h.deleteAttachment(scopeUser))
	a.Handle("POST /api/ciphers/{id}/attachment/{attachmentId}/delete", h.deleteAttachment(scopeUser))
	a.Handle("DELETE /api/ciphers/{id}/attachment/{attachmentId}/admin", h.deleteAttachment(scopeAdmin))
	a.Handle("POST /api/ciphers/{id}/attachment/{attachmentId}/delete-admin", h.deleteAttachment(scopeAdmin))
	// The download itself is authorized by the short-lived signed token in
	// the URL, which clients fetch without the bearer token.
	r.Handle("GET /attachments/{cipherId}/{attachmentId}", h.downloadAttachment)

	// key rotation
	a.Handle("GET /api/accounts/key-management/key-rotation-data", h.keyRotationData)
	a.Handle("POST /api/accounts/key-management/rotate-user-account-keys", h.rotateUserAccountKeys, httpx.LongBodyRead)

	d.Hooks.OnUserDeleteCleanup(h.userDeleteCleanup)
	if h.trashDays > 0 {
		d.Jobs.Every("vault-purge-trash", time.Hour, h.purgeTrash)
	}
	d.Jobs.Every("vault-purge-pending-attachments", 15*time.Minute, h.purgePendingAttachments)
	d.Jobs.Every("vault-sweep-attachment-removals", 6*time.Hour, func(ctx context.Context) error {
		return h.sweepRemovals(ctx, app.RemovalGrace)
	})
	return nil
}

func (h *handler) decode(w http.ResponseWriter, r *http.Request, v any) error {
	return httpx.DecodeJSON(w, r, h.d.Config.MaxJSONBody, v)
}

func (h *handler) baseURL() string { return h.d.Config.Domain }

// ---- shared helpers ----

// errNoCipher is the answer for a cipher that does not exist or that the
// caller may not see; both look the same.
func errNoCipher() error { return httpx.NotFound("Cipher doesn't exist") }

// cols returns the collection links of c as ua sees them.
func cipherCols(ctx context.Context, s *store.Store, ua *userAccess, c *model.Cipher) ([]colAccess, error) {
	if c.OrgID == nil {
		return nil, nil
	}
	links, err := s.CollectionsOfCipher(ctx, c.ID)
	if err != nil {
		return nil, fmt.Errorf("load cipher collections: %w", err)
	}
	return ua.cipherCols(links), nil
}

// loadCipher returns the cipher id with the caller's access in scope sc, or
// a 404 when the cipher does not exist or the caller cannot reach it.
func (h *handler) loadCipher(ctx context.Context, s *store.Store, ua *userAccess, id string, sc scope) (*model.Cipher, []colAccess, cipherAccess, error) {
	c, err := s.GetCipher(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil, cipherAccess{}, errNoCipher()
	}
	if err != nil {
		return nil, nil, cipherAccess{}, httpx.Internal(err)
	}
	// The admin routes are for members who may edit any collection, like
	// upstream bitwarden/server (vaultwarden serves them to anyone with
	// access to the cipher).
	if sc == scopeAdmin {
		if c.OrgID == nil {
			return nil, nil, cipherAccess{}, errNoCipher()
		}
		if m := ua.Members[*c.OrgID]; m == nil || !canEditAny(m) {
			return nil, nil, cipherAccess{}, errNoCipher()
		}
	}
	cols, err := cipherCols(ctx, s, ua, c)
	if err != nil {
		return nil, nil, cipherAccess{}, httpx.Internal(err)
	}
	acc := ua.access(c, cols, sc)
	if !acc.ok() {
		return nil, nil, cipherAccess{}, errNoCipher()
	}
	return c, cols, acc, nil
}

// accessTx runs fn in a write transaction after loading the caller's access
// (memberships, roles, collection grants, groups) inside it into *ua, so
// that what fn decides on is what is committed under the writer lock: a
// membership removal or demotion that committed after the request started,
// and before the write, cannot be missed. Every vault write that decides on
// organization access goes through it. On PostgreSQL the transaction holds
// the advisory writer lock from its BEGIN (READ COMMITTED), so no membership
// change can commit until it ends; no row lock is needed (CLAUDE.md, Writer
// lock). *ua stays set after the commit for building the response.
func (h *handler) accessTx(ctx context.Context, userID string, ua **userAccess, fn func(tx *store.Store) error) error {
	if f := beforeAccessTx.Load(); f != nil {
		(*f)(userID)
	}
	return h.d.Store.Tx(ctx, func(tx *store.Store) error {
		a, err := loadUserAccess(ctx, tx, userID)
		if err != nil {
			return err
		}
		*ua = a
		return fn(tx)
	})
}

func (h *handler) userAccess(ctx context.Context, userID string) (*userAccess, error) {
	ua, err := loadUserAccess(ctx, h.d.Store, userID)
	if err != nil {
		return nil, httpx.Internal(err)
	}
	return ua, nil
}

// cipherResponse builds the response for one cipher in scope sc.
func (h *handler) cipherResponse(ctx context.Context, s *store.Store, ua *userAccess, c *model.Cipher, cols []colAccess, sc scope) (map[string]any, error) {
	atts, err := s.ListAttachments(ctx, c.ID)
	if err != nil {
		return nil, httpx.Internal(err)
	}
	v := cipherView{Attachments: atts, BaseURL: h.baseURL()}
	acc := ua.access(c, cols, sc)
	if acc.ok() {
		v.Access = acc.best()
	} else {
		v.Access = flags{ReadOnly: true, HidePasswords: true}
	}
	if sc == scopeAdmin {
		v.CollectionIDs = ua.writableCurrentCollections(c, cols, scopeAdmin)
		if c.OrgID != nil {
			// Members with organization-wide authority are also told about
			// the members' My Items collections the cipher is in.
			if m := ua.Members[*c.OrgID]; m != nil && canEditAny(m) {
				for _, col := range cols {
					if col.Default && !containsStr(v.CollectionIDs, col.ID) {
						v.CollectionIDs = append(v.CollectionIDs, col.ID)
					}
				}
			}
		}
	} else {
		v.CollectionIDs = ua.visibleCollections(c, cols, scopeUser)
	}
	if v.FolderID, err = s.GetCipherFolder(ctx, c.ID, ua.UserID); err != nil {
		return nil, httpx.Internal(err)
	}
	if v.Favorite, err = s.IsFavorite(ctx, c.ID, ua.UserID); err != nil {
		return nil, httpx.Internal(err)
	}
	if v.ArchivedAt, err = s.GetArchivedAt(ctx, c.ID, ua.UserID); err != nil {
		return nil, httpx.Internal(err)
	}
	return cipherJSON(c, v), nil
}

func containsStr(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// affectedUsers returns the users whose vault contains c: the owner of a
// personal cipher, or every confirmed member who can reach an organization
// cipher in their own vault.
func affectedUsers(ctx context.Context, s *store.Store, c *model.Cipher) ([]string, error) {
	if c.UserID != nil {
		return []string{*c.UserID}, nil
	}
	if c.OrgID == nil {
		return nil, nil
	}
	members, err := loadOrgAccess(ctx, s, *c.OrgID)
	if err != nil {
		return nil, err
	}
	links, err := s.CollectionsOfCipher(ctx, c.ID)
	if err != nil {
		return nil, err
	}
	var out []string
	for uid, ua := range members {
		if ua.access(c, ua.cipherCols(links), scopeUser).ok() {
			out = append(out, uid)
		}
	}
	return out, nil
}

func union(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range [][]string{a, b} {
		for _, v := range l {
			if !seen[v] {
				seen[v] = true
				out = append(out, v)
			}
		}
	}
	return out
}

// touch bumps the revision date of users so their clients sync.
func (h *handler) touch(ctx context.Context, s *store.Store, users []string) error {
	return s.TouchUsers(ctx, users, h.d.Now())
}

func deviceID(r *http.Request) string {
	if d := auth.Device(r.Context()); d != nil {
		return d.ID
	}
	return ""
}

func (h *handler) notifyCipher(r *http.Request, t app.UpdateType, c *model.Cipher, users []string, collectionIDs []string) {
	org := ""
	if c.OrgID != nil {
		org = *c.OrgID
	}
	h.d.Notifier.CipherUpdate(r.Context(), t, c.ID, users, org, collectionIDs, c.UpdatedAt, deviceID(r))
}

func (h *handler) notifyUser(r *http.Request, t app.UpdateType, userID string) {
	h.d.Notifier.UserUpdate(r.Context(), t, userID, h.d.Now(), deviceID(r))
}

// Event types (Bitwarden EventType).
const (
	evCipherCreated            = 1100
	evCipherUpdated            = 1101
	evCipherDeleted            = 1102
	evCipherAttachmentCreated  = 1103
	evCipherAttachmentDeleted  = 1104
	evCipherShared             = 1105
	evCipherUpdatedCollections = 1106
	evCipherSoftDeleted        = 1115
	evCipherRestored           = 1116
	evOrganizationPurgedVault  = 1601
)

// event logs an organization audit event for an organization cipher.
func (h *handler) event(r *http.Request, typ int, c *model.Cipher) {
	if c.OrgID == nil {
		return
	}
	h.logEvent(r, typ, *c.OrgID, c.ID)
}

func (h *handler) logEvent(r *http.Request, typ int, orgID, cipherID string) {
	e := app.Event{Type: typ, OrgID: orgID, CipherID: cipherID, ActingUserID: auth.User(r.Context()).ID}
	if d := auth.Device(r.Context()); d != nil {
		e.DeviceType = d.Type
	}
	if ip, ok := httpx.ClientIP(r.Context()); ok {
		e.IP = ip
	}
	h.d.Hooks.Events().Log(r.Context(), e)
}

// markCipherFiles marks the attachment directories of ciphers a
// transaction is deleting (app.Removal). Call it inside that transaction
// once nothing can refuse any more; Done after the commit, Cancel on any
// error. afterCipherFilesMarked lets tests fail the transaction there.
func (h *handler) markCipherFiles(ids ...string) (*app.Removal, error) {
	rm := h.d.PrepareRemoval(storage.Attachments, ids...)
	if f := afterCipherFilesMarked.Load(); f != nil {
		if err := (*f)(); err != nil {
			return rm, err
		}
	}
	return rm, nil
}

// Test seams (set through export_test.go; atomic because requests run on
// their own goroutines). beforeStampCheck runs inside the write transaction
// right before the stamp check, to change the stamp "after authentication";
// afterRotationListing runs between a rotation's listings and its write
// transaction, to let another session change the vault there.
var (
	beforeStampCheck     atomic.Pointer[func(tx *store.Store, userID string)]
	afterRotationListing atomic.Pointer[func(userID string)]
	// afterCipherFilesMarked runs in a deleting transaction after the
	// attachment directories were marked and may fail it.
	afterCipherFilesMarked atomic.Pointer[func() error]
	// beforeTrashPurge runs in the trash purge job between listing a
	// cipher and deleting it.
	beforeTrashPurge atomic.Pointer[func(cipherID string)]
	// beforeAccessTx runs when a write that decides on organization access
	// is about to start its transaction, to change a membership "while the
	// request is under way".
	beforeAccessTx atomic.Pointer[func(userID string)]
	// afterUploadTx replaces the result of the legacy upload transaction,
	// to report a failure for a transaction that committed (a commit whose
	// outcome is unknown).
	afterUploadTx atomic.Pointer[func(err error) error]
	// beforeUploadClaim runs when the file of an announced attachment is
	// staged and its upload is about to be claimed, with the staged size.
	beforeUploadClaim atomic.Pointer[func(size int64)]
	// afterClaimTx replaces the result of the transaction that claims the
	// upload of an announced attachment.
	afterClaimTx atomic.Pointer[func(err error) error]
)

// requireStamp fails with 401 when the user's security stamp changed since
// the request authenticated (a key rotation, password or KDF change finished
// in between). It runs in the transaction that writes user-owned items: the
// item would be encrypted with a user key that no longer exists.
func requireStamp(ctx context.Context, tx *store.Store, u *model.User) error {
	if f := beforeStampCheck.Load(); f != nil {
		(*f)(tx, u.ID)
	}
	if err := tx.RequireStamp(ctx, u.ID, u.SecurityStamp); err != nil {
		if errors.Is(err, store.ErrStaleStamp) {
			return httpx.Unauthorized("The session is no longer valid, log in again.")
		}
		return err
	}
	return nil
}

// txError passes client errors through and wraps everything else as a 500.
func txError(err error) error {
	if err == nil {
		return nil
	}
	var he *httpx.Error
	if errors.As(err, &he) {
		return he
	}
	return httpx.Internal(err)
}

// listJSON is the Bitwarden list envelope.
func listJSON(data any) map[string]any {
	return map[string]any{"data": data, "object": "list", "continuationToken": nil}
}

// userDeleteCleanup marks the attachment directories of the user's
// personal ciphers inside the delete transaction; they are removed after it
// committed (the rows go with the user through foreign keys). Removing them
// earlier would lose them for good when the deletion is refused or rolled
// back.
func (h *handler) userDeleteCleanup(ctx context.Context, tx *store.Store, u *model.User) (*app.Removal, error) {
	ids, err := tx.CipherIDsWithAttachments(ctx, u.ID, "")
	if err != nil {
		return nil, fmt.Errorf("list attachment ciphers: %w", err)
	}
	return h.d.PrepareRemoval(storage.Attachments, ids...), nil
}

// sweepRemovals finishes attachment removals left by a crash or a failed
// removal (app.Deps.SweepRemovals): only marked directories whose cipher
// is gone are removed.
func (h *handler) sweepRemovals(ctx context.Context, grace time.Duration) error {
	return h.d.SweepRemovals(ctx, storage.Attachments, grace, func(ctx context.Context, id string) (bool, error) {
		_, err := h.d.Store.GetCipher(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	})
}

// purgeTrash permanently deletes ciphers that have been in the trash longer
// than the configured number of days.
func (h *handler) purgeTrash(ctx context.Context) error {
	cutoff := h.d.Now().Add(-time.Duration(h.trashDays) * 24 * time.Hour)
	cs, err := h.d.Store.ListDeletedCiphersBefore(ctx, cutoff)
	if err != nil {
		return err
	}
	for _, c := range cs {
		if f := beforeTrashPurge.Load(); f != nil {
			(*f)(c.ID)
		}
		var rm *app.Removal
		err := h.d.Store.Tx(ctx, func(tx *store.Store) error {
			// The list is stale by now: the cipher may have been restored
			// (or trashed again later) meanwhile. Decide on the current row.
			cur, err := tx.GetCipher(ctx, c.ID)
			if errors.Is(err, store.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			if cur.DeletedAt == nil || !cur.DeletedAt.Before(cutoff) {
				return nil
			}
			users, err := affectedUsers(ctx, tx, cur)
			if err != nil {
				return err
			}
			if rm, err = h.markCipherFiles(cur.ID); err != nil {
				return err
			}
			if err := tx.DeleteCipher(ctx, cur.ID); err != nil {
				return err
			}
			return tx.TouchUsers(ctx, users, h.d.Now())
		})
		if err != nil {
			rm.Cancel()
			return err
		}
		rm.Done()
	}
	return nil
}

// purgePendingAttachments removes announced attachments whose file did not
// arrive within the pending TTL (an upload that was abandoned), so they stop
// counting against the storage quota and showing up in the vault. A row is
// only deleted while it is still pending, so a file that completes while the
// job runs is kept.
func (h *handler) purgePendingAttachments(ctx context.Context) error {
	stale, err := h.d.Store.ListStalePendingAttachments(ctx, h.d.Now().Add(-h.pendingAttachmentTTL))
	if err != nil {
		return err
	}
	for _, p := range stale {
		c, err := h.d.Store.GetCipher(ctx, p.CipherID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			return err
		}
		var users []string
		deleted := false
		err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
			var err error
			if deleted, err = tx.DeletePendingAttachment(ctx, p.ID, p.CipherID); err != nil || !deleted {
				return err
			}
			if users, err = affectedUsers(ctx, tx, c); err != nil {
				return err
			}
			return tx.TouchUsers(ctx, users, h.d.Now())
		})
		if err != nil {
			return err
		}
		if !deleted {
			continue
		}
		// A partial file cannot exist (uploads are renamed into place), but
		// a failed validation may have left one; remove whatever is there.
		h.removeUpload(attachmentPath(p.CipherID, p.ID), 0)
		org := ""
		if c.OrgID != nil {
			org = *c.OrgID
		}
		h.d.Notifier.CipherUpdate(ctx, app.SyncCipherUpdate, c.ID, users, org, nil, h.d.Now(), "")
	}
	return nil
}
