package vault

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/store"
)

// Attachments: the encrypted file lives in storage area "attachments" as
// <cipher id>/<attachment id>, both server-generated. The encrypted file
// name and the attachment key the client sends are opaque strings in the
// database only; they never reach the file system.

const (
	// uploadLeeway is the deviation between the announced (v2) and the
	// uploaded size upstream accepts.
	uploadLeeway = 1 << 20
	// downloadTokenTTL bounds how long a signed download URL works.
	downloadTokenTTL = time.Minute
	// maxMultipartOverhead covers boundaries and the small form fields.
	maxMultipartOverhead = 64 << 10
	maxKeyFieldLen       = 10_000
)

type fileDownloadClaims struct {
	auth.Base
	FileID string `json:"file_id"`
}

func newAttachmentID() string { return hex.EncodeToString(crypto.RandomBytes(16)) }

func attachmentPath(cipherID, id string) string { return cipherID + "/" + id }

// checkAttachmentSpace fails when size more bytes do not fit in the
// attachment storage of the cipher's owner; adjust credits bytes already
// counted (a v2 attachment's announced size, a replaced attachment).
func (h *handler) checkAttachmentSpace(ctx context.Context, s *store.Store, c *model.Cipher, size, adjust int64) error {
	var limit, used int64
	var err error
	switch {
	case c.UserID != nil:
		limit = h.d.Config.UserAttachmentLimit
		if limit == 0 {
			return nil
		}
		used, err = s.AttachmentSizeByUser(ctx, *c.UserID)
	case c.OrgID != nil:
		limit = h.orgAttachmentLimit
		if limit == 0 {
			return nil
		}
		used, err = s.AttachmentSizeByOrg(ctx, *c.OrgID)
	default:
		return httpx.BadRequest("Cipher is neither owned by a user nor an organization")
	}
	if err != nil {
		return err
	}
	left := limit - used + adjust
	if left <= 0 {
		return httpx.BadRequest("Attachment storage limit reached! Delete some attachments to free up space")
	}
	if size > left {
		return httpx.BadRequest("Attachment storage limit exceeded with this file")
	}
	return nil
}

// spaceLeft returns how many bytes may still be stored for the cipher's
// owner (math.MaxInt64-ish when unlimited), crediting adjust.
func (h *handler) spaceLeft(ctx context.Context, s *store.Store, c *model.Cipher, adjust int64) (int64, error) {
	var limit, used int64
	var err error
	switch {
	case c.UserID != nil:
		limit = h.d.Config.UserAttachmentLimit
		if limit > 0 {
			used, err = s.AttachmentSizeByUser(ctx, *c.UserID)
		}
	case c.OrgID != nil:
		limit = h.orgAttachmentLimit
		if limit > 0 {
			used, err = s.AttachmentSizeByOrg(ctx, *c.OrgID)
		}
	}
	if err != nil {
		return 0, err
	}
	if limit == 0 {
		return 1 << 62, nil
	}
	return limit - used + adjust, nil
}

// quotaFor is the attachment storage limit of the cipher's owner, 0 when
// unlimited.
func (h *handler) quotaFor(c *model.Cipher) int64 {
	switch {
	case c.UserID != nil:
		return h.d.Config.UserAttachmentLimit
	case c.OrgID != nil:
		return h.orgAttachmentLimit
	}
	return 0
}

// checkQuotaTx is the authoritative quota check, run inside the transaction
// that records an upload's real size: it fails when the owner of cipherID
// would hold more than its limit after delta more bytes. The cipher is read
// again in tx so an ownership change since the request started is seen, and
// the transaction (BEGIN IMMEDIATE) serialises concurrent uploads, so every
// check sees the sizes the others committed.
func (h *handler) checkQuotaTx(ctx context.Context, tx *store.Store, cipherID string, delta int64) error {
	c, err := tx.GetCipher(ctx, cipherID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errNoCipher()
		}
		return err
	}
	limit := h.quotaFor(c)
	if limit == 0 {
		return nil
	}
	var used int64
	if c.UserID != nil {
		used, err = tx.AttachmentSizeByUser(ctx, *c.UserID)
	} else {
		used, err = tx.AttachmentSizeByOrg(ctx, *c.OrgID)
	}
	if err != nil {
		return err
	}
	if used+delta > limit {
		return httpx.BadRequest("Attachment storage limit exceeded with this file")
	}
	return nil
}

// recheckCipher repeats an attachment route's access check inside its write
// transaction, on access loaded there (accessTx): the first check ran before
// the request body was read, and an upload can take long. It answers like
// the first check (deny) when the caller lost the right meanwhile.
func (h *handler) recheckCipher(ctx context.Context, tx *store.Store, ua *userAccess, cipherID string, sc scope,
	ok func(cipherAccess) bool, deny error) (*model.Cipher, []colAccess, error) {
	c, cols, acc, err := h.loadCipher(ctx, tx, ua, cipherID, sc)
	if err != nil {
		return nil, nil, err
	}
	if !ok(acc) {
		return nil, nil, deny
	}
	return c, cols, nil
}

func errNotWritable() error { return httpx.BadRequest("Cipher is not write accessible") }

// adminScopeFor is the scope of a route that does not say which one it is:
// the member's own authority decides.
func adminScopeFor(ua *userAccess, c *model.Cipher) scope {
	if c.OrgID != nil {
		if m := ua.Members[*c.OrgID]; m != nil && canEditAny(m) {
			return scopeAdmin
		}
	}
	return scopeUser
}

func (h *handler) notifyAttachmentChange(ctx context.Context, r *http.Request, c *model.Cipher, ev int) error {
	var users []string
	err := h.d.Store.Tx(ctx, func(tx *store.Store) error {
		var err error
		if users, err = affectedUsers(ctx, tx, c); err != nil {
			return err
		}
		return h.touch(ctx, tx, users)
	})
	if err != nil {
		return err
	}
	h.notifyCipher(r, app.SyncCipherUpdate, c, users, nil)
	h.event(r, ev, c)
	return nil
}

// POST /api/ciphers/{id}/attachment/v2: announce an upload; the client then
// posts the file to the returned url.
func (h *handler) attachmentV2(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Key          string               `json:"key"`
		FileName     string               `json:"fileName"`
		FileSize     httpx.NumberOrString `json:"fileSize"`
		AdminRequest *bool                `json:"adminRequest"`
		// LastKnownRevisionDate is the revision the client's copy of the
		// cipher has; a newer stored revision refuses the announce.
		LastKnownRevisionDate *string `json:"lastKnownRevisionDate"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	size, err := parseSize(string(req.FileSize))
	if err != nil {
		return err
	}
	if size > h.d.Config.MaxAttachmentSize {
		return httpx.BadRequest("Max file size is " + displaySize(h.d.Config.MaxAttachmentSize) + ".")
	}
	if strings.TrimSpace(req.FileName) == "" {
		return httpx.BadRequest("The FileName field is required.")
	}
	if !accounts.ValidEncString(req.FileName, maxAttachmentName) {
		return httpx.BadRequest("The FileName field is not a valid encrypted string.")
	}
	if strings.TrimSpace(req.Key) == "" {
		return httpx.BadRequest("The Key field is required.")
	}
	if !accounts.ValidEncString(req.Key, maxKeyFieldLen) {
		return httpx.BadRequest("The Key field is not a valid encrypted string.")
	}
	sc := scopeUser
	if req.AdminRequest != nil && *req.AdminRequest {
		sc = scopeAdmin
	}
	ctx := r.Context()
	ua, err := h.userAccess(ctx, auth.User(ctx).ID)
	if err != nil {
		return err
	}
	c, cols, acc, err := h.loadCipher(ctx, h.d.Store, ua, r.PathValue("id"), sc)
	if err != nil {
		return err
	}
	if !acc.writable() {
		return httpx.BadRequest("Cipher is not write accessible")
	}
	if err := checkStaleRevision(c, req.LastKnownRevisionDate, false); err != nil {
		return err
	}
	key := req.Key
	now := h.d.Now()
	// UploadedAt stays nil until the file arrives and is validated.
	att := &model.Attachment{ID: newAttachmentID(), CipherID: c.ID, FileName: req.FileName, FileSize: size, AKey: &key, CreatedAt: &now}
	err = h.accessTx(ctx, ua.UserID, &ua, func(tx *store.Store) error {
		var err error
		if c, cols, err = h.recheckCipher(ctx, tx, ua, c.ID, sc, cipherAccess.writable, errNotWritable()); err != nil {
			return err
		}
		if err := h.checkAttachmentSpace(ctx, tx, c, size, 0); err != nil {
			return err
		}
		return tx.CreateAttachment(ctx, att)
	})
	if err != nil {
		return txError(err)
	}
	if err := h.notifyAttachmentChange(ctx, r, c, evCipherAttachmentCreated); err != nil {
		return httpx.Internal(err)
	}
	resp, err := h.cipherResponse(ctx, h.d.Store, ua, c, cols, sc)
	if err != nil {
		return err
	}
	out := map[string]any{
		"object":         "attachment-fileUpload",
		"attachmentId":   att.ID,
		"url":            "/ciphers/" + c.ID + "/attachment/" + att.ID,
		"fileUploadType": 0,
	}
	if sc == scopeAdmin {
		out["cipherMiniResponse"] = cipherMini(resp)
		out["cipherResponse"] = nil
	} else {
		out["cipherResponse"] = resp
		out["cipherMiniResponse"] = nil
	}
	return httpx.JSON(w, out)
}

// checkStaleRevision refuses a write from a client whose copy of the cipher is
// older than the stored one, with the tolerance and the error of the cipher
// update paths (preCheck). A client that sends no date is not checked, as
// upstream. strict (multipart form fields) answers 400 for an unparseable date
// like upstream; JSON dates are ignored when unparseable, as preCheck does.
func checkStaleRevision(c *model.Cipher, last *string, strict bool) error {
	if last == nil {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, *last)
	if err != nil {
		if strict {
			return httpx.BadRequest("Invalid lastKnownRevisionDate format.")
		}
		return nil
	}
	if c.UpdatedAt.Sub(t) > time.Second {
		return errStale
	}
	return nil
}

func parseSize(s string) (int64, error) {
	var n int64
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 18 {
		return 0, httpx.BadRequest("Invalid file size.")
	}
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return 0, httpx.BadRequest("Attachment size can't be negative")
		}
		n = n*10 + int64(ch-'0')
	}
	return n, nil
}

// GET /api/ciphers/{id}/attachment/{attachmentId}/renew: the upload URL
// again, for an announced attachment whose file is not there yet.
func (h *handler) renewAttachment(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	ua, err := h.userAccess(ctx, auth.User(ctx).ID)
	if err != nil {
		return err
	}
	c, _, acc, err := h.loadCipher(ctx, h.d.Store, ua, r.PathValue("id"), scopeUser)
	if err != nil {
		return err
	}
	if !acc.writable() {
		return errNoCipher()
	}
	att, err := h.d.Store.GetAttachment(ctx, r.PathValue("attachmentId"), c.ID)
	if err != nil {
		return httpx.NotFound("Attachment doesn't exist")
	}
	if att.UploadedAt != nil {
		// Upstream: only an attachment that is not validated yet can be renewed.
		return httpx.NotFound("Attachment doesn't exist")
	}
	return httpx.JSON(w, map[string]any{
		"object": "attachment-fileUpload", "attachmentId": att.ID,
		"url": "/ciphers/" + c.ID + "/attachment/" + att.ID, "fileUploadType": 0,
	})
}

// multipartUpload stages the "data" part of a multipart body for the
// attachment file name and returns the staged file, the part's file name
// and the "key" field. At most limit bytes are accepted. The file takes its
// name only when the caller commits it, after the upload is recorded in the
// database; on every error the staged file is already discarded.
func (h *handler) multipartUpload(w http.ResponseWriter, r *http.Request, name string, limit int64) (staged *storage.Staged, partName, keyField string, lastKnown *string, err error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" {
		return nil, "", "", nil, httpx.BadRequest("Invalid content.")
	}
	if limit < 0 {
		limit = 0
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit+maxMultipartOverhead)
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, "", "", nil, httpx.BadRequest("Invalid content.").WithErr(err)
	}
	var st *storage.Staged
	fail := func(err error) (*storage.Staged, string, string, *string, error) {
		st.Discard()
		return nil, "", "", nil, err
	}
	var fileName, key string
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fail(uploadError(err))
		}
		switch p.FormName() {
		case "data":
			if st != nil {
				p.Close()
				return fail(httpx.BadRequest("Only one file may be uploaded."))
			}
			fileName = rawPartFileName(p)
			st, err = h.d.Files.Stage(r.Context(), storage.Attachments, name, p, limit)
			p.Close()
			if err != nil {
				return fail(uploadError(err))
			}
		case "key":
			b, err := io.ReadAll(io.LimitReader(p, maxKeyFieldLen+1))
			p.Close()
			if err != nil || len(b) > maxKeyFieldLen {
				return fail(httpx.BadRequest("Invalid attachment key."))
			}
			key = string(b)
		case "lastKnownRevisionDate":
			b, err := io.ReadAll(io.LimitReader(p, 64+1))
			p.Close()
			if err != nil || len(b) > 64 {
				return fail(httpx.BadRequest("Invalid lastKnownRevisionDate format."))
			}
			v := string(b)
			lastKnown = &v
		default:
			if _, err := io.Copy(io.Discard, io.LimitReader(p, maxMultipartOverhead)); err != nil {
				p.Close()
				return fail(uploadError(err))
			}
			p.Close()
		}
	}
	if st == nil {
		return nil, "", "", nil, httpx.BadRequest("No file was uploaded.")
	}
	return st, fileName, key, lastKnown, nil
}

// rawPartFileName returns the filename parameter of the part as sent.
// multipart.Part.FileName applies filepath.Base, which would cut an
// encrypted name (base64 contains "/") at its last slash.
func rawPartFileName(p *multipart.Part) string {
	_, params, err := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
	if err != nil {
		return p.FileName()
	}
	return params["filename"]
}

func (h *handler) removeUpload(name string, size int64) {
	if size >= 0 {
		if err := h.d.Files.Delete(storage.Attachments, name); err != nil {
			h.d.Log.Warn("removing upload failed", "err", err)
		}
	}
}

func uploadError(err error) error {
	var mbe *http.MaxBytesError
	if errors.Is(err, storage.ErrTooLarge) || errors.As(err, &mbe) {
		return &httpx.Error{Status: http.StatusRequestEntityTooLarge, Message: "Attachment is too large or exceeds the storage limit.", Err: err}
	}
	return httpx.BadRequest("Upload failed.").WithErr(err)
}

// POST /api/ciphers/{id}/attachment/{attachmentId}: the file of an
// announced (v2) attachment.
func (h *handler) uploadAttachmentData(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	ua, err := h.userAccess(ctx, auth.User(ctx).ID)
	if err != nil {
		return err
	}
	c, err := h.d.Store.GetCipher(ctx, r.PathValue("id"))
	if err != nil {
		return errNoCipher()
	}
	sc := adminScopeFor(ua, c)
	c, _, acc, err := h.loadCipher(ctx, h.d.Store, ua, c.ID, sc)
	if err != nil {
		return err
	}
	if !acc.writable() {
		return httpx.BadRequest("Cipher is not write accessible")
	}
	att, err := h.d.Store.GetAttachment(ctx, r.PathValue("attachmentId"), c.ID)
	if err != nil {
		return httpx.NotFound("Attachment doesn't exist")
	}
	name := attachmentPath(c.ID, att.ID)
	// Uploads of one attachment are serialised in this process, so the
	// "already uploaded" check and the write are one step and an uploaded file
	// is never replaced (the attachment row and its key belong to that
	// content). The lock does not reach other instances sharing the database:
	// there the winner is decided by MarkAttachmentUploaded below, and a
	// loser leaves the attachment and its file alone.
	unlock := h.uploadLocks.lock(name)
	defer unlock()
	// Read the row again under the lock: it may have been deleted or
	// uploaded meanwhile.
	if att, err = h.d.Store.GetAttachment(ctx, att.ID, c.ID); err != nil {
		return httpx.NotFound("Attachment doesn't exist")
	}
	if att.UploadedAt != nil {
		return httpx.BadRequest("The attachment was already uploaded.")
	}
	left, err := h.spaceLeft(ctx, h.d.Store, c, att.FileSize)
	if err != nil {
		return httpx.Internal(err)
	}
	limit := min(att.FileSize+uploadLeeway, h.d.Config.MaxAttachmentSize, left)
	if h.quotaFor(c) > 0 {
		// Deliberately stricter than upstream: with a storage limit the
		// file may not exceed the announced size, which the quota was
		// checked against. Clients announce the exact encrypted size.
		limit = min(limit, att.FileSize)
	}
	st, _, _, _, err := h.multipartUpload(w, r, name, limit)
	if err != nil {
		return err
	}
	// The file is staged, not at its name: of several uploads of this
	// attachment (another instance on the same database) only the one whose
	// claim below succeeds moves its file into place, so the stored bytes are
	// always those of the recorded upload.
	size := st.Size()
	if f := beforeUploadClaim.Load(); f != nil {
		(*f)(size)
	}
	if size < att.FileSize-uploadLeeway || size > att.FileSize+uploadLeeway {
		st.Discard()
		h.dropFailedUpload(ctx, att, name, size)
		return httpx.BadRequest("Attachment size mismatch")
	}
	// Record the real size and re-check the quota with it in one
	// transaction; the announce-time check only saw the announced size.
	// Setting uploaded_at is the commit point: only the upload whose UPDATE
	// matches a still-pending attachment has uploaded it.
	won := false
	at := h.d.Now()
	err = h.accessTx(ctx, ua.UserID, &ua, func(tx *store.Store) error {
		if _, _, err := h.recheckCipher(ctx, tx, ua, c.ID, sc, cipherAccess.writable, errNotWritable()); err != nil {
			return err
		}
		cur, err := tx.GetAttachment(ctx, att.ID, c.ID)
		if err != nil {
			return err
		}
		if cur.UploadedAt != nil {
			return nil
		}
		if err := h.checkQuotaTx(ctx, tx, c.ID, size-cur.FileSize); err != nil {
			return err
		}
		won, err = tx.MarkAttachmentUploaded(ctx, att.ID, c.ID, size, at)
		return err
	})
	if f := afterClaimTx.Load(); f != nil {
		err = (*f)(err)
	}
	if err != nil {
		var he *httpx.Error
		switch {
		case errors.Is(err, store.ErrNotFound):
			// Deleted while the file was streaming.
			st.Discard()
			return httpx.NotFound("Attachment doesn't exist")
		case errors.As(err, &he):
			// Over quota: drop the attachment like a size mismatch.
			st.Discard()
			h.dropFailedUpload(ctx, att, name, size)
			return he
		}
		// The commit may have happened (an unknown outcome). When the row
		// records an upload of this size, it may be this one: the file is
		// placed unless a file is there already, which a claimed upload
		// of another request replaces when it moves its own file in.
		if cur, gerr := h.d.Store.GetAttachment(ctx, att.ID, c.ID); gerr == nil && cur.UploadedAt != nil && cur.FileSize == size {
			if perr := st.CommitIfAbsent(); perr != nil && !errors.Is(perr, storage.ErrExists) {
				h.d.Log.Warn("placing upload failed", "err", httpx.LogErr(perr))
			}
			st.Discard()
			h.removeIfAttachmentGone(ctx, att, name)
			return httpx.Internal(err)
		}
		st.Discard()
		h.dropFailedUpload(ctx, att, name, size)
		return httpx.Internal(err)
	}
	if !won {
		// Another upload got there first; its file and row stay.
		st.Discard()
		return httpx.BadRequest("The attachment was already uploaded.")
	}
	if err := st.Commit(); err != nil {
		st.Discard()
		// The row says uploaded but the file is not there: make the
		// attachment pending again, so the client can upload it again or
		// the pending-attachment job removes it.
		if _, rerr := h.d.Store.ReopenAttachmentUpload(ctx, att.ID, c.ID, at, size); rerr != nil {
			h.d.Log.Warn("reopening attachment upload failed", "err", httpx.LogErr(rerr))
		}
		return httpx.Internal(err)
	}
	// A deletion that committed after the claim may have looked for the
	// file before it was in place.
	h.removeIfAttachmentGone(ctx, att, name)
	return httpx.NoContent(w)
}

// removeIfAttachmentGone removes the file of att when its row no longer
// exists: called after a file was moved into place, for a deletion that
// committed in between and so found no file to remove.
func (h *handler) removeIfAttachmentGone(ctx context.Context, att *model.Attachment, name string) {
	if _, err := h.d.Store.GetAttachment(ctx, att.ID, att.CipherID); errors.Is(err, store.ErrNotFound) {
		h.removeUpload(name, 0)
	}
}

// dropFailedUpload removes the file and the pending row of an upload that
// failed validation. An attachment that another upload completed meanwhile
// is left alone, file included.
func (h *handler) dropFailedUpload(ctx context.Context, att *model.Attachment, name string, size int64) {
	ok, err := h.d.Store.DeletePendingAttachment(ctx, att.ID, att.CipherID)
	if err != nil {
		h.d.Log.Warn("removing attachment failed", "err", err)
		return
	}
	if ok {
		h.removeUpload(name, size)
		return
	}
	// The row is gone (deleted: nothing to protect) or was uploaded.
	if _, err := h.d.Store.GetAttachment(ctx, att.ID, att.CipherID); errors.Is(err, store.ErrNotFound) {
		h.removeUpload(name, size)
	}
}

// legacy upload: the attachment row is created with the file. When replace
// is set (sharing), that attachment row is deleted in the same transaction
// that creates the new one, so its size is credited exactly once even when
// two requests race to replace it.
//
// The access check of the caller (sc, ok) is repeated in the transaction
// that stores the attachment, on access loaded there.
func (h *handler) legacyUpload(w http.ResponseWriter, r *http.Request, ua **userAccess, sc scope, ok func(cipherAccess) bool,
	c *model.Cipher, replace *model.Attachment) error {
	ctx := r.Context()
	var adjust int64
	if replace != nil {
		adjust = replace.FileSize
	}
	left, err := h.spaceLeft(ctx, h.d.Store, c, adjust)
	if err != nil {
		return httpx.Internal(err)
	}
	if left <= 0 {
		return httpx.BadRequest("Attachment storage limit reached! Delete some attachments to free up space")
	}
	// The new attachment id is fresh, so no other upload competes for its
	// name; the file still takes its name only once the row exists.
	att := &model.Attachment{ID: newAttachmentID(), CipherID: c.ID}
	name := attachmentPath(c.ID, att.ID)
	st, fileName, key, lastKnown, err := h.multipartUpload(w, r, name, min(h.d.Config.MaxAttachmentSize, left))
	if err != nil {
		return err
	}
	size := st.Size()
	// Only a plain upload is checked: upstream does not check the share route.
	if replace == nil {
		if err := checkStaleRevision(c, lastKnown, true); err != nil {
			st.Discard()
			return err
		}
	}
	// Both are stored and synced as given, so they must be encrypted strings
	// (a plaintext name would mean a client leaked it). Rows that exist
	// already are not re-validated.
	if !accounts.ValidEncString(fileName, maxAttachmentName) {
		st.Discard()
		return httpx.BadRequest("No filename provided")
	}
	if key == "" {
		st.Discard()
		return httpx.BadRequest("No attachment key provided")
	}
	if !accounts.ValidEncString(key, maxKeyFieldLen) {
		st.Discard()
		return httpx.BadRequest("The attachment key is not a valid encrypted string.")
	}
	now := h.d.Now()
	att.FileName, att.FileSize, att.AKey, att.CreatedAt, att.UploadedAt = fileName, size, &key, &now, &now
	err = h.accessTx(ctx, (*ua).UserID, ua, func(tx *store.Store) error {
		if _, _, err := h.recheckCipher(ctx, tx, *ua, c.ID, sc, ok, errNotWritable()); err != nil {
			return err
		}
		if replace != nil {
			if err := tx.DeleteAttachment(ctx, replace.ID, c.ID); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return httpx.NotFound("Attachment doesn't exist")
				}
				return err
			}
		}
		if err := h.checkQuotaTx(ctx, tx, c.ID, size); err != nil {
			return err
		}
		return tx.CreateAttachment(ctx, att)
	})
	if f := afterUploadTx.Load(); f != nil {
		err = (*f)(err)
	}
	if err != nil {
		// The file is placed only when the row certainly exists: when the
		// commit failed with an unknown outcome it may.
		if _, gerr := h.d.Store.GetAttachment(ctx, att.ID, c.ID); gerr == nil {
			if perr := st.Commit(); perr != nil {
				h.d.Log.Warn("placing upload failed", "err", httpx.LogErr(perr))
			}
			h.removeIfAttachmentGone(ctx, att, name)
		}
		st.Discard()
		return txError(err)
	}
	if err := st.Commit(); err != nil {
		st.Discard()
		// The row exists without its file: remove the row again. Its id
		// is fresh, so no file of another upload is at its name.
		if derr := h.d.Store.DeleteAttachment(ctx, att.ID, c.ID); derr != nil && !errors.Is(derr, store.ErrNotFound) {
			h.d.Log.Warn("removing attachment without file failed", "err", httpx.LogErr(derr))
		}
		return httpx.Internal(err)
	}
	h.removeIfAttachmentGone(ctx, att, name)
	return nil
}

func (h *handler) uploadAttachmentLegacy(sc scope) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		ctx := r.Context()
		ua, err := h.userAccess(ctx, auth.User(ctx).ID)
		if err != nil {
			return err
		}
		c, cols, acc, err := h.loadCipher(ctx, h.d.Store, ua, r.PathValue("id"), sc)
		if err != nil {
			return err
		}
		if !acc.writable() {
			return httpx.BadRequest("Cipher is not write accessible")
		}
		if err := h.legacyUpload(w, r, &ua, sc, cipherAccess.writable, c, nil); err != nil {
			return err
		}
		if err := h.notifyAttachmentChange(ctx, r, c, evCipherAttachmentCreated); err != nil {
			return httpx.Internal(err)
		}
		resp, err := h.cipherResponse(ctx, h.d.Store, ua, c, cols, sc)
		if err != nil {
			return err
		}
		return httpx.JSON(w, resp)
	}
}

// POST /api/ciphers/{id}/attachment/{attachmentId}/share: replace an
// attachment with one re-encrypted for an organization (legacy sharing of
// ciphers with attachments). Unlike upstream the new file is stored before
// the old one is removed, so a failed upload loses nothing.
func (h *handler) shareAttachment(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	ua, err := h.userAccess(ctx, auth.User(ctx).ID)
	if err != nil {
		return err
	}
	c, cols, acc, err := h.loadCipher(ctx, h.d.Store, ua, r.PathValue("id"), scopeUser)
	if err != nil {
		return err
	}
	if !acc.writable() || !acc.deletable() {
		return httpx.BadRequest("Cipher is not write accessible")
	}
	old, err := h.d.Store.GetAttachment(ctx, r.PathValue("attachmentId"), c.ID)
	if err != nil {
		return httpx.NotFound("Attachment doesn't exist")
	}
	// Hold the old attachment's upload lock so a v2 upload of it cannot
	// complete while it is being replaced.
	unlock := h.uploadLocks.lock(attachmentPath(c.ID, old.ID))
	defer unlock()
	writableDeletable := func(a cipherAccess) bool { return a.writable() && a.deletable() }
	if err := h.legacyUpload(w, r, &ua, scopeUser, writableDeletable, c, old); err != nil {
		// The old row goes in the transaction that created the new one;
		// when that committed, its file goes too.
		h.removeIfAttachmentGone(ctx, old, attachmentPath(c.ID, old.ID))
		return err
	}
	h.removeUpload(attachmentPath(c.ID, old.ID), 0)
	if err := h.notifyAttachmentChange(ctx, r, c, evCipherAttachmentCreated); err != nil {
		return httpx.Internal(err)
	}
	resp, err := h.cipherResponse(ctx, h.d.Store, ua, c, cols, scopeUser)
	if err != nil {
		return err
	}
	return httpx.JSON(w, resp)
}

// GET /api/ciphers/{id}/attachment/{attachmentId}[/admin]: the attachment
// with a short-lived signed download URL.
func (h *handler) getAttachment(sc scope) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		ctx := r.Context()
		ua, err := h.userAccess(ctx, auth.User(ctx).ID)
		if err != nil {
			return err
		}
		c, err := h.d.Store.GetCipher(ctx, r.PathValue("id"))
		if err != nil {
			return errNoCipher()
		}
		cols, err := cipherCols(ctx, h.d.Store, ua, c)
		if err != nil {
			return httpx.Internal(err)
		}
		ok := ua.access(c, cols, scopeUser).ok()
		if sc == scopeAdmin {
			if c.OrgID == nil {
				return errNoCipher()
			}
			m := ua.Members[*c.OrgID]
			ok = ok || (m != nil && canEditAny(m) && ua.access(c, cols, scopeAdmin).writable())
		}
		if !ok {
			return errNoCipher()
		}
		att, err := h.d.Store.GetAttachment(ctx, r.PathValue("attachmentId"), c.ID)
		if err != nil {
			return httpx.NotFound("Attachment doesn't exist")
		}
		url, err := h.downloadURL(att)
		if err != nil {
			return httpx.Internal(err)
		}
		return httpx.JSON(w, attachmentJSON(att, url))
	}
}

// DownloadURL returns a short-lived signed URL for an attachment file. The
// emergency access module uses it for the grantor's attachments after it
// checked access itself.
func DownloadURL(d *app.Deps, a *model.Attachment) (string, error) {
	c := &fileDownloadClaims{FileID: a.ID}
	c.Subject = a.CipherID
	tok, err := d.Auth.Sign(auth.KindFileDownload, c, downloadTokenTTL)
	if err != nil {
		return "", err
	}
	return d.Config.Domain + "/attachments/" + a.CipherID + "/" + a.ID + "?token=" + tok, nil
}

// AttachmentJSON is the attachment response object with a signed URL.
func AttachmentJSON(d *app.Deps, a *model.Attachment) (map[string]any, error) {
	url, err := DownloadURL(d, a)
	if err != nil {
		return nil, err
	}
	return attachmentJSON(a, url), nil
}

func (h *handler) downloadURL(a *model.Attachment) (string, error) { return DownloadURL(h.d, a) }

// GET /attachments/{cipherId}/{attachmentId}?token=: the file itself. The
// token names exactly this cipher and attachment and expires quickly.
func (h *handler) downloadAttachment(w http.ResponseWriter, r *http.Request) error {
	cid, aid := r.PathValue("cipherId"), r.PathValue("attachmentId")
	var cl fileDownloadClaims
	if err := h.d.Auth.Verify(auth.KindFileDownload, r.URL.Query().Get("token"), &cl); err != nil {
		return httpx.NotFound("")
	}
	if !crypto.ConstantTimeEqual(cl.Subject, cid) || !crypto.ConstantTimeEqual(cl.FileID, aid) {
		return httpx.NotFound("")
	}
	ctx := r.Context()
	att, err := h.d.Store.GetAttachment(ctx, aid, cid)
	if err != nil {
		return httpx.NotFound("")
	}
	if att.UploadedAt == nil {
		// Announced, file never received: listed like upstream lists it,
		// but there is nothing to download.
		return httpx.NotFound("")
	}
	f, _, err := h.d.Files.Open(storage.Attachments, attachmentPath(att.CipherID, att.ID))
	if err != nil {
		return httpx.NotFound("")
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment")
	w.Header().Set("Cache-Control", "private, no-store")
	http.ServeContent(w, r, "", time.Time{}, f)
	return nil
}

func (h *handler) deleteAttachment(sc scope) httpx.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) error {
		ctx := r.Context()
		ua, err := h.userAccess(ctx, auth.User(ctx).ID)
		if err != nil {
			return err
		}
		c, cols, acc, err := h.loadCipher(ctx, h.d.Store, ua, r.PathValue("id"), sc)
		if err != nil {
			return err
		}
		if !acc.deletable() {
			return httpx.BadRequest("Cipher cannot be deleted by user")
		}
		att, err := h.d.Store.GetAttachment(ctx, r.PathValue("attachmentId"), c.ID)
		if err != nil {
			return httpx.NotFound("Attachment doesn't exist")
		}
		err = h.accessTx(ctx, ua.UserID, &ua, func(tx *store.Store) error {
			var err error
			if c, cols, err = h.recheckCipher(ctx, tx, ua, c.ID, sc, cipherAccess.deletable,
				httpx.BadRequest("Cipher cannot be deleted by user")); err != nil {
				return err
			}
			if err := tx.DeleteAttachment(ctx, att.ID, c.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			return nil
		})
		if err != nil {
			return txError(err)
		}
		h.removeUpload(attachmentPath(att.CipherID, att.ID), 0)
		if err := h.notifyAttachmentChange(ctx, r, c, evCipherAttachmentDeleted); err != nil {
			return httpx.Internal(err)
		}
		resp, err := h.cipherResponse(ctx, h.d.Store, ua, c, cols, sc)
		if err != nil {
			return err
		}
		return httpx.JSON(w, map[string]any{"cipher": resp})
	}
}
