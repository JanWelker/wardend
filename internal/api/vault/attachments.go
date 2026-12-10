package vault

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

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
	if strings.TrimSpace(req.FileName) == "" || len(req.FileName) > maxAttachmentName {
		return httpx.BadRequest("The FileName field is required.")
	}
	if strings.TrimSpace(req.Key) == "" || len(req.Key) > maxKeyFieldLen {
		return httpx.BadRequest("The Key field is required.")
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
	key := req.Key
	att := &model.Attachment{ID: newAttachmentID(), CipherID: c.ID, FileName: req.FileName, FileSize: size, AKey: &key}
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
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
	if _, err := h.d.Files.Size(storage.Attachments, attachmentPath(c.ID, att.ID)); err == nil {
		return httpx.NotFound("Attachment doesn't exist")
	}
	return httpx.JSON(w, map[string]any{
		"object": "attachment-fileUpload", "attachmentId": att.ID,
		"url": "/ciphers/" + c.ID + "/attachment/" + att.ID, "fileUploadType": 0,
	})
}

// multipartUpload streams the "data" part of a multipart body into the
// attachment file name and returns the size, the part's file name and the
// "key" field. At most limit bytes are accepted.
func (h *handler) multipartUpload(w http.ResponseWriter, r *http.Request, name string, limit int64) (written int64, partName, keyField string, err error) {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/form-data" {
		return 0, "", "", httpx.BadRequest("Invalid content.")
	}
	if limit < 0 {
		limit = 0
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit+maxMultipartOverhead)
	mr, err := r.MultipartReader()
	if err != nil {
		return 0, "", "", httpx.BadRequest("Invalid content.").WithErr(err)
	}
	var size int64 = -1
	var fileName, key string
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			h.removeUpload(name, size)
			return 0, "", "", uploadError(err)
		}
		switch p.FormName() {
		case "data":
			if size >= 0 {
				p.Close()
				h.removeUpload(name, size)
				return 0, "", "", httpx.BadRequest("Only one file may be uploaded.")
			}
			fileName = p.FileName()
			n, err := h.d.Files.Put(r.Context(), storage.Attachments, name, p, limit)
			p.Close()
			if err != nil {
				return 0, "", "", uploadError(err)
			}
			size = n
		case "key":
			b, err := io.ReadAll(io.LimitReader(p, maxKeyFieldLen+1))
			p.Close()
			if err != nil || len(b) > maxKeyFieldLen {
				h.removeUpload(name, size)
				return 0, "", "", httpx.BadRequest("Invalid attachment key.")
			}
			key = string(b)
		default:
			if _, err := io.Copy(io.Discard, io.LimitReader(p, maxMultipartOverhead)); err != nil {
				p.Close()
				h.removeUpload(name, size)
				return 0, "", "", uploadError(err)
			}
			p.Close()
		}
	}
	if size < 0 {
		return 0, "", "", httpx.BadRequest("No file was uploaded.")
	}
	return size, fileName, key, nil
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
	// An uploaded file is never replaced: the attachment row and its key
	// belong to that content.
	if _, err := h.d.Files.Size(storage.Attachments, name); err == nil {
		return httpx.BadRequest("The attachment was already uploaded.")
	}
	left, err := h.spaceLeft(ctx, h.d.Store, c, att.FileSize)
	if err != nil {
		return httpx.Internal(err)
	}
	limit := min(att.FileSize+uploadLeeway, h.d.Config.MaxAttachmentSize, left)
	size, _, _, err := h.multipartUpload(w, r, name, limit)
	if err != nil {
		return err
	}
	if size < att.FileSize-uploadLeeway || size > att.FileSize+uploadLeeway {
		h.removeUpload(name, size)
		_ = h.d.Store.DeleteAttachment(ctx, att.ID, c.ID)
		return httpx.BadRequest("Attachment size mismatch")
	}
	if size != att.FileSize {
		att.FileSize = size
		if err := h.d.Store.UpdateAttachment(ctx, att); err != nil {
			h.removeUpload(name, size)
			return httpx.Internal(err)
		}
	}
	return httpx.NoContent(w)
}

// legacy upload: the attachment row is created with the file.
func (h *handler) legacyUpload(w http.ResponseWriter, r *http.Request, _ *userAccess, c *model.Cipher, adjust int64) error {
	ctx := r.Context()
	left, err := h.spaceLeft(ctx, h.d.Store, c, adjust)
	if err != nil {
		return httpx.Internal(err)
	}
	if left <= 0 {
		return httpx.BadRequest("Attachment storage limit reached! Delete some attachments to free up space")
	}
	att := &model.Attachment{ID: newAttachmentID(), CipherID: c.ID}
	name := attachmentPath(c.ID, att.ID)
	size, fileName, key, err := h.multipartUpload(w, r, name, min(h.d.Config.MaxAttachmentSize, left))
	if err != nil {
		return err
	}
	if fileName == "" || len(fileName) > maxAttachmentName {
		h.removeUpload(name, size)
		return httpx.BadRequest("No filename provided")
	}
	if key == "" {
		h.removeUpload(name, size)
		return httpx.BadRequest("No attachment key provided")
	}
	att.FileName, att.FileSize, att.AKey = fileName, size, &key
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if err := h.checkAttachmentSpace(ctx, tx, c, size, adjust); err != nil {
			return err
		}
		return tx.CreateAttachment(ctx, att)
	})
	if err != nil {
		h.removeUpload(name, size)
		return txError(err)
	}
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
		if err := h.legacyUpload(w, r, ua, c, 0); err != nil {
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
	if err := h.legacyUpload(w, r, ua, c, old.FileSize); err != nil {
		return err
	}
	if err := h.d.Store.DeleteAttachment(ctx, old.ID, c.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return httpx.Internal(err)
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
		if err := h.d.Store.DeleteAttachment(ctx, att.ID, c.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return httpx.Internal(err)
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
