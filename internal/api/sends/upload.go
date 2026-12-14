package sends

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/storage"
	"github.com/JanWelker/wardend/internal/store"
)

func filePath(sendID, fileID string) string { return sendID + "/" + fileID }

func newFileID() string { return strings.ToLower(crypto.RandomAlnum(32)) }

// fileData builds the stored data of a file send from the client's file
// object. validated is false until the upload finished.
func fileData(raw json.RawMessage, fileID string, size int64, validated bool) (string, error) {
	var m map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &m) != nil || m == nil {
		return "", httpx.BadRequest("Send data not provided")
	}
	m = lowerFirstKeysMap(m)
	if n, _ := m["fileName"].(string); n == "" {
		return "", httpx.BadRequest("Send data not provided")
	}
	if err := checkEncField(m, "fileName", "Send file name is not valid."); err != nil {
		return "", err
	}
	delete(m, "response")
	m["id"] = fileID
	m["size"] = size
	m["sizeName"] = displaySize(size)
	m["validated"] = validated
	b, _ := json.Marshal(m)
	return string(b), nil
}

func uploadResponse(s *model.Send, fileID string) map[string]any {
	return map[string]any{
		"fileUploadType": 0, // 0 = direct, 1 = Azure
		"object":         "send-fileUpload",
		"url":            "/sends/" + s.ID + "/file/" + fileID,
		"sendResponse":   ownerView(s),
	}
}

func (h *handler) createFileV2(w http.ResponseWriter, r *http.Request) error {
	var req sendRequest
	if err := httpx.DecodeJSON(w, r, h.d.Config.MaxJSONBody, &req); err != nil {
		return err
	}
	if req.Type != typeFile {
		return httpx.BadRequest("Send content is not a file")
	}
	length, err := parseFileLength(&req)
	if err != nil {
		return err
	}
	if length > h.d.Config.MaxSendFileSize {
		return httpx.BadRequest("Send storage limit exceeded with this file")
	}
	ctx := r.Context()
	u := auth.User(ctx)
	s := h.newSend(u.ID, typeFile)
	if err := h.apply(&req, s, true); err != nil {
		return err
	}
	if err := h.enforcePolicy(ctx, u.ID, s); err != nil {
		return err
	}
	fileID := newFileID()
	if s.Data, err = fileData(req.File, fileID, length, false); err != nil {
		return err
	}
	s.FileSize, s.FilePending = length, true
	// Quota check and insert in one transaction, so parallel creations
	// cannot both fit into the last bytes.
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		limit, err := h.uploadLimit(ctx, tx, u.ID)
		if err != nil {
			return err
		}
		if err := fileSizeErr(length, limit); err != nil {
			return err
		}
		if err := requireStamp(ctx, tx, u); err != nil {
			return err
		}
		return tx.CreateSend(ctx, s)
	})
	if err != nil {
		return asHTTP(err)
	}
	h.touch(ctx, s, app.SyncSendCreate, deviceID(ctx))
	return httpx.JSON(w, uploadResponse(s, fileID))
}

// afterUploadTxSeam is a test seam (export_test.go): it replaces the result
// of an upload's write transaction, to report a failure for a transaction
// that committed (a commit whose outcome is unknown).
var afterUploadTxSeam atomic.Pointer[func(err error) error]

// beforeFileClaim is a test seam (export_test.go): it runs when the file of
// a v2 upload is staged and the upload is about to be recorded, with the
// staged size.
var beforeFileClaim atomic.Pointer[func(size int64)]

func afterUploadTx(err error) error {
	if f := afterUploadTxSeam.Load(); f != nil {
		return (*f)(err)
	}
	return err
}

// beforeStampCheck is a test seam (export_test.go): it runs inside the write
// transaction right before the stamp check, to change the stamp "after
// authentication".
var beforeStampCheck atomic.Pointer[func(tx *store.Store, userID string)]

// requireStamp fails with 401 when the user's security stamp changed since the
// request authenticated (a key rotation finished in between): a Send written
// now would carry a key wrapped with the old user key. It runs in the
// transaction of the write.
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

func asHTTP(err error) error {
	var he *httpx.Error
	if errors.As(err, &he) {
		return he
	}
	return httpx.Internal(err)
}

func (h *handler) renewUpload(w http.ResponseWriter, r *http.Request) error {
	s, err := h.requireSend(r)
	if err != nil {
		return err
	}
	meta := fileMetaOf(parseData(s.Data))
	if s.Type != typeFile || meta.ID != r.PathValue("file_id") || meta.Validated || !s.FilePending {
		return errNotFound
	}
	return httpx.JSON(w, uploadResponse(s, meta.ID))
}

// streamPart stages the multipart part for the send's file path. The file
// takes its name only when the caller commits it, after the send records
// the upload.
func (h *handler) streamPart(ctx context.Context, part io.Reader, sendID, fileID string, limit int64) (*storage.Staged, error) {
	st, err := h.d.Files.Stage(ctx, storage.Sends, filePath(sendID, fileID), part, limit)
	if errors.Is(err, storage.ErrTooLarge) {
		return nil, httpx.BadRequest("Send file size does not match.")
	}
	if err != nil {
		return nil, httpx.Internal(err)
	}
	return st, nil
}

// removeIfSendGone removes the file of a send whose row no longer exists:
// called after the file was moved into place, for a deletion that committed
// in between and so found no file to remove.
func (h *handler) removeIfSendGone(ctx context.Context, sendID, fileID string) {
	if _, err := h.d.Store.GetSend(ctx, sendID); errors.Is(err, store.ErrNotFound) {
		_ = h.d.Files.Delete(storage.Sends, filePath(sendID, fileID))
	}
}

// nextPart returns the next multipart part named name, skipping others.
func nextPart(mr *multipart.Reader, name string) (*multipart.Part, error) {
	for {
		p, err := mr.NextPart()
		if err != nil {
			return nil, httpx.BadRequest("Invalid multipart request.").WithErr(err)
		}
		if p.FormName() == name {
			return p, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(p, 1<<20)) // skipping an unwanted part; a read error surfaces on NextPart
	}
}

// upload receives the file of a file send created with /file/v2. The send is
// bound to exactly one file id chosen by the server, the file can be
// uploaded once, and its size must match what was announced (+-1 MiB, or
// -1 MiB/+0 when a per-user quota is configured).
// Anything else removes the send, like upstream, so a bad upload cannot leave
// a half-usable send behind.
// undoSend drops a Send whose file upload failed, also when the client that
// caused the failure has gone (see app.Compensate).
func (h *handler) undoSend(ctx context.Context, s *model.Send) {
	app.Compensate(ctx, h.d.Log, "remove send after a failed upload", func(ctx context.Context) error {
		return h.removeSend(ctx, s, deviceID(ctx))
	})
}

func (h *handler) upload(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	id, fileID := r.PathValue("id"), r.PathValue("file_id")
	if !crypto.IsUUID(id) {
		return errNotFound
	}
	unlock := h.locks.lock(id)
	defer unlock()

	s, err := h.requireSend(r)
	if err != nil {
		return err
	}
	if s.Type != typeFile {
		return httpx.BadRequest("Send is not a file type send.")
	}
	if err := h.enforcePolicy(ctx, s.UserID, s); err != nil {
		return err
	}
	meta := fileMetaOf(parseData(s.Data))
	if meta.ID == "" || meta.ID != fileID {
		return httpx.BadRequest("Send file does not match send data.")
	}
	if _, err := h.d.Files.Size(storage.Sends, filePath(s.ID, meta.ID)); err == nil || meta.Validated || !s.FilePending {
		return httpx.BadRequest("File has already been uploaded.")
	}

	// The quota was checked against the announced size when the send was
	// created. With a quota configured the upload may not exceed that size
	// (no upward leeway), so announcing 1 byte and uploading 1 MiB cannot
	// slip past it; without a quota upstream's +-1 MiB tolerance applies.
	quota := h.d.Config.UserSendLimit > 0
	maxSize := s.FileSize + fileSizeLeeway
	if quota {
		maxSize = s.FileSize
	}
	limit := min(maxSize, h.d.Config.MaxSendFileSize)
	r.Body = http.MaxBytesReader(w, r.Body, limit+(1<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		return httpx.BadRequest("Invalid multipart request.").WithErr(err)
	}
	part, err := nextPart(mr, "data")
	if err != nil {
		return err
	}
	st, err := h.streamPart(ctx, part, s.ID, meta.ID, limit)
	var n int64
	if err == nil {
		n = st.Size()
		if n < 1 || n < s.FileSize-fileSizeLeeway || n > maxSize {
			st.Discard()
			err = httpx.BadRequest("Send file size does not match.")
		}
	}
	if err != nil {
		var he *httpx.Error
		if errors.As(err, &he) && he.Status == http.StatusBadRequest {
			// Wrong size: drop the send (upstream does the same).
			h.undoSend(ctx, s)
		}
		return err
	}

	if f := beforeFileClaim.Load(); f != nil {
		(*f)(n)
	}
	data, err := fileData(mustRaw(parseData(s.Data)), meta.ID, n, true)
	if err != nil {
		st.Discard()
		return err
	}
	// Re-check the quota with the real size and record it in one
	// transaction: the usage still counts this send at its announced size.
	// Completing the send is the commit point: only the upload whose UPDATE
	// still finds the send pending moves its file into place.
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if q := h.d.Config.UserSendLimit; q > 0 {
			used, err := tx.SendFileBytes(ctx, s.UserID)
			if err != nil {
				return err
			}
			if used-s.FileSize+n > q {
				return errQuotaExceeded
			}
		}
		return tx.CompleteSendFile(ctx, s.ID, s.UserID, data, n, h.d.Now())
	})
	err = afterUploadTx(err)
	if errors.Is(err, errQuotaExceeded) {
		st.Discard()
		h.undoSend(ctx, s)
		return errQuotaExceeded
	}
	if errors.Is(err, store.ErrConflict) {
		// Another upload completed the send first; the stored file is its
		// file, so it stays.
		st.Discard()
		return httpx.BadRequest("File has already been uploaded.")
	}
	if err != nil {
		// After a commit with an unknown outcome the send may record this
		// upload: the file is placed unless one is there already (the file
		// of the upload that did complete it, which replaces this one when
		// it moves in).
		if cur, gerr := h.d.Store.GetSend(ctx, s.ID); gerr == nil && !cur.FilePending && cur.FileSize == n {
			if perr := st.CommitIfAbsent(); perr != nil && !errors.Is(perr, storage.ErrExists) {
				h.d.Log.Warn("placing send file failed", "err", httpx.LogErr(perr))
			}
			h.removeIfSendGone(ctx, s.ID, meta.ID)
		}
		st.Discard()
		return httpx.Internal(err)
	}
	if err := st.Commit(); err != nil {
		st.Discard()
		// The send records a file that is not there: drop it, as after a
		// failed upload.
		h.undoSend(ctx, s)
		return httpx.Internal(err)
	}
	h.removeIfSendGone(ctx, s.ID, meta.ID)
	h.touch(ctx, s, app.SyncSendCreate, deviceID(ctx))
	return httpx.NoContent(w)
}

func mustRaw(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

// createFileLegacy is the one-request upload of older clients: a multipart
// body with a "model" part (the JSON send) followed by the "data" file part.
func (h *handler) createFileLegacy(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	mr, err := r.MultipartReader()
	if err != nil {
		return httpx.BadRequest("Invalid multipart request.").WithErr(err)
	}
	mp, err := nextPart(mr, "model")
	if err != nil {
		return err
	}
	body, err := io.ReadAll(io.LimitReader(mp, h.d.Config.MaxJSONBody+1))
	if err != nil || int64(len(body)) > h.d.Config.MaxJSONBody {
		return httpx.BadRequest("Invalid send.")
	}
	var req sendRequest
	if err := httpx.DecodeJSONBytes(body, &req); err != nil {
		return err
	}
	if req.Type != typeFile {
		return httpx.BadRequest("Send content is not a file")
	}
	s := h.newSend(u.ID, typeFile)
	if err := h.apply(&req, s, true); err != nil {
		return err
	}
	if err := h.enforcePolicy(ctx, u.ID, s); err != nil {
		return err
	}
	limit, err := h.uploadLimit(ctx, h.d.Store, u.ID)
	if err != nil {
		return asHTTP(err)
	}
	dp, err := nextPart(mr, "data")
	if err != nil {
		return err
	}
	fileID := newFileID()
	st, err := h.streamPart(ctx, dp, s.ID, fileID, limit)
	if err != nil {
		return err
	}
	n := st.Size()
	if n < 1 {
		st.Discard()
		return httpx.BadRequest("No file data.")
	}
	if s.Data, err = fileData(req.File, fileID, n, true); err != nil {
		st.Discard()
		return err
	}
	s.FileSize, s.FilePending = n, false
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		limit, err := h.uploadLimit(ctx, tx, u.ID)
		if err != nil {
			return err
		}
		if err := fileSizeErr(n, limit); err != nil {
			return err
		}
		if err := requireStamp(ctx, tx, u); err != nil {
			return err
		}
		return tx.CreateSend(ctx, s)
	})
	if err = afterUploadTx(err); err != nil {
		// The file is placed only when the send certainly exists: after a
		// commit with an unknown outcome it may. Its ids are fresh, so no
		// other upload competes for the name.
		if _, gerr := h.d.Store.GetSend(ctx, s.ID); gerr == nil {
			if perr := st.Commit(); perr != nil {
				h.d.Log.Warn("placing send file failed", "err", httpx.LogErr(perr))
			}
			h.removeIfSendGone(ctx, s.ID, fileID)
		}
		st.Discard()
		return asHTTP(err)
	}
	if err := st.Commit(); err != nil {
		st.Discard()
		h.undoSend(ctx, s)
		return httpx.Internal(err)
	}
	h.removeIfSendGone(ctx, s.ID, fileID)
	h.touch(ctx, s, app.SyncSendCreate, deviceID(ctx))
	return httpx.JSON(w, ownerView(s))
}

// ---- Download ----

// download serves a send file for a token issued by the access endpoints.
// The token binds send id and file id, so a token for one send never opens
// another send's file.
func (h *handler) download(w http.ResponseWriter, r *http.Request) error {
	id, fileID := r.PathValue("id"), r.PathValue("file_id")
	var c auth.SubjectClaims
	if !crypto.IsUUID(id) || h.d.Auth.Verify(auth.KindSend, r.URL.Query().Get("t"), &c) != nil ||
		!crypto.ConstantTimeEqual(c.Subject, filePath(id, fileID)) {
		return errNotFound
	}
	// A link stays valid for downloadTTL, but not beyond the send being
	// disabled, expired or deleted in the meantime. The access count is not
	// checked again: issuing the link already counted this access.
	s, err := h.d.Store.GetSend(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		return errNotFound
	}
	if err != nil {
		return httpx.Internal(err)
	}
	if !live(s, h.d.Now()) {
		return errNotFound
	}
	// The file only exists for validated, undeleted sends.
	f, size, err := h.d.Files.Open(storage.Sends, filePath(id, fileID))
	if err != nil {
		return errNotFound
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, "", time0, f)
	_ = size
	return nil
}
