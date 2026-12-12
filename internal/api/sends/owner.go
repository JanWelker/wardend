package sends

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

const (
	maxEncLen   = 1000
	maxEmails   = 100
	maxDeletion = 31 * 24 * time.Hour
	clockSkew   = time.Minute
)

type sendRequest struct {
	Type           int                   `json:"type"`
	AuthType       *int                  `json:"authType"`
	Key            string                `json:"key"`
	Password       *string               `json:"password"`
	MaxAccessCount *httpx.IntOrString    `json:"maxAccessCount"`
	ExpirationDate *time.Time            `json:"expirationDate"`
	DeletionDate   *time.Time            `json:"deletionDate"`
	Disabled       bool                  `json:"disabled"`
	HideEmail      *bool                 `json:"hideEmail"`
	Emails         *string               `json:"emails"`
	Name           string                `json:"name"`
	Notes          *string               `json:"notes"`
	Text           json.RawMessage       `json:"text"`
	File           json.RawMessage       `json:"file"`
	FileLength     *httpx.NumberOrString `json:"fileLength"`
}

var errNotFound = httpx.NotFound("")

func (h *handler) requireSend(r *http.Request) (*model.Send, error) {
	id := r.PathValue("id")
	if !crypto.IsUUID(id) {
		return nil, errNotFound
	}
	s, err := h.d.Store.GetSendForUser(r.Context(), id, auth.User(r.Context()).ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errNotFound
	}
	if err != nil {
		return nil, httpx.Internal(err)
	}
	return s, nil
}

func (h *handler) list(w http.ResponseWriter, r *http.Request) error {
	list, err := h.d.Store.ListSends(r.Context(), auth.User(r.Context()).ID)
	if err != nil {
		return httpx.Internal(err)
	}
	out := make([]any, 0, len(list))
	for _, s := range list {
		out = append(out, ownerView(s))
	}
	return httpx.JSON(w, map[string]any{"data": out, "object": "list", "continuationToken": nil})
}

func (h *handler) get(w http.ResponseWriter, r *http.Request) error {
	s, err := h.requireSend(r)
	if err != nil {
		return err
	}
	return httpx.JSON(w, ownerView(s))
}

// enforcePolicy applies the Send policies to the send as it would be saved.
// Deleting is always allowed and never reaches this.
func (h *handler) enforcePolicy(ctx context.Context, userID string, s *model.Send) error {
	if !h.d.Config.SendsAllowed {
		return httpx.BadRequest("Due to an Enterprise Policy, you are only able to delete an existing Send.")
	}
	p := h.d.Hooks.Policies()
	disabled, err := p.Applies(ctx, userID, app.PolicyDisableSend)
	if err != nil {
		return httpx.Internal(err)
	}
	if disabled {
		return httpx.BadRequest("Due to an Enterprise Policy, you are only able to delete an existing Send.")
	}
	if s.HideEmail != nil && *s.HideEmail {
		data, err := p.PolicyData(ctx, userID, app.PolicySendOptions)
		if err != nil {
			return httpx.Internal(err)
		}
		for _, raw := range data {
			var o struct {
				DisableHideEmail bool `json:"disableHideEmail"`
			}
			// Malformed policy data must not silently lift the restriction.
			if json.Unmarshal([]byte(raw), &o) != nil || o.DisableHideEmail {
				return httpx.BadRequest("Due to an Enterprise Policy, you are not allowed to hide your email address from recipients when creating or editing a Send.")
			}
		}
	}
	return nil
}

// validEnc reports whether s is a well-formed encrypted string within the
// limit upstream sets on send fields ([EncryptedString], [EncryptedStringLength]).
func validEnc(s string) bool { return accounts.ValidEncString(s, maxEncLen) }

// checkEncField requires the optional string m[key] to be an encrypted
// string. Key casing was normalised by lowerFirstKeysMap.
func checkEncField(m map[string]any, key, msg string) error {
	v, ok := m[key]
	if !ok || v == nil {
		return nil
	}
	if s, isStr := v.(string); !isStr || !validEnc(s) {
		return httpx.BadRequest(msg)
	}
	return nil
}

// apply copies the request onto s and validates it. create is true for new
// sends. File data of file sends is handled by the caller.
func (h *handler) apply(req *sendRequest, s *model.Send, create bool) error {
	now := h.d.Now()
	if req.Type != s.Type {
		return httpx.BadRequest("Sends can't change type")
	}
	if !validEnc(req.Key) {
		return httpx.BadRequest("Invalid send key.")
	}
	if !validEnc(req.Name) {
		return httpx.BadRequest("Invalid send name.")
	}
	if req.Notes != nil && *req.Notes != "" && !validEnc(*req.Notes) {
		return httpx.BadRequest("Send notes are too long.")
	}
	if req.DeletionDate == nil {
		return httpx.BadRequest("A deletion date is required.")
	}
	del := req.DeletionDate.UTC()
	if !del.After(now.Add(clockSkew)) {
		return httpx.BadRequest("You cannot have a Send with a deletion date in the past. Adjust the deletion date and try again.")
	}
	if del.After(now.Add(maxDeletion)) {
		return httpx.BadRequest("You cannot have a Send with a deletion date that far into the future. Adjust the Deletion Date to a value less than 31 days from now and try again.")
	}
	var exp *time.Time
	if req.ExpirationDate != nil {
		e := req.ExpirationDate.UTC()
		if !e.After(now.Add(clockSkew)) {
			return httpx.BadRequest("You cannot have a Send with an expiration date in the past. Adjust the expiration date and try again.")
		}
		if e.After(del) {
			return httpx.BadRequest("You cannot have a Send with an expiration date greater than the deletion date. Adjust the expiration date and try again.")
		}
		exp = &e
	}
	var maxAccess *int
	if req.MaxAccessCount != nil {
		m := int(*req.MaxAccessCount)
		if m < 1 {
			return httpx.BadRequest("Maximum access count must be at least 1.")
		}
		maxAccess = &m
	}

	if s.Type == typeText {
		if len(req.Text) == 0 || string(req.Text) == "null" {
			return httpx.BadRequest("Send data not provided")
		}
		var m map[string]any
		if json.Unmarshal(req.Text, &m) != nil || m == nil {
			return httpx.BadRequest("Send data not provided")
		}
		m = lowerFirstKeysMap(m)
		if err := checkEncField(m, "text", "Send data not valid."); err != nil {
			return err
		}
		delete(m, "response")
		b, _ := json.Marshal(m)
		s.Data = string(b)
	}

	// Auth type: old clients do not send one. On an edit, a body that names
	// no type and carries neither a password nor emails (old clients never
	// have the secret to resend) keeps the stored protection; dropping it
	// takes an explicit authType of none or PUT /sends/{id}/remove-auth.
	at := authNone
	switch {
	case req.AuthType != nil:
		at = *req.AuthType
	case req.Password != nil && *req.Password != "":
		at = authPassword
	case req.Emails != nil && strings.TrimSpace(*req.Emails) != "":
		at = authEmail
	case !create:
		at = s.AuthType
	}
	if req.Password != nil && len(*req.Password) > maxEncLen {
		return httpx.BadRequest("The send password is too long.")
	}
	switch at {
	case authEmail:
		if !create && s.AuthType == authEmail && s.Emails != nil && *s.Emails != "" &&
			(req.Emails == nil || strings.TrimSpace(*req.Emails) == "") && (req.Password == nil || *req.Password == "") {
			// Same restriction, list not resent: keep it as stored.
			break
		}
		if !h.d.Config.MailEnabled() {
			return httpx.BadRequest("Email are disabled, cannot send verification code")
		}
		var list string
		var n int
		if req.Emails != nil {
			if len(*req.Emails) > 4000 {
				return httpx.BadRequest("The email list is too long.")
			}
			list, n = normalizeEmails(*req.Emails)
		}
		if n == 0 || n > maxEmails {
			return httpx.BadRequest("A list of email addresses is required.")
		}
		for _, e := range strings.Split(list, ",") {
			if !accounts.ValidEmail(e) {
				return httpx.BadRequest("The email list contains an address that is not valid.")
			}
		}
		if req.Password != nil && *req.Password != "" {
			return httpx.BadRequest("A send cannot have both a password and email verification.")
		}
		s.Emails = &list
		setPassword(s, nil)
	case authPassword:
		s.Emails = nil
		switch {
		case req.Password != nil && *req.Password != "":
			setPassword(s, req.Password)
		case len(s.PasswordHash) == 0:
			// Without a stored or a new password, saving would open the send to everyone.
			return httpx.BadRequest("A password is required")
		}
	case authNone:
		s.Emails = nil
		setPassword(s, nil)
	default:
		return httpx.BadRequest("Invalid authentication type.")
	}
	s.AuthType = at

	s.Name = req.Name
	if req.Notes != nil && *req.Notes != "" {
		s.Notes = req.Notes
	} else {
		s.Notes = nil
	}
	s.AKey = req.Key
	s.MaxAccessCount = maxAccess
	s.ExpirationDate = exp
	s.DeletionDate = del
	s.Disabled = req.Disabled
	hide := req.HideEmail != nil && *req.HideEmail
	s.HideEmail = &hide
	s.RevisionDate = now
	return nil
}

// setPassword stores a salted hash of the client-supplied password hash, or
// clears the password for nil.
func setPassword(s *model.Send, pw *string) {
	if pw == nil {
		s.PasswordHash, s.PasswordSalt, s.PasswordIter = nil, nil, nil
		return
	}
	salt := crypto.NewPasswordSalt()
	it := sendPasswordIterations
	s.PasswordSalt = salt
	s.PasswordIter = &it
	s.PasswordHash = crypto.HashPassword(*pw, salt, it)
}

func checkPassword(s *model.Send, pw string) bool {
	if len(s.PasswordHash) == 0 || s.PasswordIter == nil || len(s.PasswordSalt) == 0 {
		return false
	}
	return crypto.VerifyPassword(pw, s.PasswordSalt, s.PasswordHash, *s.PasswordIter)
}

func (h *handler) newSend(userID string, typ int) *model.Send {
	now := h.d.Now()
	return &model.Send{ID: crypto.NewUUID(), UserID: userID, Type: typ, CreationDate: now, RevisionDate: now}
}

func (h *handler) createText(w http.ResponseWriter, r *http.Request) error {
	var req sendRequest
	if err := httpx.DecodeJSON(w, r, h.d.Config.MaxJSONBody, &req); err != nil {
		return err
	}
	if req.Type == typeFile {
		return httpx.BadRequest("File sends should use /api/sends/file/v2")
	}
	if req.Type != typeText {
		return httpx.BadRequest("Invalid send type.")
	}
	ctx := r.Context()
	u := auth.User(ctx)
	s := h.newSend(u.ID, typeText)
	if err := h.apply(&req, s, true); err != nil {
		return err
	}
	if err := h.enforcePolicy(ctx, u.ID, s); err != nil {
		return err
	}
	err := h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if err := requireStamp(ctx, tx, u); err != nil {
			return err
		}
		return tx.CreateSend(ctx, s)
	})
	if err != nil {
		return asHTTP(err)
	}
	h.touch(ctx, s, app.SyncSendCreate, deviceID(ctx))
	return httpx.JSON(w, ownerView(s))
}

func (h *handler) update(w http.ResponseWriter, r *http.Request) error {
	var req sendRequest
	if err := httpx.DecodeJSON(w, r, h.d.Config.MaxJSONBody, &req); err != nil {
		return err
	}
	if !crypto.IsUUID(r.PathValue("id")) {
		return errNotFound
	}
	// Serialised with uploads of the same send, and the send is read inside
	// the lock, so an edit never works on file metadata from before an
	// upload completed (UpdateSend does not write a file send's data anyway).
	unlock := h.locks.lock(r.PathValue("id"))
	defer unlock()
	s, err := h.requireSend(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	if err := h.apply(&req, s, false); err != nil {
		return err
	}
	if err := h.enforcePolicy(ctx, s.UserID, s); err != nil {
		return err
	}
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if err := requireStamp(ctx, tx, auth.User(ctx)); err != nil {
			return err
		}
		return tx.UpdateSend(ctx, s)
	})
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return errNotFound
		}
		return asHTTP(err)
	}
	h.touch(ctx, s, app.SyncSendUpdate, deviceID(ctx))
	return httpx.JSON(w, ownerView(s))
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request) error {
	s, err := h.requireSend(r)
	if err != nil {
		return err
	}
	if err := h.removeSend(r.Context(), s, deviceID(r.Context())); err != nil {
		return httpx.Internal(err)
	}
	return httpx.NoContent(w)
}

func (h *handler) removePassword(w http.ResponseWriter, r *http.Request) error {
	if !crypto.IsUUID(r.PathValue("id")) {
		return errNotFound
	}
	// The same lock as update and upload, and the send is read inside it: the
	// decision below is made on the row as it is now, and the write changes
	// only the password columns, guarded by the revision date that was read.
	unlock := h.locks.lock(r.PathValue("id"))
	defer unlock()
	s, err := h.requireSend(r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	readRev := s.RevisionDate
	setPassword(s, nil)
	s.Emails = nil
	s.AuthType = authNone
	s.RevisionDate = h.d.Now()
	if err := h.enforcePolicy(ctx, s.UserID, s); err != nil {
		return err
	}
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if err := requireStamp(ctx, tx, auth.User(ctx)); err != nil {
			return err
		}
		return tx.RemoveSendPassword(ctx, s.ID, s.UserID, readRev, s.RevisionDate, authNone)
	})
	switch {
	case errors.Is(err, store.ErrNotFound):
		return errNotFound
	case errors.Is(err, store.ErrConflict):
		return httpx.Errorf(http.StatusConflict, "The Send was changed by another request. Reload it and try again.")
	case err != nil:
		return asHTTP(err)
	}
	h.touch(ctx, s, app.SyncSendUpdate, deviceID(ctx))
	return httpx.JSON(w, ownerView(s))
}

// uploadLimit returns the largest file the user may still upload: the
// per-file limit, reduced by the per-user quota if one is configured.
func (h *handler) uploadLimit(ctx context.Context, tx *store.Store, userID string) (int64, error) {
	limit := h.d.Config.MaxSendFileSize
	if q := h.d.Config.UserSendLimit; q > 0 {
		used, err := tx.SendFileBytes(ctx, userID)
		if err != nil {
			return 0, httpx.Internal(err)
		}
		left := q - used
		if left <= 0 {
			return 0, httpx.BadRequest("Send storage limit reached! Delete some sends to free up space")
		}
		limit = min(limit, left)
	}
	return limit, nil
}

var errQuotaExceeded = httpx.BadRequest("Send storage limit exceeded with this file")

func fileSizeErr(n, limit int64) error {
	if n > limit {
		return errQuotaExceeded
	}
	return nil
}

// parseFileLength reads and validates the announced size.
func parseFileLength(req *sendRequest) (int64, error) {
	if req.FileLength == nil {
		return 0, httpx.BadRequest("Invalid send length")
	}
	n, err := strconv.ParseInt(strings.TrimSpace(string(*req.FileLength)), 10, 64)
	if err != nil || n < 1 {
		return 0, httpx.BadRequest("Invalid send length")
	}
	return n, nil
}
