// Package emergency implements emergency access: a grantor names a trusted
// grantee who may, after a waiting period the grantor can veto, view the
// grantor's personal vault or take the account over.
//
// State machine (status column): 0 Invited -> 1 Accepted (grantee linked) ->
// 2 Confirmed (grantor stored the user key encrypted for the grantee) -> 3
// RecoveryInitiated (grantee asks) -> 4 RecoveryApproved (grantor approves,
// or the timeout job after wait_time_days). Reject sends 3/4 back to 2.
// Every transition is one narrow UPDATE that writes only the columns it
// changes, guarded by the previous status and the fields the decision was
// based on, so racing requests (grantor rejects while the job approves)
// cannot both succeed and a stale row is never written back.
// View, takeover, password and policies only work for the linked grantee,
// in status 4, and only for the matching access type.
package emergency

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Status values of emergency_access.status.
const (
	StatusInvited           = 0
	StatusAccepted          = 1
	StatusConfirmed         = 2
	StatusRecoveryInitiated = 3
	StatusRecoveryApproved  = 4
)

// Access types of emergency_access.atype.
const (
	TypeView     = 0
	TypeTakeover = 1
)

// Bounds of the wait time, as upstream.
const (
	MinWaitDays = 1
	MaxWaitDays = 90
)

// Job intervals. Upstream runs them hourly (cron); the timeout job runs more
// often so approval does not lag the deadline by up to an hour.
const (
	timeoutJobEvery  = 5 * time.Minute
	reminderJobEvery = time.Hour
)

const errInvalid = "Emergency access not valid."

type handler struct {
	d *app.Deps
	// invites limits invitation mails per grantor (nil: unlimited).
	invites *httpx.Limiter
}

// allowInvite takes one token from the calling user's invitation budget, so
// invite/reinvite cannot be used to flood an inbox with mail.
func (h *handler) allowInvite(ctx context.Context) error {
	if h.invites != nil && !h.invites.Allow(auth.User(ctx).ID) {
		return httpx.TooManyRequests()
	}
	return nil
}

// Register adds the emergency access routes, jobs and hooks.
func Register(r *httpx.Router, d *app.Deps) error {
	h := &handler{d: d}
	cr := config.NewReader(d.Config.Lookup)
	// Same variable as the orgs module; each module keeps its own budget.
	if n := cr.Int("WARDEND_INVITE_RATE_LIMIT_PER_HOUR", 20, 0, 100_000); n > 0 {
		h.invites = httpx.NewLimiter(float64(n)/60, n, 0, d.Now)
	}
	if err := cr.Err(); err != nil {
		return err
	}
	a := r.With(d.RequireAuth())

	a.Handle("GET /api/emergency-access/trusted", h.trusted)
	a.Handle("GET /api/emergency-access/granted", h.granted)
	a.Handle("GET /api/emergency-access/{id}", h.get)
	a.Handle("PUT /api/emergency-access/{id}", h.update)
	a.Handle("POST /api/emergency-access/{id}", h.update)
	a.Handle("DELETE /api/emergency-access/{id}", h.delete)
	a.Handle("POST /api/emergency-access/{id}/delete", h.delete)
	a.Handle("POST /api/emergency-access/invite", h.invite)
	a.Handle("POST /api/emergency-access/{id}/reinvite", h.reinvite)
	a.Handle("POST /api/emergency-access/{id}/accept", h.accept)
	a.Handle("POST /api/emergency-access/{id}/confirm", h.confirm)
	a.Handle("POST /api/emergency-access/{id}/initiate", h.initiate)
	a.Handle("POST /api/emergency-access/{id}/approve", h.approve)
	a.Handle("POST /api/emergency-access/{id}/reject", h.reject)
	a.Handle("POST /api/emergency-access/{id}/view", h.view)
	a.Handle("POST /api/emergency-access/{id}/takeover", h.takeover)
	a.Handle("POST /api/emergency-access/{id}/password", h.password)
	a.Handle("GET /api/emergency-access/{id}/policies", h.policies)
	a.Handle("GET /api/emergency-access/{id}/{cipherId}/attachment/{attId}", h.attachment)

	// An email with a pending emergency invitation may register even when
	// open signups are closed (the invitation itself is the permission), but,
	// like an organization invitation, only with proof of the address: the
	// invite token from the mail (handled by identity, which skips this hook)
	// or a mailed verification token. Without mail nothing can prove it and
	// the invitation alone is the permission.
	d.Hooks.OnRegistrationAllowed(func(ctx context.Context, email string, emailVerified bool) (bool, error) {
		if !d.Config.EmergencyAccessAllowed || (d.Config.MailEnabled() && !emailVerified) {
			return false, nil
		}
		return d.Store.HasEmergencyInvite(ctx, email)
	})
	d.Hooks.OnAfterRegister(h.afterRegister)

	// emergency_request_timeout_job and emergency_notification_reminder_job.
	d.Jobs.Every("emergency_request_timeout_job", timeoutJobEvery, func(ctx context.Context) error {
		return ApproveExpired(ctx, d)
	})
	d.Jobs.Every("emergency_notification_reminder_job", reminderJobEvery, func(ctx context.Context) error {
		return SendReminders(ctx, d)
	})
	return nil
}

func (h *handler) decode(w http.ResponseWriter, r *http.Request, v any) error {
	return httpx.DecodeJSON(w, r, h.d.Config.MaxJSONBody, v)
}

func (h *handler) enabled() error {
	if !h.d.Config.EmergencyAccessAllowed {
		return httpx.BadRequest("Emergency access is not enabled.")
	}
	return nil
}

// ---- JSON shapes ----

func eaJSON(e *model.EmergencyAccess) map[string]any {
	return map[string]any{
		"id": e.ID, "status": e.Status, "type": e.Type, "waitTimeDays": e.WaitTimeDays, "object": "emergencyAccess",
	}
}

func typeName(t int) string {
	if t == TypeView {
		return "View"
	}
	return "Takeover"
}

// flexInt accepts the access type as a number or a string ("1", "Takeover").
type flexInt struct {
	v  int
	ok bool
}

func (f *flexInt) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	var s string
	if b[0] == '"' {
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
	} else {
		var n json.Number
		if err := json.Unmarshal(b, &n); err != nil {
			return err
		}
		s = n.String()
	}
	switch s {
	case "0", "View":
		f.v, f.ok = TypeView, true
	case "1", "Takeover":
		f.v, f.ok = TypeTakeover, true
	}
	return nil
}

func (h *handler) granteeDetails(ctx context.Context, e *model.EmergencyAccess) (map[string]any, error) {
	out := map[string]any{
		"id": e.ID, "status": e.Status, "type": e.Type, "waitTimeDays": e.WaitTimeDays,
		"granteeId": nil, "email": nil, "name": nil, "avatarColor": nil, "object": "emergencyAccessGranteeDetails",
	}
	if e.GranteeID == nil {
		// Not accepted yet: only the address the grantor typed. Looking up an
		// account by that address would tell the grantor whether it is
		// registered and leak its name and avatar colour.
		if e.Email != nil {
			out["email"] = *e.Email
		}
		return out, nil
	}
	u, err := h.d.Store.GetUser(ctx, *e.GranteeID)
	if err != nil {
		return nil, err
	}
	out["email"], out["name"], out["avatarColor"], out["granteeId"] = u.Email, u.Name, u.AvatarColor, u.ID
	return out, nil
}

func (h *handler) trusted(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	items := []any{}
	if h.d.Config.EmergencyAccessAllowed {
		list, err := h.d.Store.ListEmergencyByGrantor(ctx, auth.User(ctx).ID)
		if err != nil {
			return httpx.Internal(err)
		}
		for _, e := range list {
			j, err := h.granteeDetails(ctx, e)
			if err != nil {
				return httpx.Internal(err)
			}
			items = append(items, j)
		}
	}
	return httpx.JSON(w, map[string]any{"data": items, "object": "list", "continuationToken": nil})
}

func (h *handler) granted(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	items := []any{}
	if h.d.Config.EmergencyAccessAllowed {
		list, err := h.d.Store.ListEmergencyByGrantee(ctx, auth.User(ctx).ID)
		if err != nil {
			return httpx.Internal(err)
		}
		for _, e := range list {
			g, err := h.d.Store.GetUser(ctx, e.GrantorID)
			if err != nil {
				return httpx.Internal(err)
			}
			items = append(items, map[string]any{
				"id": e.ID, "status": e.Status, "type": e.Type, "waitTimeDays": e.WaitTimeDays,
				"grantorId": g.ID, "email": g.Email, "name": g.Name, "avatarColor": g.AvatarColor,
				"object": "emergencyAccessGrantorDetails",
			})
		}
	}
	return httpx.JSON(w, map[string]any{"data": items, "object": "list", "continuationToken": nil})
}

// lookup helpers: not found and "someone else's" are indistinguishable (404).

func (h *handler) asGrantor(r *http.Request) (*model.EmergencyAccess, error) {
	e, err := h.d.Store.GetEmergencyAccessForGrantor(r.Context(), r.PathValue("id"), auth.User(r.Context()).ID)
	return found(e, err)
}

func (h *handler) asGrantee(r *http.Request) (*model.EmergencyAccess, error) {
	e, err := h.d.Store.GetEmergencyAccessForGrantee(r.Context(), r.PathValue("id"), auth.User(r.Context()).ID)
	return found(e, err)
}

func found(e *model.EmergencyAccess, err error) (*model.EmergencyAccess, error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, httpx.NotFound(errInvalid)
	case err != nil:
		return nil, httpx.Internal(err)
	}
	return e, nil
}

func (h *handler) get(w http.ResponseWriter, r *http.Request) error {
	if err := h.enabled(); err != nil {
		return err
	}
	e, err := h.asGrantor(r)
	if err != nil {
		return err
	}
	j, err := h.granteeDetails(r.Context(), e)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, j)
}

func validWait(days int) bool { return days >= MinWaitDays && days <= MaxWaitDays }

// applied finishes a store transition: a guard that no longer matched (the
// state moved on meanwhile) is a 400; on success both users are touched.
func (h *handler) applied(ctx context.Context, e *model.EmergencyAccess, err error) (*model.EmergencyAccess, error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		return nil, httpx.BadRequest(errInvalid)
	case err != nil:
		return nil, httpx.Internal(err)
	}
	h.touch(ctx, e.GrantorID)
	if e.GranteeID != nil {
		h.touch(ctx, *e.GranteeID)
	}
	return e, nil
}

// touch bumps the revision date so clients refresh their emergency lists.
func (h *handler) touch(ctx context.Context, userID string) {
	if err := h.d.Store.TouchUser(ctx, userID, h.d.Now()); err != nil {
		h.d.Log.Warn("emergency access: touching user failed", "user", userID, "err", err)
	}
}

func (h *handler) update(w http.ResponseWriter, r *http.Request) error {
	if err := h.enabled(); err != nil {
		return err
	}
	var req struct {
		Type         flexInt `json:"type"`
		WaitTimeDays int     `json:"waitTimeDays"`
		KeyEncrypted *string `json:"keyEncrypted"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if !req.Type.ok {
		return httpx.BadRequest("Invalid emergency access type.")
	}
	if !validWait(req.WaitTimeDays) {
		return httpx.BadRequest("Emergency access wait time is out-of-bounds!")
	}
	e, err := h.asGrantor(r)
	if err != nil {
		return err
	}
	if req.KeyEncrypted != nil && !accounts.ValidEncString(*req.KeyEncrypted, accounts.MaxEncStringLen) {
		return httpx.BadRequest("Invalid key.")
	}
	var key *string
	if req.KeyEncrypted != nil && e.Status >= StatusConfirmed {
		// Before confirmation there is no grantee key to protect yet.
		key = req.KeyEncrypted
	}
	ctx := r.Context()
	e, err = h.d.Store.UpdateEmergencySettings(ctx, e.ID, e.GrantorID, e.Status, req.Type.v, req.WaitTimeDays, key, h.d.Now())
	if e, err = h.applied(ctx, e, err); err != nil {
		return err
	}
	return httpx.JSON(w, eaJSON(e))
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request) error {
	if err := h.enabled(); err != nil {
		return err
	}
	ctx := r.Context()
	me := auth.User(ctx).ID
	e, err := h.d.Store.GetEmergencyAccessForGrantor(ctx, r.PathValue("id"), me)
	if errors.Is(err, store.ErrNotFound) {
		e, err = h.d.Store.GetEmergencyAccessForGrantee(ctx, r.PathValue("id"), me)
	}
	if e, err = found(e, err); err != nil {
		return err
	}
	if err := h.d.Store.DeleteEmergencyAccess(ctx, e.ID); err != nil {
		return httpx.Internal(err)
	}
	h.touch(ctx, e.GrantorID)
	if e.GranteeID != nil {
		h.touch(ctx, *e.GranteeID)
	}
	return httpx.NoContent(w)
}

// ---- invitations ----

func (h *handler) inviteToken(e *model.EmergencyAccess, grantor *model.User, email string) (string, error) {
	c := &auth.EmergencyInviteClaims{Email: email, EmergencyID: e.ID, GrantorName: grantor.Name, GrantorEmail: grantor.Email}
	c.Subject = e.ID
	return h.d.Auth.Sign(auth.KindEmergencyInvite, c, h.d.Config.InvitationLifetime)
}

func (h *handler) sendInvite(ctx context.Context, e *model.EmergencyAccess, grantor *model.User, email, granteeUserID string) error {
	tok, err := h.inviteToken(e, grantor, email)
	if err != nil {
		return err
	}
	return h.d.Mailer.SendEmergencyInvite(ctx, email, granteeUserID, e.ID, grantor.Name, grantor.Email, tok)
}

func (h *handler) invite(w http.ResponseWriter, r *http.Request) error {
	if err := h.enabled(); err != nil {
		return err
	}
	var req struct {
		Email        string  `json:"email"`
		Type         flexInt `json:"type"`
		WaitTimeDays int     `json:"waitTimeDays"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	email := store.NormalizeEmail(req.Email)
	if !validWait(req.WaitTimeDays) {
		return httpx.BadRequest("Emergency access wait time is out-of-bounds!")
	}
	if !req.Type.ok {
		return httpx.BadRequest("Invalid emergency access type.")
	}
	if !accounts.ValidEmail(email) {
		return httpx.BadRequest("Invalid email address.")
	}
	grantor := auth.User(ctx)
	if email == grantor.Email {
		return httpx.BadRequest("You can not set yourself as an emergency contact.")
	}
	grantee, err := h.d.Store.GetUserByEmail(ctx, email)
	switch {
	case errors.Is(err, store.ErrNotFound):
		grantee = nil
	case err != nil:
		return httpx.Internal(err)
	}
	if grantee == nil && !h.d.Config.InvitationsAllowed {
		return httpx.BadRequest("Grantee user does not exist: " + email)
	}
	granteeID, granteeUserID := "", ""
	if grantee != nil {
		granteeID, granteeUserID = grantee.ID, grantee.ID
	}
	if _, err := h.d.Store.FindEmergencyForPair(ctx, grantor.ID, granteeID, email); err == nil {
		return httpx.BadRequest("Grantee user already invited: " + email)
	} else if !errors.Is(err, store.ErrNotFound) {
		return httpx.Internal(err)
	}
	if err := h.allowInvite(ctx); err != nil {
		return err
	}

	now := h.d.Now()
	e := &model.EmergencyAccess{
		ID: crypto.NewUUID(), GrantorID: grantor.ID, Email: &email, Type: req.Type.v, Status: StatusInvited,
		WaitTimeDays: req.WaitTimeDays, UpdatedAt: now, CreatedAt: now,
	}
	if err := h.d.Store.CreateEmergencyAccess(ctx, e); err != nil {
		return httpx.Internal(err)
	}
	h.touch(ctx, grantor.ID)

	hasAccount := grantee != nil && grantee.HasMasterPassword()
	if h.d.Config.MailEnabled() {
		if err := h.sendInvite(ctx, e, grantor, email, granteeUserID); err != nil {
			_ = h.d.Store.DeleteEmergencyAccess(ctx, e.ID)
			return httpx.Internal(fmt.Errorf("sending emergency invite: %w", err))
		}
	} else if hasAccount {
		// No mail to carry a token: existing users are linked at once, as upstream.
		if err := h.link(ctx, e, grantee, grantor); err != nil {
			return err
		}
	} else if err := h.d.Store.AddInvitation(ctx, email); err != nil {
		return httpx.Internal(err)
	}
	return httpx.NoContent(w)
}

func (h *handler) reinvite(w http.ResponseWriter, r *http.Request) error {
	if err := h.enabled(); err != nil {
		return err
	}
	ctx := r.Context()
	e, err := h.asGrantor(r)
	if err != nil {
		return err
	}
	if e.Status != StatusInvited || e.Email == nil {
		return httpx.BadRequest("The grantee user is already accepted or confirmed for emergency access")
	}
	if err := h.allowInvite(ctx); err != nil {
		return err
	}
	grantor := auth.User(ctx)
	grantee, err := h.d.Store.GetUserByEmail(ctx, *e.Email)
	switch {
	case errors.Is(err, store.ErrNotFound):
		grantee = nil
	case err != nil:
		return httpx.Internal(err)
	}
	granteeUserID := ""
	if grantee != nil {
		granteeUserID = grantee.ID
	}
	switch {
	case h.d.Config.MailEnabled():
		if err := h.sendInvite(ctx, e, grantor, *e.Email, granteeUserID); err != nil {
			return httpx.Internal(fmt.Errorf("sending emergency invite: %w", err))
		}
	case grantee != nil && grantee.HasMasterPassword():
		if err := h.link(ctx, e, grantee, grantor); err != nil {
			return err
		}
	case h.d.Config.InvitationsAllowed:
		if err := h.d.Store.AddInvitation(ctx, *e.Email); err != nil {
			return httpx.Internal(err)
		}
	}
	return httpx.NoContent(w)
}

// link records that the grantee account accepted: Invited -> Accepted.
func (h *handler) link(ctx context.Context, e *model.EmergencyAccess, grantee, grantor *model.User) error {
	if e.Email == nil || !crypto.ConstantTimeEqual(*e.Email, grantee.Email) {
		return httpx.BadRequest("User email does not match invite.")
	}
	linked, err := h.d.Store.LinkEmergencyGrantee(ctx, e.ID, *e.Email, grantee.ID, h.d.Now())
	if _, err := h.applied(ctx, linked, err); err != nil {
		return err
	}
	if err := h.d.Mailer.SendEmergencyInviteAccepted(ctx, grantor.Email, grantee.Email); err != nil {
		h.d.Log.Warn("emergency access: sending accepted mail failed", "err", err)
	}
	return nil
}

func (h *handler) accept(w http.ResponseWriter, r *http.Request) error {
	if err := h.enabled(); err != nil {
		return err
	}
	var req struct {
		Token string `json:"token"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	me := auth.User(ctx)
	c := &auth.EmergencyInviteClaims{}
	if err := h.d.Auth.Verify(auth.KindEmergencyInvite, req.Token, c); err != nil {
		return httpx.BadRequest("Invalid token.")
	}
	// The token was issued for one address; a different signup email must not
	// be able to claim it (upstream rejects this as well).
	id := r.PathValue("id")
	if !crypto.ConstantTimeEqual(store.NormalizeEmail(c.Email), me.Email) || !crypto.ConstantTimeEqual(c.EmergencyID, id) {
		return httpx.BadRequest("Claim email does not match current users email")
	}
	e, err := h.d.Store.GetEmergencyAccessForInvitee(ctx, id, me.Email)
	if e, err = found(e, err); err != nil {
		return err
	}
	grantor, err := h.d.Store.GetUser(ctx, e.GrantorID)
	if err != nil {
		return httpx.BadRequest("Grantor user not found.")
	}
	if !crypto.ConstantTimeEqual(grantor.Email, c.GrantorEmail) {
		return httpx.BadRequest("Emergency access invitation error.")
	}
	if _, err := h.d.Store.TakeInvitation(ctx, me.Email); err != nil {
		return httpx.Internal(err)
	}
	if err := h.link(ctx, e, me, grantor); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

// afterRegister links open invitations to a freshly registered account. When
// the email was proven (mail verification or an invite link) or the server
// has no mail at all (nothing can prove it), all invitations to that address
// are accepted; otherwise the invitee still has to use the link in the mail.
func (h *handler) afterRegister(ctx context.Context, u *model.User, info app.RegistrationInfo) error {
	if !h.d.Config.EmergencyAccessAllowed {
		return nil
	}
	if !info.EmailVerified && h.d.Config.MailEnabled() && info.EmergencyAccessID == "" {
		return nil
	}
	list, err := h.d.Store.ListEmergencyInvitedByEmail(ctx, u.Email)
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range list {
		if info.EmergencyAccessID != "" && e.ID != info.EmergencyAccessID && h.d.Config.MailEnabled() && !info.EmailVerified {
			continue
		}
		grantor, err := h.d.Store.GetUser(ctx, e.GrantorID)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := h.link(ctx, e, u, grantor); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (h *handler) confirm(w http.ResponseWriter, r *http.Request) error {
	if err := h.enabled(); err != nil {
		return err
	}
	var req struct {
		Key string `json:"key"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	e, err := h.asGrantor(r)
	if err != nil {
		return err
	}
	if e.Status != StatusAccepted || e.GranteeID == nil {
		return httpx.BadRequest(errInvalid)
	}
	if !accounts.ValidEncString(req.Key, accounts.MaxEncStringLen) {
		return httpx.BadRequest("Invalid key.")
	}
	grantee, err := h.d.Store.GetUser(ctx, *e.GranteeID)
	if err != nil {
		return httpx.BadRequest("Grantee user not found.")
	}
	e, err = h.d.Store.ConfirmEmergencyAccess(ctx, e.ID, e.GrantorID, grantee.ID, req.Key, h.d.Now())
	if e, err = h.applied(ctx, e, err); err != nil {
		return err
	}
	if err := h.d.Mailer.SendEmergencyInviteConfirmed(ctx, grantee.Email, auth.User(ctx).Name); err != nil {
		h.d.Log.Warn("emergency access: sending confirmed mail failed", "err", err)
	}
	return httpx.JSON(w, eaJSON(e))
}

// ---- recovery ----

func (h *handler) initiate(w http.ResponseWriter, r *http.Request) error {
	if err := h.enabled(); err != nil {
		return err
	}
	ctx := r.Context()
	e, err := h.asGrantee(r)
	if err != nil {
		return err
	}
	if e.Status != StatusConfirmed || !validWait(e.WaitTimeDays) {
		return httpx.BadRequest(errInvalid)
	}
	grantor, err := h.d.Store.GetUser(ctx, e.GrantorID)
	if err != nil {
		return httpx.BadRequest("Grantor user not found.")
	}
	// The mail and the answer describe the row as initiated (type and wait
	// time as stored now), not the possibly stale copy loaded above.
	e, err = h.d.Store.InitiateEmergencyRecovery(ctx, e.ID, auth.User(ctx).ID, MinWaitDays, MaxWaitDays, h.d.Now())
	if e, err = h.applied(ctx, e, err); err != nil {
		return err
	}
	if err := h.d.Mailer.SendEmergencyRecoveryInitiated(ctx, grantor.Email, auth.User(ctx).Name, typeName(e.Type), e.WaitTimeDays); err != nil {
		h.d.Log.Warn("emergency access: sending initiated mail failed", "err", err)
	}
	return httpx.JSON(w, eaJSON(e))
}

func (h *handler) approve(w http.ResponseWriter, r *http.Request) error {
	if err := h.enabled(); err != nil {
		return err
	}
	ctx := r.Context()
	e, err := h.asGrantor(r)
	if err != nil {
		return err
	}
	if e.Status != StatusRecoveryInitiated || e.GranteeID == nil {
		return httpx.BadRequest(errInvalid)
	}
	grantee, err := h.d.Store.GetUser(ctx, *e.GranteeID)
	if err != nil {
		return httpx.BadRequest("Grantee user not found.")
	}
	e, err = h.d.Store.ApproveEmergencyRecovery(ctx, e.ID, e.GrantorID, h.d.Now())
	if e, err = h.applied(ctx, e, err); err != nil {
		return err
	}
	if err := h.d.Mailer.SendEmergencyRecoveryApproved(ctx, grantee.Email, auth.User(ctx).Name); err != nil {
		h.d.Log.Warn("emergency access: sending approved mail failed", "err", err)
	}
	return httpx.JSON(w, eaJSON(e))
}

func (h *handler) reject(w http.ResponseWriter, r *http.Request) error {
	if err := h.enabled(); err != nil {
		return err
	}
	ctx := r.Context()
	e, err := h.asGrantor(r)
	if err != nil {
		return err
	}
	if (e.Status != StatusRecoveryInitiated && e.Status != StatusRecoveryApproved) || e.GranteeID == nil {
		return httpx.BadRequest(errInvalid)
	}
	grantee, err := h.d.Store.GetUser(ctx, *e.GranteeID)
	if err != nil {
		return httpx.BadRequest("Grantee user not found.")
	}
	// Back to Confirmed with a clean slate: a stale initiation date must not
	// shorten a later wait.
	e, err = h.d.Store.RejectEmergencyRecovery(ctx, e.ID, e.GrantorID, e.Status, h.d.Now())
	if e, err = h.applied(ctx, e, err); err != nil {
		return err
	}
	if err := h.d.Mailer.SendEmergencyRecoveryRejected(ctx, grantee.Email, auth.User(ctx).Name); err != nil {
		h.d.Log.Warn("emergency access: sending rejected mail failed", "err", err)
	}
	return httpx.JSON(w, eaJSON(e))
}

// granteeAction loads the grant for the calling grantee and enforces
// "approved, of this access type". Wrong state is a 400, other people's ids 404.
func (h *handler) granteeAction(r *http.Request, typ int) (*model.EmergencyAccess, error) {
	if err := h.enabled(); err != nil {
		return nil, err
	}
	e, err := h.asGrantee(r)
	if err != nil {
		return nil, err
	}
	if e.Status != StatusRecoveryApproved || e.Type != typ {
		return nil, httpx.BadRequest(errInvalid)
	}
	return e, nil
}

func (h *handler) view(w http.ResponseWriter, r *http.Request) error {
	e, err := h.granteeAction(r, TypeView)
	if err != nil {
		return err
	}
	ciphers, err := h.cipherViews(r.Context(), e.GrantorID)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, map[string]any{"ciphers": ciphers, "keyEncrypted": e.KeyEncrypted, "object": "emergencyAccessView"})
}

func (h *handler) takeover(w http.ResponseWriter, r *http.Request) error {
	e, err := h.granteeAction(r, TypeTakeover)
	if err != nil {
		return err
	}
	g, err := h.d.Store.GetUser(r.Context(), e.GrantorID)
	if err != nil {
		return httpx.BadRequest("Grantor user not found.")
	}
	return httpx.JSON(w, map[string]any{
		"kdf": g.ClientKDFType, "kdfIterations": g.ClientKDFIter, "kdfMemory": g.ClientKDFMemory,
		"kdfParallelism": g.ClientKDFParallelism, "keyEncrypted": e.KeyEncrypted, "salt": g.MasterPasswordSalt(),
		"object": "emergencyAccessTakeover",
	})
}

type authData struct {
	Salt                             string           `json:"salt"`
	Kdf                              accounts.KDFJSON `json:"kdf"`
	MasterPasswordAuthenticationHash string           `json:"masterPasswordAuthenticationHash"`
}

type unlockData struct {
	Salt                    string           `json:"salt"`
	Kdf                     accounts.KDFJSON `json:"kdf"`
	MasterKeyWrappedUserKey string           `json:"masterKeyWrappedUserKey"`
}

func (h *handler) password(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		NewMasterPasswordHash string      `json:"newMasterPasswordHash"`
		Key                   string      `json:"key"`
		AuthenticationData    *authData   `json:"authenticationData"`
		UnlockData            *unlockData `json:"unlockData"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	e, err := h.granteeAction(r, TypeTakeover)
	if err != nil {
		return err
	}
	g, err := h.d.Store.GetUser(ctx, e.GrantorID)
	if err != nil {
		return httpx.BadRequest("Grantor user not found.")
	}
	var newHash, newKey string
	switch {
	case req.AuthenticationData != nil && req.UnlockData != nil:
		a, un := req.AuthenticationData, req.UnlockData
		ak, ok1 := a.Kdf.KDF()
		uk, ok2 := un.Kdf.KDF()
		if !ok1 || !ok2 || !ak.Equal(uk) {
			return httpx.BadRequest("KDF settings must be equal for authentication and unlock")
		}
		// The grantee must not change the grantor's KDF (upstream checks too).
		if !ak.Equal(accounts.UserKDF(g)) {
			return httpx.BadRequest("KDF settings do not match the grantor account")
		}
		salt := g.MasterPasswordSalt()
		if a.Salt != salt || un.Salt != salt {
			return httpx.BadRequest("Invalid master password salt")
		}
		newHash, newKey = a.MasterPasswordAuthenticationHash, un.MasterKeyWrappedUserKey
	case req.NewMasterPasswordHash != "" && req.Key != "":
		newHash, newKey = req.NewMasterPasswordHash, req.Key
	default:
		return httpx.BadRequest("Invalid request!")
	}
	if newHash == "" || len(newHash) > 1024 || !accounts.ValidEncString(newKey, accounts.MaxEncStringLen) {
		return httpx.BadRequest("Invalid request!")
	}

	accounts.SetPassword(h.d.Config, g, newHash)
	g.AKey = newKey
	// One transaction: the grant is re-checked (a grantor who rejected or
	// downgraded meanwhile wins), the new password is saved and the cleanup
	// runs, so a failure never leaves a reset account with old 2FA or
	// memberships.
	var saveErr error
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if _, err := tx.GetEmergencyTakeoverGrant(ctx, e.ID, auth.User(ctx).ID, StatusRecoveryApproved, TypeTakeover); err != nil {
			return err
		}
		// Rotates the stamp and revokes refresh tokens: every grantor session
		// ends. SaveWithNewStamp joins this transaction through the copy.
		dtx := *h.d
		dtx.Store = tx
		if err := accounts.SaveWithNewStamp(ctx, &dtx, g); err != nil {
			saveErr = err
			return err
		}
		// Existing 2FA would lock the grantor out of the reset account, and
		// non-owner memberships must not stay reachable through the new
		// password holder; both as upstream.
		if err := tx.DeleteTwoFactorOfUser(ctx, g.ID); err != nil {
			return err
		}
		if err := tx.ClearTwoFactorRemember(ctx, g.ID); err != nil {
			return err
		}
		return tx.DeleteNonOwnerMemberships(ctx, g.ID)
	})
	switch {
	case saveErr != nil:
		return accounts.SaveError(saveErr)
	case errors.Is(err, store.ErrNotFound):
		return httpx.BadRequest(errInvalid)
	case err != nil:
		return httpx.Internal(fmt.Errorf("emergency takeover: %w", err))
	}
	h.d.Notifier.Logout(ctx, g.ID, "")
	h.d.Log.Info("emergency takeover completed", "grantor", g.ID, "grantee", auth.User(ctx).ID, "emergency", e.ID)
	return httpx.NoContent(w)
}

func (h *handler) policies(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	e, err := h.granteeAction(r, TypeTakeover)
	if err != nil {
		return err
	}
	items := []any{}
	pol := h.d.Hooks.Policies()
	for t := app.PolicyTwoFactorAuthentication; t <= app.PolicyRestrictedItemTypes; t++ {
		applies, err := pol.Applies(ctx, e.GrantorID, t)
		if err != nil {
			return httpx.Internal(err)
		}
		if !applies {
			continue
		}
		datas, err := pol.PolicyData(ctx, e.GrantorID, t)
		if err != nil {
			return httpx.Internal(err)
		}
		if len(datas) == 0 {
			datas = []string{""}
		}
		for _, ds := range datas {
			var data any
			if ds != "" && json.Unmarshal([]byte(ds), &data) != nil {
				data = nil
			}
			items = append(items, map[string]any{
				"id": nil, "organizationId": nil, "type": int(t), "data": data, "enabled": true, "object": "policy",
			})
		}
	}
	return httpx.JSON(w, map[string]any{"data": items, "object": "list", "continuationToken": nil})
}

// ---- background jobs ----

func deadline(e *model.EmergencyAccess) (time.Time, bool) {
	if e.RecoveryInitiatedAt == nil || !validWait(e.WaitTimeDays) {
		return time.Time{}, false
	}
	return e.RecoveryInitiatedAt.AddDate(0, 0, e.WaitTimeDays), true
}

// ApproveExpired approves every initiated recovery whose wait time is over
// (emergency_request_timeout_job). Exported for tests and the admin module.
func ApproveExpired(ctx context.Context, d *app.Deps) error {
	if !d.Config.EmergencyAccessAllowed {
		return nil
	}
	list, err := d.Store.ListEmergencyRecoveriesInitiated(ctx)
	if err != nil {
		return err
	}
	now := d.Now()
	for _, e := range list {
		dl, ok := deadline(e)
		if !ok || dl.After(now) || e.GranteeID == nil {
			continue
		}
		grantor, err1 := d.Store.GetUser(ctx, e.GrantorID)
		grantee, err2 := d.Store.GetUser(ctx, *e.GranteeID)
		if err1 != nil || err2 != nil {
			d.Log.Error("emergency timeout: user missing", "emergency", e.ID)
			continue
		}
		// The list above may be stale by now (mails for earlier rows take
		// time): the store re-evaluates the deadline against the current row
		// and only approves the type and wait time the decision was made for.
		approved, err := d.Store.ApproveEmergencyTimedOut(ctx, e.ID, *e.GranteeID, e.Type, e.WaitTimeDays, d.Now())
		if errors.Is(err, store.ErrNotFound) {
			continue // rejected, re-initiated, changed or approved meanwhile
		}
		if err != nil {
			d.Log.Error("emergency timeout: saving failed", "emergency", e.ID, "err", err)
			continue
		}
		e = approved
		_ = d.Store.TouchUsers(ctx, []string{grantor.ID, grantee.ID}, now)
		if err := d.Mailer.SendEmergencyRecoveryTimedOut(ctx, grantor.Email, grantee.Name, typeName(e.Type)); err != nil {
			d.Log.Error("emergency timeout: mail to grantor failed", "emergency", e.ID, "err", err)
		}
		if err := d.Mailer.SendEmergencyRecoveryApproved(ctx, grantee.Email, grantor.Name); err != nil {
			d.Log.Error("emergency timeout: mail to grantee failed", "emergency", e.ID, "err", err)
		}
	}
	return nil
}

// SendReminders mails the grantor once per day during the last 24 hours of
// the wait time (emergency_notification_reminder_job).
func SendReminders(ctx context.Context, d *app.Deps) error {
	if !d.Config.EmergencyAccessAllowed {
		return nil
	}
	list, err := d.Store.ListEmergencyRecoveriesInitiated(ctx)
	if err != nil {
		return err
	}
	now := d.Now()
	for _, e := range list {
		dl, ok := deadline(e)
		if !ok || e.GranteeID == nil {
			continue
		}
		if now.Before(dl.Add(-24*time.Hour)) || !now.Before(dl) {
			continue
		}
		if e.LastNotificationAt != nil && e.LastNotificationAt.Add(24*time.Hour).After(now) {
			continue
		}
		grantor, err1 := d.Store.GetUser(ctx, e.GrantorID)
		grantee, err2 := d.Store.GetUser(ctx, *e.GranteeID)
		if err1 != nil || err2 != nil {
			continue
		}
		changed, err := d.Store.SetEmergencyLastNotification(ctx, e.ID, now, StatusRecoveryInitiated)
		if err != nil || !changed {
			continue
		}
		if err := d.Mailer.SendEmergencyRecoveryReminder(ctx, grantor.Email, grantee.Name, typeName(e.Type), 1); err != nil {
			d.Log.Error("emergency reminder: mail failed", "emergency", e.ID, "err", err)
		}
	}
	return nil
}
