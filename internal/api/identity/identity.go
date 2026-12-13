// Package identity implements the /identity endpoints: the OAuth token
// endpoint (password, refresh_token and client_credentials grants), prelogin
// and registration.
package identity

import (
	"context"
	"errors"
	"mime"
	"net/http"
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
	verifyResendInterval = 10 * time.Minute
	verifyResendLimit    = 6
)

type handler struct {
	d        *app.Deps
	throttle *PasswordThrottle
}

// Register adds the identity routes.
func Register(r *httpx.Router, d *app.Deps) error {
	throttle, err := NewPasswordThrottle(d)
	if err != nil {
		return err
	}
	h := &handler{d: d, throttle: throttle}
	d.Jobs.Every("login-throttle-cleanup", 10*time.Minute, throttle.cleanup)
	unauth := r.With(httpx.RateLimitIP(d.Limits.Unauth))

	// The token endpoint rate-limits inside each grant (per IP and per account).
	r.Handle("POST /identity/connect/token", h.token)

	unauth.Handle("POST /identity/accounts/prelogin", h.prelogin)
	unauth.Handle("POST /identity/accounts/prelogin/password", h.prelogin)
	unauth.Handle("POST /api/accounts/prelogin", h.prelogin)

	unauth.Handle("POST /identity/accounts/register/send-verification-email", h.sendVerificationEmail)
	unauth.Handle("POST /identity/accounts/register/verification-email-clicked", h.verificationEmailClicked)
	unauth.Handle("POST /identity/accounts/register/finish", h.registerFinish)
	// Legacy one-step registration of older clients.
	unauth.Handle("POST /identity/accounts/register", h.registerLegacy)
	unauth.Handle("POST /api/accounts/register", h.registerLegacy)
	return nil
}

// ---- prelogin ----

type preloginReq struct {
	Email string `json:"email"`
}

// unknownKDFs are plausible settings returned for emails without an account,
// picked deterministically per email so repeated requests agree. The default
// appears twice to weigh it like upstream does. Every entry must be a value
// accounts.ValidateKDF accepts, or answering with it would prove that no
// account exists (TestUnknownKDFsAreValid).
func unknownKDFs(defIter int) []accounts.KDF {
	i := func(v int) *int { return &v }
	return []accounts.KDF{
		{Type: model.KDFPBKDF2, Iterations: defIter},
		{Type: model.KDFPBKDF2, Iterations: defIter},
		{Type: model.KDFPBKDF2, Iterations: min(2*defIter, 2_000_000)},
		{Type: model.KDFPBKDF2, Iterations: min(defIter+400_000, 2_000_000)},
		{Type: model.KDFArgon2id, Iterations: 3, Memory: i(64), Parallelism: i(4)},
		{Type: model.KDFArgon2id, Iterations: 6, Memory: i(32), Parallelism: i(4)},
	}
}

func (h *handler) prelogin(w http.ResponseWriter, r *http.Request) error {
	var req preloginReq
	if err := httpx.DecodeJSON(w, r, httpx.MaxUnauthBody, &req); err != nil {
		return err
	}
	email := store.NormalizeEmail(req.Email)
	var k accounts.KDF
	u, err := h.d.Store.GetUserByEmail(r.Context(), email)
	switch {
	case err == nil:
		k = accounts.UserKDF(u)
	case errors.Is(err, store.ErrNotFound):
		list := unknownKDFs(h.d.Config.ClientKDFIter)
		k = list[h.d.Auth.PreloginKDFIndex(email, len(list))]
	default:
		return httpx.Internal(err)
	}
	return httpx.JSON(w, map[string]any{
		"kdf":            k.Type,
		"kdfIterations":  k.Iterations,
		"kdfMemory":      k.Memory,
		"kdfParallelism": k.Parallelism,
		"kdfSettings": map[string]any{
			"kdfType": k.Type, "iterations": k.Iterations, "memory": k.Memory, "parallelism": k.Parallelism,
		},
		"salt": nil,
	})
}

// ---- registration ----

type sendVerificationReq struct {
	Email string  `json:"email"`
	Name  *string `json:"name"`
}

// errSSOOnlyRegistration: with WARDEND_SSO_ONLY accounts come from the
// identity provider only. Deviation from vaultwarden, which only hides the
// link: an account registered with a password could never log in, and with
// WARDEND_SSO_SIGNUPS_MATCH_EMAIL off it would block the address for the
// person the provider knows by it.
var errSSOOnlyRegistration = httpx.BadRequest("Registration not allowed or user already exists")

// registerTokenLifetime bounds how long a registration token is usable.
const registerTokenLifetime = 30 * time.Minute

// signupAllowed reports whether email may register through the signup
// rules. An admin or organization invitation row counts only when
// withInvitation is set (see invitationCounts); a row left by an emergency
// access invitation never does, since any user can send one to any address.
// emailVerified is handed to the modules that let invited addresses register
// (emergency access), which ask for the same proof of the address.
func (h *handler) signupAllowed(ctx context.Context, email string, withInvitation, emailVerified bool) (bool, error) {
	d := h.d
	if d.Config.SignupAllowedFor(email) {
		return true, nil
	}
	if withInvitation {
		if ok, err := d.Store.HasAdminOrOrgInvitation(ctx, email); err != nil || ok {
			return ok, err
		}
	}
	return d.Hooks.RegistrationAllowed(ctx, email, emailVerified)
}

// invitationCounts reports whether a bare admin invitation row may let a
// registration through. The row says nothing about who registers: with
// mail enabled the invitee got an invite link, and anyone else who knows
// or guesses the invited address must not take the account over by
// registering first, so the row counts only together with proof of the
// address (a mailed verification token). Without mail there is no proof
// to ask for and the row is the admin's explicit permission, as before.
func (h *handler) invitationCounts(emailVerified bool) bool {
	return !h.d.Config.MailEnabled() || emailVerified
}

// checkInviteToken verifies that an org invitation token (already checked
// for signature, email and member id) still refers to a live invitation:
// the membership must exist, still be in the invited state and belong to
// the placeholder user of email. A revoked or already accepted invitation
// must not let anyone register. The admin invitation (app.AdminInviteID)
// needs its invitation row or the passwordless placeholder user.
func (h *handler) checkInviteToken(ctx context.Context, email string, c *auth.InviteClaims) (bool, error) {
	d := h.d
	existing, err := d.Store.GetUserByEmail(ctx, email)
	if errors.Is(err, store.ErrNotFound) {
		existing = nil
	} else if err != nil {
		return false, err
	}
	if c.OrgID == app.AdminInviteID && c.MemberID == app.AdminInviteID {
		if existing != nil && !existing.HasMasterPassword() {
			return true, nil
		}
		return d.Store.HasAdminOrOrgInvitation(ctx, email)
	}
	if existing == nil || !crypto.IsUUID(c.OrgID) || !crypto.IsUUID(c.MemberID) {
		return false, nil
	}
	m, err := d.Store.GetMembership(ctx, c.MemberID, c.OrgID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return m.Status == model.MembershipInvited && m.UserID == existing.ID && c.Subject == existing.ID, nil
}

// completable reports whether registration may complete the existing
// account u, an invited placeholder without a password. Only one that never
// got keys and is not (and was not) linked to an SSO identity qualifies: an
// account created by an SSO login is finished through set-password, after
// the provider login, and one with keys is somebody's account. The request
// must also prove the address (an invite token or a mailed verification
// token): otherwise whoever registers first, knowing only the invited
// address, would own the account the invitation was meant for.
func completable(ctx context.Context, st *store.Store, u *model.User, info app.RegistrationInfo) (bool, error) {
	if u.HasMasterPassword() || u.PrivateKey != nil || u.AKey != "" || !info.EmailVerified {
		return false, nil
	}
	if _, err := st.GetSSOIdentityByUser(ctx, u.ID); err == nil {
		return false, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	if _, err := st.FormerSSOIdentity(ctx, u.ID); err == nil {
		return false, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return false, err
	}
	return true, nil
}

// invitePermits reports whether the invite token the request carried lets
// the address register regardless of the signup rules: an organization or
// admin invitation token, or an emergency access invitation that was mailed
// to the address. An emergency invitation link handed to the grantor (no
// mail) proves nothing about who uses it, and any user may create one, so it
// needs the signup rules like any other registration. With invitations of
// new addresses off (WARDEND_INVITATIONS_ALLOWED=false) no invitation
// permits anything: organizations still invite addresses without an
// account, so that the answer does not tell whether one exists, but such an
// invitation does not open registration.
func (h *handler) invitePermits(info app.RegistrationInfo) bool {
	if !h.d.Config.InvitationsAllowed {
		return false
	}
	return info.OrgMemberID != "" || (info.EmergencyAccessID != "" && info.EmailVerified)
}

// registrationPossible mirrors the checks of the registration transaction
// without writing: false when email belongs to an account that registration
// may not complete (see completable), or when nothing (org or emergency
// invitation, admin invitation, signup rules) lets it register.
func (h *handler) registrationPossible(ctx context.Context, email string, info app.RegistrationInfo) (bool, error) {
	existing, err := h.d.Store.GetUserByEmail(ctx, email)
	switch {
	case err == nil:
		if ok, err := completable(ctx, h.d.Store, existing, info); err != nil || !ok {
			return false, err
		}
	case !errors.Is(err, store.ErrNotFound):
		return false, err
	}
	if h.invitePermits(info) {
		return true, nil
	}
	return h.signupAllowed(ctx, email, h.invitationCounts(info.EmailVerified), info.EmailVerified)
}

// takeInvitation removes the invitation row of email and reports whether it
// was an admin or organization invitation (rows written by emergency access
// invitations before they stopped counting are removed but do not count).
func (h *handler) takeInvitation(ctx context.Context, tx *store.Store, email string) (bool, error) {
	counts, err := tx.HasAdminOrOrgInvitation(ctx, email)
	if err != nil {
		return false, err
	}
	if _, err := tx.TakeInvitation(ctx, email); err != nil {
		return false, err
	}
	return counts, nil
}

func (h *handler) sendVerificationEmail(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	d := h.d
	var req sendVerificationReq
	if err := httpx.DecodeJSON(w, r, httpx.MaxUnauthBody, &req); err != nil {
		return err
	}
	if d.Config.SSOOnly() {
		return errSSOOnlyRegistration
	}
	email := store.NormalizeEmail(req.Email)
	if !accounts.ValidEmail(email) {
		return httpx.BadRequest("The Email field is not a valid e-mail address.")
	}
	if req.Name != nil && len([]rune(*req.Name)) > accounts.MaxNameLen {
		return httpx.BadRequest("The field Name must be a string with a maximum length of 50.")
	}
	sendMail := d.Config.MailEnabled() && d.Config.SignupsVerify
	// A mailed token proves the address, so an invitation counts then.
	allowed, err := h.signupAllowed(ctx, email, h.invitationCounts(sendMail), sendMail)
	if err != nil {
		return httpx.Internal(err)
	}
	if !allowed {
		return httpx.BadRequest("Registration not allowed or user already exists")
	}
	c := &auth.RegisterVerifyClaims{Name: req.Name, Verified: sendMail}
	c.Subject = email
	tok, err := d.Auth.Sign(auth.KindRegisterVerify, c, registerTokenLifetime)
	if err != nil {
		return httpx.Internal(err)
	}
	if sendMail {
		u, err := d.Store.GetUserByEmail(ctx, email)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return httpx.Internal(err)
		}
		// Both branches take exactly app.EnumerationFloor and answer 204,
		// so neither timing nor status tells that the account exists; a
		// failed or rate-limited send is only logged.
		var send func(context.Context) error
		if err != nil || !u.HasMasterPassword() {
			send = func(ctx context.Context) error { return d.Mailer.SendRegisterVerifyEmail(ctx, email, tok) }
		}
		d.MailUniformly(ctx, app.MailKindRegisterVerify, email, send)
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	// Without mail verification the token comes back directly; clients ask
	// for JSON or text.
	if accepts := r.Header.Get("Accept"); accepts != "" {
		if mt, _, _ := mime.ParseMediaType(strings.Split(accepts, ",")[0]); mt == "application/json" {
			return httpx.JSON(w, tok)
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(tok))
	return nil
}

type emailClickedReq struct {
	Email                  string `json:"email"`
	EmailVerificationToken string `json:"emailVerificationToken"`
}

func (h *handler) verificationEmailClicked(w http.ResponseWriter, r *http.Request) error {
	var req emailClickedReq
	if err := httpx.DecodeJSON(w, r, httpx.MaxUnauthBody, &req); err != nil {
		return err
	}
	expired := httpx.BadRequest("Expired link. Please restart registration or try logging in. You may already have an account")
	c := &auth.RegisterVerifyClaims{}
	if err := h.d.Auth.Verify(auth.KindRegisterVerify, req.EmailVerificationToken, c); err != nil ||
		!c.Verified || c.Subject != store.NormalizeEmail(req.Email) {
		return expired
	}
	u, err := h.d.Store.GetUserByEmail(r.Context(), c.Subject)
	switch {
	case err == nil:
		// The same rule as the registration the link leads to.
		ok, err := completable(r.Context(), h.d.Store, u, app.RegistrationInfo{EmailVerified: true})
		if err != nil {
			return httpx.Internal(err)
		}
		if !ok {
			return expired
		}
	case !errors.Is(err, store.ErrNotFound):
		return httpx.Internal(err) // not "the link is fine" on a database error
	}
	return httpx.NoContent(w)
}

// registerReq covers the legacy body (masterPasswordHash, key, kdf* flat)
// and the current one (masterPasswordAuthentication / masterPasswordUnlock).
type registerReq struct {
	Email string  `json:"email"`
	Name  *string `json:"name"`

	// legacy
	MasterPasswordHash string `json:"masterPasswordHash"`
	Key                string `json:"key"`
	UserSymmetricKey   string `json:"userSymmetricKey"`
	accounts.KDFJSON

	// current
	MasterPasswordAuthentication *struct {
		Kdf                              accounts.KDFJSON `json:"kdf"`
		Salt                             string           `json:"salt"`
		MasterPasswordAuthenticationHash string           `json:"masterPasswordAuthenticationHash"`
	} `json:"masterPasswordAuthentication"`
	MasterPasswordUnlock *struct {
		Kdf                     accounts.KDFJSON `json:"kdf"`
		Salt                    string           `json:"salt"`
		MasterKeyWrappedUserKey string           `json:"masterKeyWrappedUserKey"`
		ContainedKeyID          *string          `json:"containedKeyId"`
	} `json:"masterPasswordUnlock"`

	Keys               *accounts.KeysJSON        `json:"keys"`
	UserAsymmetricKeys *accounts.KeysJSON        `json:"userAsymmetricKeys"`
	AccountKeys        *accounts.AccountKeysJSON `json:"accountKeys"`
	MasterPasswordHint *string                   `json:"masterPasswordHint"`

	EmailVerificationToken           *string `json:"emailVerificationToken"`
	OrganizationUserID               *string `json:"organizationUserId"`
	OrgInviteToken                   *string `json:"orgInviteToken"`
	Token                            *string `json:"token"`
	AcceptEmergencyAccessID          *string `json:"acceptEmergencyAccessId"`
	AcceptEmergencyAccessInviteToken *string `json:"acceptEmergencyAccessInviteToken"`
}

type registerData struct {
	hash, key string
	kdf       accounts.KDF
	keyID     *string
}

func (q *registerReq) normalize(email string) (registerData, error) {
	if q.MasterPasswordAuthentication != nil || q.MasterPasswordUnlock != nil {
		a, u := q.MasterPasswordAuthentication, q.MasterPasswordUnlock
		if a == nil || u == nil {
			return registerData{}, httpx.BadRequest("Registration is missing required parameters")
		}
		ak, ok1 := a.Kdf.KDF()
		uk, ok2 := u.Kdf.KDF()
		if !ok1 || !ok2 || !ak.Equal(uk) || a.Salt != email || u.Salt != email {
			return registerData{}, &httpx.Error{Status: http.StatusUnprocessableEntity, Message: "Unexpected RegisterData format"}
		}
		return registerData{hash: a.MasterPasswordAuthenticationHash, key: u.MasterKeyWrappedUserKey, kdf: ak, keyID: u.ContainedKeyID}, nil
	}
	k, ok := q.KDF()
	if !ok {
		return registerData{}, httpx.BadRequest("Registration is missing KDF parameters")
	}
	key := q.Key
	if key == "" {
		key = q.UserSymmetricKey
	}
	return registerData{hash: q.MasterPasswordHash, key: key, kdf: k}, nil
}

func (h *handler) registerFinish(w http.ResponseWriter, r *http.Request) error {
	return h.register(w, r, false)
}

func (h *handler) registerLegacy(w http.ResponseWriter, r *http.Request) error {
	return h.register(w, r, true)
}

func (h *handler) register(w http.ResponseWriter, r *http.Request, legacy bool) error {
	ctx := r.Context()
	d := h.d
	if d.Config.SSOOnly() {
		return errSSOOnlyRegistration
	}
	var req registerReq
	if err := httpx.DecodeJSON(w, r, httpx.MaxRegisterBody, &req); err != nil {
		return err
	}
	email := store.NormalizeEmail(req.Email)
	if !accounts.ValidEmail(email) {
		return httpx.BadRequest("The Email field is not a valid e-mail address.")
	}
	data, err := req.normalize(email)
	if err != nil {
		return err
	}
	if strings.TrimSpace(data.hash) == "" || len(data.hash) > 1024 {
		return httpx.BadRequest("The MasterPasswordHash field is required.")
	}
	if !accounts.ValidEncString(data.key, accounts.MaxEncStringLen) {
		return httpx.BadRequest("The Key field is required.")
	}
	if err := accounts.ValidateKDF(d.Config, data.kdf); err != nil {
		return err
	}
	orgToken := req.OrgInviteToken
	if orgToken == nil {
		orgToken = req.Token
	}

	// Which proof of email ownership did the client bring?
	var name *string
	info := app.RegistrationInfo{}
	switch {
	case req.EmailVerificationToken != nil && req.OrganizationUserID == nil && req.AcceptEmergencyAccessID == nil:
		c := &auth.RegisterVerifyClaims{}
		if err := d.Auth.Verify(auth.KindRegisterVerify, *req.EmailVerificationToken, c); err != nil || c.Subject != email {
			return httpx.BadRequest("Email verification token is invalid or does not match the email")
		}
		name, info.EmailVerified = c.Name, c.Verified
	case req.OrganizationUserID != nil && orgToken != nil && req.EmailVerificationToken == nil:
		c := &auth.InviteClaims{}
		if err := d.Auth.Verify(auth.KindInvite, *orgToken, c); err != nil ||
			store.NormalizeEmail(c.Email) != email || c.MemberID != *req.OrganizationUserID {
			return httpx.BadRequest("Invitation token is invalid or does not match")
		}
		if ok, err := h.checkInviteToken(ctx, email, c); err != nil {
			return httpx.Internal(err)
		} else if !ok {
			return httpx.BadRequest("Invitation token is invalid or does not match")
		}
		info.OrgMemberID, info.EmailVerified = c.MemberID, true
	case req.AcceptEmergencyAccessID != nil && req.AcceptEmergencyAccessInviteToken != nil:
		if !d.Config.EmergencyAccessAllowed {
			return httpx.BadRequest("Emergency access is not enabled.")
		}
		c := &auth.EmergencyInviteClaims{}
		if err := d.Auth.Verify(auth.KindEmergencyInvite, *req.AcceptEmergencyAccessInviteToken, c); err != nil ||
			store.NormalizeEmail(c.Email) != email || c.EmergencyID != *req.AcceptEmergencyAccessID {
			return httpx.BadRequest("Emergency access invitation is invalid or does not match")
		}
		// Like an org invite token: only while the invitation is still open
		// (a revoked or accepted one must not open a closed server).
		if e, err := d.Store.GetEmergencyAccessForInvitee(ctx, c.EmergencyID, email); errors.Is(err, store.ErrNotFound) ||
			(err == nil && e.Status != 0) {
			return httpx.BadRequest("Emergency access invitation is invalid or does not match")
		} else if err != nil {
			return httpx.Internal(err)
		}
		// A mailed token proves the address. One handed to the grantor
		// (invite link without mail) does not: the grantor could use it.
		info.EmergencyAccessID, info.EmailVerified = c.EmergencyID, !c.Handover
	case legacy:
		// Old clients register without a token; the email stays unverified.
		name = req.Name
	default:
		return httpx.BadRequest("Registration is missing required parameters")
	}
	if name != nil && len([]rune(*name)) > accounts.MaxNameLen {
		return httpx.BadRequest("The field Name must be a string with a maximum length of 50.")
	}
	hint := accounts.CleanHint(req.MasterPasswordHint)
	if err := accounts.CheckHint(d.Config, hint); err != nil {
		return err
	}
	legacyKeys := req.Keys
	if legacyKeys == nil {
		legacyKeys = req.UserAsymmetricKeys
	}
	keys, err := accounts.ValidateAccountKeys(req.AccountKeys, legacyKeys)
	if err != nil {
		return err
	}

	notAllowed := httpx.BadRequest("Registration not allowed or user already exists")
	var u *model.User
	isNew := false
	// Hash before the transaction: the transaction holds SQLite's write lock,
	// and an unauthenticated caller must not be able to hold it for the
	// length of a PBKDF2 run. A read-only pre-check first refuses what the
	// transaction would refuse anyway, so a request that cannot register
	// (account exists, signups closed) costs no PBKDF2 run. The transaction
	// below stays the authority.
	if ok, err := h.registrationPossible(ctx, email, info); err != nil {
		return httpx.Internal(err)
	} else if !ok {
		return notAllowed
	}
	release, err := d.Limits.UnauthHashSlot(ctx)
	if err != nil {
		return err
	}
	pw := &model.User{}
	accounts.SetPassword(d.Config, pw, data.hash)
	release()
	err = d.Store.Tx(ctx, func(tx *store.Store) error {
		existing, err := tx.GetUserByEmail(ctx, email)
		switch {
		case err == nil:
			// An invited placeholder user (no password, no keys, no SSO
			// link) may complete registration with proof of the address;
			// any other account may not be overwritten.
			if ok, err := completable(ctx, tx, existing, info); err != nil {
				return err
			} else if !ok {
				return notAllowed
			}
			if !h.invitePermits(info) {
				taken, err := h.takeInvitation(ctx, tx, email)
				if err != nil {
					return err
				}
				info.InvitationTaken = taken
				if !taken || !h.invitationCounts(info.EmailVerified) {
					ok, err := h.signupAllowed(ctx, email, false, info.EmailVerified)
					if err != nil {
						return err
					}
					if !ok {
						return notAllowed
					}
				}
			}
			u = existing
		case errors.Is(err, store.ErrNotFound):
			// The invitation check comes first: an admin may invite anyone,
			// regardless of signup restrictions.
			taken, err := h.takeInvitation(ctx, tx, email)
			if err != nil {
				return err
			}
			info.InvitationTaken = taken
			if (!taken || !h.invitationCounts(info.EmailVerified)) && !h.invitePermits(info) {
				ok, err := h.signupAllowed(ctx, email, false, info.EmailVerified)
				if err != nil {
					return err
				}
				if !ok {
					return notAllowed
				}
			}
			u = accounts.NewUser(d, email)
			isNew = true
		default:
			return err
		}
		if _, err := tx.TakeInvitation(ctx, email); err != nil {
			return err
		}

		now := d.Now()
		accounts.ApplyKDF(u, data.kdf)
		u.Salt, u.PasswordHash, u.PasswordIterations = pw.Salt, pw.PasswordHash, pw.PasswordIterations
		u.AKey = data.key
		u.SecurityStamp = crypto.NewUUID()
		u.PasswordHint = hint
		if name != nil && strings.TrimSpace(*name) != "" {
			u.Name = strings.TrimSpace(*name)
		}
		if keys.V2 != nil {
			u.KeyID = data.keyID
		}
		if info.EmailVerified {
			u.VerifiedAt = &now
		}
		if d.Config.MailEnabled() && d.Config.SignupsVerify && !info.EmailVerified {
			u.LastVerifyingAt = &now
		}
		u.UpdatedAt = now
		if isNew {
			if err := tx.CreateUser(ctx, u); err != nil {
				if errors.Is(err, store.ErrConflict) {
					return notAllowed
				}
				return err
			}
		}
		if err := keys.Apply(ctx, tx, u, now); err != nil {
			return err
		}
		if err := tx.UpdateUser(ctx, u); err != nil {
			return err
		}
		return tx.RevokeRefreshTokens(ctx, u.ID)
	})
	if err != nil {
		return err
	}

	if d.Config.MailEnabled() {
		if d.Config.SignupsVerify && !info.EmailVerified {
			if tok, err := accounts.VerifyEmailToken(d, u); err == nil {
				if err := d.Mailer.SendWelcomeMustVerify(ctx, u.Email, u.ID, tok); err != nil {
					d.Log.Error("sending welcome mail", "err", err)
				}
			}
		} else if err := d.Mailer.SendWelcome(ctx, u.Email); err != nil {
			d.Log.Error("sending welcome mail", "err", err)
		}
	}
	if err := d.Hooks.AfterRegister(ctx, u, info); err != nil {
		d.Log.Error("after-register hooks", "user", u.ID, "err", err)
	}
	d.Log.Info("user registered", "user", u.ID, "ip", httpx.ClientIPString(ctx))
	return httpx.JSON(w, map[string]any{"object": "registerFinish"})
}
