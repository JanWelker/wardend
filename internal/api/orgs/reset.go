package orgs

import (
	"context"
	"errors"
	"net/http"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Account recovery (admin password reset). Only offered when mail works: the
// member is always told their password was reset.

func (h *handler) resetPasswordApplicable(ctx context.Context, orgID string) error {
	if !h.d.Config.MailEnabled() {
		return httpx.BadRequest("Password reset is not supported on an email-disabled instance.")
	}
	p, err := h.d.Store.GetPolicy(ctx, orgID, policyResetPassword)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !p.Enabled) {
		return httpx.BadRequest("Reset password policy not enabled")
	}
	if err != nil {
		return httpx.Internal(err)
	}
	return nil
}

// mayRecover: Owners recover everyone, Admins everyone but Owners, Custom
// members with Manage account recovery only Users and Custom members whose
// permissions they all have.
func (h *handler) mayRecover(caller, target *model.Membership) bool {
	switch caller.Type {
	case model.MembershipOwner:
		return true
	case model.MembershipAdmin:
		return target.Type != model.MembershipOwner
	}
	if !h.hasPerm(caller, permManageResetPassword) {
		return false
	}
	if target.Type != model.MembershipUser && target.Type != model.MembershipCustom {
		return false
	}
	for _, p := range allPerms {
		if *permField(target, p) && !*permField(caller, p) {
			return false
		}
	}
	return true
}

// recoveryTarget loads and checks the member to recover.
func (h *handler) recoveryTarget(r *http.Request) (*model.Membership, *model.User, error) {
	ctx := r.Context()
	oc := org(r)
	if err := h.resetPasswordApplicable(ctx, oc.OrgID); err != nil {
		return nil, nil, err
	}
	m, err := h.member(r, r.PathValue("memberId"))
	if err != nil {
		return nil, nil, err
	}
	if m.Status != model.MembershipAccepted && m.Status != model.MembershipConfirmed {
		return nil, nil, httpx.BadRequest("Organization user must accept the invitation for password reset functionality")
	}
	if !h.mayRecover(oc.M, m) {
		return nil, nil, httpx.BadRequest("No permission to reset this user's password")
	}
	// Recovering an account also opens the member's other organizations. The
	// Single organization policy that Account recovery requires keeps Users
	// out of other organizations, but it exempts Owners and Admins, and older
	// installations may hold recovery without it: so this is checked here, for
	// every caller, whatever the policies say today.
	n, err := h.d.Store.CountOtherMemberships(ctx, m.UserID, oc.OrgID, true)
	if err != nil {
		return nil, nil, httpx.Internal(err)
	}
	if n > 0 {
		return nil, nil, httpx.BadRequest("No permission to reset this user's password")
	}
	u, err := h.d.Store.GetUser(ctx, m.UserID)
	if err != nil {
		return nil, nil, httpx.Internal(err)
	}
	return m, u, nil
}

func (h *handler) resetPasswordDetails(w http.ResponseWriter, r *http.Request) error {
	m, u, err := h.recoveryTarget(r)
	if err != nil {
		return err
	}
	o, err := h.loadOrg(r)
	if err != nil {
		return err
	}
	return httpx.JSON(w, map[string]any{
		"object":              "organizationUserResetPasswordDetails",
		"organizationUserId":  m.ID,
		"kdf":                 u.ClientKDFType,
		"kdfIterations":       u.ClientKDFIter,
		"kdfMemory":           u.ClientKDFMemory,
		"kdfParallelism":      u.ClientKDFParallelism,
		"masterPasswordSalt":  u.Email,
		"resetPasswordKey":    m.ResetPasswordKey,
		"encryptedPrivateKey": o.PrivateKey,
		"v2UpgradeToken":      nil,
	})
}

// recoveryAuthData and recoveryUnlockData are the two halves of the payload
// current clients send: what authenticates the new password and what unlocks
// the vault with it, each with the KDF and salt it was made with.
type recoveryAuthData struct {
	Salt                             string           `json:"salt"`
	Kdf                              accounts.KDFJSON `json:"kdf"`
	MasterPasswordAuthenticationHash string           `json:"masterPasswordAuthenticationHash"`
}

type recoveryUnlockData struct {
	Salt                    string           `json:"salt"`
	Kdf                     accounts.KDFJSON `json:"kdf"`
	MasterKeyWrappedUserKey string           `json:"masterKeyWrappedUserKey"`
}

// recoveryPayload returns the new master password hash and wrapped user key
// of the payload. Both halves must be present and carry the member's own KDF
// and salt: a recovery sets a new password, it never changes the KDF.
func recoveryPayload(u *model.User, a *recoveryAuthData, un *recoveryUnlockData) (hash, key string, err error) {
	if a == nil || un == nil {
		return "", "", httpx.Errorf(http.StatusUnprocessableEntity, "Unprocessable request")
	}
	ak, ok1 := a.Kdf.KDF()
	uk, ok2 := un.Kdf.KDF()
	if !ok1 || !ok2 || !ak.Equal(uk) {
		return "", "", httpx.BadRequest("KDF settings must be equal for authentication and unlock")
	}
	if !ak.Equal(accounts.UserKDF(u)) {
		return "", "", httpx.BadRequest("KDF settings do not match the user account")
	}
	salt := u.MasterPasswordSalt()
	if a.Salt != salt || un.Salt != salt {
		return "", "", httpx.BadRequest("Invalid master password salt")
	}
	return a.MasterPasswordAuthenticationHash, un.MasterKeyWrappedUserKey, nil
}

func (h *handler) adminResetPassword(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var req struct {
		NewMasterPasswordHash string `json:"newMasterPasswordHash"`
		Key                   string `json:"key"`
		ResetMasterPassword   *bool  `json:"resetMasterPassword"`
		ResetTwoFactor        bool   `json:"resetTwoFactor"`
		// The payload of current clients, instead of the two fields above.
		AuthenticationData *recoveryAuthData   `json:"authenticationData"`
		UnlockData         *recoveryUnlockData `json:"unlockData"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	// Clients that predate the flags send only the new password: reset it.
	resetPw := req.NewMasterPasswordHash != "" || req.Key != "" || req.AuthenticationData != nil || req.UnlockData != nil
	if req.ResetMasterPassword != nil {
		resetPw = *req.ResetMasterPassword
	}
	if !resetPw && !req.ResetTwoFactor {
		return httpx.BadRequest("No action requested.")
	}
	m, u, err := h.recoveryTarget(r)
	if err != nil {
		return err
	}
	if m.ResetPasswordKey == nil {
		return httpx.BadRequest("Password reset not or not correctly enrolled")
	}
	if m.Status != model.MembershipConfirmed {
		return httpx.BadRequest("Organization user must be confirmed for password reset functionality")
	}
	if resetPw && (req.AuthenticationData != nil || req.UnlockData != nil) {
		if req.NewMasterPasswordHash != "" || req.Key != "" {
			return httpx.BadRequest("Send either the new password hash and key or the authentication and unlock data.")
		}
		if req.NewMasterPasswordHash, req.Key, err = recoveryPayload(u, req.AuthenticationData, req.UnlockData); err != nil {
			return err
		}
	}
	if resetPw && (req.NewMasterPasswordHash == "" || len(req.NewMasterPasswordHash) > 1000 ||
		!accounts.ValidEncString(req.Key, accounts.MaxKeyLen)) {
		return httpx.Errorf(http.StatusUnprocessableEntity, "Unprocessable request")
	}
	o, err := h.loadOrg(r)
	if err != nil {
		return err
	}
	// Mail first: a reset the member is not told about must not happen.
	if err := h.d.Mailer.SendAdminResetPassword(ctx, u.Email, u.Name, o.Name, resetPw, req.ResetTwoFactor); err != nil {
		return httpx.BadRequest("Error sending the reset password email").WithErr(err)
	}
	if req.ResetTwoFactor {
		// Providers, pending logins, recovery code and remember-me tokens go
		// in one transaction. The user row changes (row version), so it is
		// loaded again before the password and the security stamp are saved.
		if _, err := h.d.Store.AdminRemoveTwoFactor(ctx, u.ID, h.d.Now()); err != nil {
			return httpx.Internal(err)
		}
		if u, err = h.d.Store.GetUser(ctx, u.ID); err != nil {
			return httpx.Internal(err)
		}
	}
	if resetPw {
		accounts.SetPassword(h.d.Config, u, req.NewMasterPasswordHash)
		u.AKey = req.Key
	}
	if err := accounts.SaveWithNewStamp(ctx, h.d, u); err != nil {
		return accounts.SaveError(err)
	}
	h.d.Notifier.Logout(ctx, u.ID, "")
	if resetPw {
		h.logEvent(r, app.Event{Type: evOrgUserAdminResetPassword, OrgUserID: m.ID})
	}
	if req.ResetTwoFactor {
		h.logEvent(r, app.Event{Type: evOrgUserAdminResetTwoFactor, OrgUserID: m.ID})
		// Without a second factor the member no longer meets the two-step
		// login policy of their organizations (upstream revokes them too).
		ev := requestEvent(r, app.Event{})
		if err := h.d.Hooks.Policies().EnforceTwoFactorPolicy(ctx, u.ID, org(r).User.ID, true, ev.DeviceType, ev.IP); err != nil {
			h.d.Log.Error("enforce two-step login policy after 2FA reset", "err", err)
		}
	}
	return httpx.NoContent(w)
}

func (h *handler) resetPasswordEnrollment(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	oc := org(r)
	var req struct {
		ResetPasswordKey   *string `json:"resetPasswordKey"`
		MasterPasswordHash string  `json:"masterPasswordHash"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if r.PathValue("userId") != oc.User.ID {
		return httpx.BadRequest("User to enroll isn't member of required organization")
	}
	if err := h.resetPasswordApplicable(ctx, oc.OrgID); err != nil {
		return err
	}
	key := req.ResetPasswordKey
	if key != nil && *key == "" {
		key = nil
	}
	if key == nil {
		auto, err := h.resetPasswordAutoEnroll(ctx, oc.OrgID)
		if err != nil {
			return httpx.Internal(err)
		}
		if auto {
			return httpx.BadRequest("Reset password can't be withdrawn due to an enterprise policy")
		}
	} else {
		if !accounts.ValidEncString(*key, accounts.MaxKeyLen) {
			return httpx.BadRequest("Invalid reset password key")
		}
		u, err := h.d.Store.GetUser(ctx, oc.User.ID)
		if err != nil {
			return httpx.Internal(err)
		}
		if err := accounts.CheckPasswordLimited(r.Context(), h.d, u, req.MasterPasswordHash); err != nil {
			return err
		}
	}
	// Only the recovery key is written, and only while the membership still
	// has the status the guard admitted: a revoke during the password check
	// must stay a revoke.
	m := oc.M
	memberWriteHook("reset-password-enrollment", m.ID)
	if err := guarded(h.d.Store.SetMembershipResetKey(ctx, m.ID, m.OrgID, m.Status, key)); err != nil {
		return err
	}
	ev := evOrgUserResetPasswordEnroll
	if key == nil {
		ev = evOrgUserResetPasswordWithdraw
	}
	h.logEvent(r, app.Event{Type: ev, OrgUserID: m.ID})
	return httpx.NoContent(w)
}
