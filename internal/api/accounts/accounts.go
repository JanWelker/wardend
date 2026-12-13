// Package accounts implements /api/accounts (profile, keys, password, KDF,
// email change, verification, deletion, API key), /api/users/{id} public
// keys and /api/devices.
//
// Not here, by design:
//   - key rotation (POST /api/accounts/key-management/rotate-user-account-keys
//     and GET .../key-rotation-data) re-encrypts ciphers, folders and sends,
//     so it belongs to the vault module;
//   - auth requests (login with device, /api/auth-requests) belong to the
//     notify module, which installs the app.AuthRequests hook;
//   - set-password (SSO / trusted-device onboarding) is not supported
//     because SSO is not.
package accounts

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

type handler struct{ d *app.Deps }

// Register adds the account routes.
func Register(r *httpx.Router, d *app.Deps) error {
	h := &handler{d: d}
	a := r.With(d.RequireAuth())
	unauth := r.With(httpx.RateLimitIP(d.Limits.Unauth))

	a.Handle("GET /api/accounts/profile", h.getProfile)
	a.Handle("PUT /api/accounts/profile", h.putProfile)
	a.Handle("POST /api/accounts/profile", h.putProfile)
	a.Handle("PUT /api/accounts/avatar", h.putAvatar)
	a.Handle("GET /api/accounts/revision-date", h.revisionDate)

	a.Handle("GET /api/users/{id}/public-key", h.userPublicKey)
	a.Handle("GET /api/users/{id}/keys", h.userKeys)
	a.Handle("GET /api/accounts/keys", h.getKeys)
	a.Handle("POST /api/accounts/keys", h.postKeys)
	a.Handle("POST /api/accounts/key-management/user-key-id", h.postUserKeyID)

	a.Handle("POST /api/accounts/password", h.postPassword)
	a.Handle("POST /api/accounts/kdf", h.postKDF)
	a.Handle("POST /api/accounts/security-stamp", h.postSecurityStamp)
	a.Handle("POST /api/accounts/verify-password", h.verifyPassword)

	a.Handle("POST /api/accounts/email-token", h.postEmailToken)
	a.Handle("POST /api/accounts/email", h.postEmail)
	a.Handle("POST /api/accounts/verify-email", h.postVerifyEmail)
	unauth.Handle("POST /api/accounts/verify-email-token", h.postVerifyEmailToken)

	unauth.Handle("POST /api/accounts/delete-recover", h.postDeleteRecover)
	unauth.Handle("POST /api/accounts/delete-recover-token", h.postDeleteRecoverToken)
	a.Handle("POST /api/accounts/delete", h.deleteAccount)
	a.Handle("DELETE /api/accounts", h.deleteAccount)

	unauth.Handle("POST /api/accounts/password-hint", h.passwordHint)

	a.Handle("POST /api/accounts/api-key", h.apiKey)
	a.Handle("POST /api/accounts/rotate-api-key", h.rotateAPIKey)

	unauth.Handle("GET /api/devices/knowndevice", h.knownDevice)
	a.Handle("GET /api/devices", h.listDevices)
	a.Handle("GET /api/devices/identifier/{id}", h.getDevice)
	a.Handle("POST /api/devices/identifier/{id}/token", h.putDeviceToken)
	a.Handle("PUT /api/devices/identifier/{id}/token", h.putDeviceToken)
	unauth.Handle("PUT /api/devices/identifier/{id}/clear-token", h.clearDeviceToken)
	unauth.Handle("POST /api/devices/identifier/{id}/clear-token", h.clearDeviceToken)
	a.Handle("DELETE /api/devices/{id}", h.removeDevice)
	a.Handle("POST /api/devices/{id}/deactivate", h.removeDevice)
	a.Handle("POST /api/devices/lost-trust", h.deviceLostTrust)
	a.Handle("POST /api/devices/untrust", h.devicesUntrust)

	a.Handle("GET /api/tasks", h.tasks)
	return nil
}

func (h *handler) decode(w http.ResponseWriter, r *http.Request, v any) error {
	return httpx.DecodeJSON(w, r, h.d.Config.MaxJSONBody, v)
}

// VerifyEmailToken returns a verify-email link token bound to the user's
// current security stamp.
func VerifyEmailToken(d *app.Deps, u *model.User) (string, error) {
	c := &auth.UserClaims{Stamp: u.SecurityStamp}
	c.Subject = u.ID
	return d.Auth.Sign(auth.KindVerifyEmail, c, d.Config.EmailTokenLifetime)
}

func deleteToken(d *app.Deps, u *model.User) (string, error) {
	c := &auth.UserClaims{Stamp: u.SecurityStamp}
	c.Subject = u.ID
	return d.Auth.Sign(auth.KindDelete, c, d.Config.EmailTokenLifetime)
}

// verifyUserToken checks a user-bound link token: kind, subject and stamp.
func verifyUserToken(d *app.Deps, kind auth.Kind, token string, u *model.User) bool {
	c := &auth.UserClaims{}
	if err := d.Auth.Verify(kind, token, c); err != nil {
		return false
	}
	return crypto.ConstantTimeEqual(c.Subject, u.ID) && crypto.ConstantTimeEqual(c.Stamp, u.SecurityStamp)
}

// ---- profile ----

func (h *handler) getProfile(w http.ResponseWriter, r *http.Request) error {
	p, err := Profile(r.Context(), h.d, auth.User(r.Context()))
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, p)
}

func (h *handler) putProfile(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Name string `json:"name"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	name := strings.TrimSpace(req.Name)
	if len([]rune(name)) > MaxNameLen {
		return httpx.BadRequest("The field Name must be a string with a maximum length of 50.")
	}
	u := auth.User(r.Context())
	u.Name = name
	u.UpdatedAt = h.d.Now()
	if err := h.d.Store.UpdateUser(r.Context(), u); err != nil {
		return SaveError(err)
	}
	return h.getProfile(w, r)
}

func (h *handler) putAvatar(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		AvatarColor *string `json:"avatarColor"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if c := req.AvatarColor; c != nil && !isHexColor(*c) {
		return httpx.BadRequest("The field AvatarColor must be a HTML/Hex color code with a length of 7 characters")
	}
	u := auth.User(r.Context())
	u.AvatarColor = req.AvatarColor
	u.UpdatedAt = h.d.Now()
	if err := h.d.Store.UpdateUser(r.Context(), u); err != nil {
		return SaveError(err)
	}
	return h.getProfile(w, r)
}

// isHexColor accepts "#rrggbb" only; upstream checks just the length, but the
// value ends up in client UIs, so restrict it to what it claims to be.
func isHexColor(s string) bool {
	if len(s) != 7 || s[0] != '#' {
		return false
	}
	for _, c := range s[1:] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func (h *handler) revisionDate(w http.ResponseWriter, r *http.Request) error {
	return httpx.JSON(w, auth.User(r.Context()).UpdatedAt.UnixMilli())
}

// ---- keys ----

// Public keys are readable by any authenticated user (needed to share with
// orgs and emergency contacts), as upstream. Unknown ids and users without a
// key are both 404.
func (h *handler) publicKeyUser(r *http.Request) (*model.User, error) {
	id := r.PathValue("id")
	if !crypto.IsUUID(id) {
		return nil, httpx.NotFound("User doesn't exist")
	}
	u, err := h.d.Store.GetUser(r.Context(), strings.ToLower(id))
	if err != nil || u.PublicKey == nil {
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, httpx.Internal(err)
		}
		return nil, httpx.NotFound("User doesn't exist")
	}
	return u, nil
}

func (h *handler) userPublicKey(w http.ResponseWriter, r *http.Request) error {
	u, err := h.publicKeyUser(r)
	if err != nil {
		return err
	}
	return httpx.JSON(w, map[string]any{"userId": u.ID, "publicKey": u.PublicKey, "object": "userKey"})
}

func (h *handler) userKeys(w http.ResponseWriter, r *http.Request) error {
	u, err := h.publicKeyUser(r)
	if err != nil {
		return err
	}
	k, err := PublicKeys(r.Context(), h.d, u)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, k)
}

func (h *handler) keysResponse(ctx context.Context, w http.ResponseWriter, u *model.User) error {
	ak, err := AccountKeys(ctx, h.d, u)
	if err != nil {
		return httpx.Internal(err)
	}
	var key any
	if u.AKey != "" {
		key = u.AKey
	}
	return httpx.JSON(w, map[string]any{
		"key": key, "publicKey": u.PublicKey, "privateKey": u.PrivateKey, "accountKeys": ak, "object": "keys",
	})
}

func (h *handler) getKeys(w http.ResponseWriter, r *http.Request) error {
	u := auth.User(r.Context())
	if u.PrivateKey == nil || u.PublicKey == nil {
		return httpx.NotFound("User has no key pair")
	}
	return h.keysResponse(r.Context(), w, u)
}

func (h *handler) postKeys(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		KeysJSON
		AccountKeys *AccountKeysJSON `json:"accountKeys"`
		UserKeyID   *string          `json:"userKeyId"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.User(ctx)
	// Only for accounts without keys; replacing keys is a key rotation.
	if u.PrivateKey != nil || u.PublicKey != nil {
		return httpx.BadRequest("User has existing keypair")
	}
	keys, err := ValidateAccountKeys(req.AccountKeys, &req.KeysJSON)
	if err != nil {
		return err
	}
	if keys.V2 != nil && req.UserKeyID != nil {
		u.KeyID = req.UserKeyID
	}
	now := h.d.Now()
	u.UpdatedAt = now
	err = h.d.Store.Tx(ctx, func(tx *store.Store) error {
		if err := keys.Apply(ctx, tx, u, now); err != nil {
			return err
		}
		return tx.UpdateUser(ctx, u)
	})
	if err != nil {
		return SaveError(err)
	}
	return h.keysResponse(ctx, w, u)
}

func (h *handler) postUserKeyID(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		UserKeyID string `json:"userKeyId"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	u := auth.User(r.Context())
	if u.KeyID != nil {
		return httpx.BadRequest("User key id is already set.")
	}
	if req.UserKeyID == "" || len(req.UserKeyID) > 100 {
		return httpx.BadRequest("Invalid user key id.")
	}
	u.KeyID = &req.UserKeyID
	if err := h.d.Store.UpdateUser(r.Context(), u); err != nil {
		return SaveError(err)
	}
	return httpx.NoContent(w)
}

// ---- password, KDF, stamp ----

type authenticationData struct {
	Salt                             string  `json:"salt"`
	Kdf                              KDFJSON `json:"kdf"`
	MasterPasswordAuthenticationHash string  `json:"masterPasswordAuthenticationHash"`
}

type unlockData struct {
	Salt                    string  `json:"salt"`
	Kdf                     KDFJSON `json:"kdf"`
	MasterKeyWrappedUserKey string  `json:"masterKeyWrappedUserKey"`
	ContainedKeyID          *string `json:"containedKeyId"`
}

// check validates new-style authentication + unlock data against the user.
func checkAuthUnlock(u *model.User, a *authenticationData, un *unlockData) (KDF, error) {
	ak, ok1 := a.Kdf.KDF()
	uk, ok2 := un.Kdf.KDF()
	if !ok1 || !ok2 || !ak.Equal(uk) {
		return KDF{}, httpx.BadRequest("KDF settings must be equal for authentication and unlock")
	}
	salt := u.MasterPasswordSalt()
	if a.Salt != salt || un.Salt != salt {
		return KDF{}, httpx.BadRequest("Invalid master password salt")
	}
	if u.KeyID != nil && un.ContainedKeyID != nil && *u.KeyID != *un.ContainedKeyID {
		return KDF{}, httpx.BadRequest("Invalid user key sent in master-password unlock data.")
	}
	if strings.TrimSpace(a.MasterPasswordAuthenticationHash) == "" || len(a.MasterPasswordAuthenticationHash) > 1024 {
		return KDF{}, httpx.BadRequest("The MasterPasswordAuthenticationHash field is required.")
	}
	if !ValidEncString(un.MasterKeyWrappedUserKey, MaxEncStringLen) {
		return KDF{}, httpx.BadRequest("The MasterKeyWrappedUserKey field is required.")
	}
	return ak, nil
}

func (h *handler) postPassword(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		MasterPasswordHash    string              `json:"masterPasswordHash"`
		MasterPasswordHint    *string             `json:"masterPasswordHint"`
		AuthenticationData    *authenticationData `json:"authenticationData"`
		UnlockData            *unlockData         `json:"unlockData"`
		NewMasterPasswordHash string              `json:"newMasterPasswordHash"`
		Key                   string              `json:"key"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	u, dev := auth.User(ctx), auth.Device(ctx)
	if err := CheckPasswordLimited(ctx, h.d, u, req.MasterPasswordHash); err != nil {
		return err
	}
	var newHash, newKey string
	switch {
	case req.AuthenticationData != nil && req.UnlockData != nil:
		k, err := checkAuthUnlock(u, req.AuthenticationData, req.UnlockData)
		if err != nil {
			return err
		}
		// A password change keeps the KDF; a change goes through /accounts/kdf.
		if !k.Equal(UserKDF(u)) {
			return httpx.BadRequest("KDF settings must not change with the password")
		}
		newHash, newKey = req.AuthenticationData.MasterPasswordAuthenticationHash, req.UnlockData.MasterKeyWrappedUserKey
	case req.NewMasterPasswordHash != "" && req.Key != "":
		if len(req.NewMasterPasswordHash) > 1024 || !ValidEncString(req.Key, MaxEncStringLen) {
			return httpx.BadRequest("Invalid request!")
		}
		newHash, newKey = req.NewMasterPasswordHash, req.Key
	default:
		return httpx.BadRequest("Invalid request!")
	}
	hint := CleanHint(req.MasterPasswordHint)
	if err := CheckHint(h.d.Config, hint); err != nil {
		return err
	}
	u.PasswordHint = hint
	SetPassword(h.d.Config, u, newHash)
	u.AKey = newKey
	if err := SaveWithNewStamp(ctx, h.d, u); err != nil {
		return SaveError(err)
	}
	// The acting device is spared the push; it logs itself out after the change.
	h.d.Notifier.Logout(ctx, u.ID, dev.ID)
	h.d.NotifySecurityChange(ctx, u.Email, app.SecurityPasswordChanged)
	return httpx.NoContent(w)
}

func (h *handler) postKDF(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		MasterPasswordHash string              `json:"masterPasswordHash"`
		AuthenticationData *authenticationData `json:"authenticationData"`
		UnlockData         *unlockData         `json:"unlockData"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	u, dev := auth.User(ctx), auth.Device(ctx)
	if err := CheckPasswordLimited(ctx, h.d, u, req.MasterPasswordHash); err != nil {
		return err
	}
	if req.AuthenticationData == nil || req.UnlockData == nil {
		return httpx.BadRequest("Invalid request!")
	}
	k, err := checkAuthUnlock(u, req.AuthenticationData, req.UnlockData)
	if err != nil {
		return err
	}
	if err := ValidateKDF(h.d.Config, k); err != nil {
		return err
	}
	ApplyKDF(u, k)
	SetPassword(h.d.Config, u, req.AuthenticationData.MasterPasswordAuthenticationHash)
	u.AKey = req.UnlockData.MasterKeyWrappedUserKey
	if err := SaveWithNewStamp(ctx, h.d, u); err != nil {
		return SaveError(err)
	}
	h.d.Notifier.Logout(ctx, u.ID, dev.ID)
	h.d.NotifySecurityChange(ctx, u.Email, app.SecurityKDFChanged)
	return httpx.NoContent(w)
}

// secretVerification is upstream's PasswordOrOtpData.
type secretVerification struct {
	MasterPasswordHash string `json:"masterPasswordHash"`
	OTP                string `json:"otp"`
}

func (h *handler) checkSecret(w http.ResponseWriter, r *http.Request) (*model.User, error) {
	var req secretVerification
	if err := h.decode(w, r, &req); err != nil {
		return nil, err
	}
	u := auth.User(r.Context())
	if err := CheckSecret(r.Context(), h.d, u, req.MasterPasswordHash, req.OTP); err != nil {
		return nil, err
	}
	return u, nil
}

func (h *handler) postSecurityStamp(w http.ResponseWriter, r *http.Request) error {
	u, err := h.checkSecret(w, r)
	if err != nil {
		return err
	}
	ctx := r.Context()
	// "Deauthorize sessions" also ends API key logins (see SetPassword).
	u.APIKey = nil
	if err := SaveWithNewStamp(ctx, h.d, u); err != nil {
		return SaveError(err)
	}
	h.d.Notifier.Logout(ctx, u.ID, "")
	h.d.NotifySecurityChange(ctx, u.Email, app.SecuritySessions)
	// "Deauthorize sessions": forget every device as upstream does.
	devs, err := h.d.Store.ListDevices(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	for _, dv := range devs {
		if err := h.d.Store.DeleteDevice(ctx, dv.ID, u.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return httpx.Internal(err)
		}
		if dv.PushToken != nil && dv.PushUUID != nil {
			h.d.PushDevices().UnregisterDevice(ctx, *dv.PushUUID)
		}
	}
	return httpx.NoContent(w)
}

func (h *handler) verifyPassword(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		MasterPasswordHash string `json:"masterPasswordHash"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.User(ctx)
	if err := CheckPasswordLimited(ctx, h.d, u, req.MasterPasswordHash); err != nil {
		return err
	}
	UpgradePasswordIterations(ctx, h.d, u, req.MasterPasswordHash)
	return httpx.JSON(w, MasterPasswordPolicy(ctx, h.d, u))
}

// ---- email change ----

func (h *handler) postEmailToken(w http.ResponseWriter, r *http.Request) error {
	if !h.d.Config.EmailChangeAllowed {
		return httpx.BadRequest("Email change is not allowed.")
	}
	var req struct {
		MasterPasswordHash string `json:"masterPasswordHash"`
		NewEmail           string `json:"newEmail"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.User(ctx)
	if err := CheckPasswordLimited(ctx, h.d, u, req.MasterPasswordHash); err != nil {
		return err
	}
	newEmail := store.NormalizeEmail(req.NewEmail)
	if !ValidEmail(newEmail) {
		return httpx.BadRequest("The NewEmail field is not a valid e-mail address.")
	}
	// The domain rule depends on the address only, never on whether it is
	// registered, so it may answer differently.
	if len(h.d.Config.SignupsDomainsAllowed) > 0 && !h.d.Config.SignupAllowedFor(newEmail) {
		return httpx.BadRequest("Email domain not allowed")
	}
	// Whether newEmail already has an account must not show in the answer
	// (any logged-in user could otherwise enumerate accounts): same status,
	// body, stored state and timing either way. For a registered address the
	// pending change gets a code nobody was told, so POST /accounts/email
	// answers "Token mismatch" exactly as for a wrong code; its owner gets a
	// notice instead of a token. (Deviation from vaultwarden, which answers
	// 400 "Email already in use"; upstream mails the owner and answers alike.)
	existing, lookupErr := h.d.Store.GetUserByEmail(ctx, newEmail)
	if lookupErr != nil && !errors.Is(lookupErr, store.ErrNotFound) {
		return httpx.Internal(lookupErr)
	}
	token := crypto.RandomDigits(6)
	hash := crypto.HashCode(h.d.CodeKey, crypto.PurposeEmailChange, token)
	exp := h.d.Now().Add(h.d.Config.EmailTokenLifetime)
	u.EmailNew, u.EmailNewToken, u.EmailNewTokenExpiresAt = &newEmail, &hash, &exp
	if err := h.d.Store.UpdateUser(ctx, u); err != nil {
		return SaveError(err)
	}
	var send func(context.Context) error
	if h.d.Config.MailEnabled() {
		if lookupErr == nil {
			// The code stored above is never delivered for a registered address.
			if existing.HasMasterPassword() {
				requester := u.Email
				send = func(ctx context.Context) error {
					return h.d.Mailer.SendChangeEmailExisting(ctx, newEmail, requester)
				}
			}
		} else {
			send = func(ctx context.Context) error { return h.d.Mailer.SendChangeEmail(ctx, newEmail, token) }
		}
	}
	h.d.MailUniformly(ctx, app.MailKindChangeEmail, newEmail, send)
	return httpx.NoContent(w)
}

func (h *handler) postEmail(w http.ResponseWriter, r *http.Request) error {
	if !h.d.Config.EmailChangeAllowed {
		return httpx.BadRequest("Email change is not allowed.")
	}
	var req struct {
		MasterPasswordHash    string               `json:"masterPasswordHash"`
		NewEmail              string               `json:"newEmail"`
		Key                   string               `json:"key"`
		NewMasterPasswordHash string               `json:"newMasterPasswordHash"`
		Token                 httpx.NumberOrString `json:"token"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	ctx := r.Context()
	u, dev := auth.User(ctx), auth.Device(ctx)
	if err := CheckPasswordLimited(ctx, h.d, u, req.MasterPasswordHash); err != nil {
		return err
	}
	newEmail := store.NormalizeEmail(req.NewEmail)
	if u.EmailNew == nil || u.EmailNewToken == nil {
		return httpx.BadRequest("No email change pending")
	}
	if *u.EmailNew != newEmail {
		return httpx.BadRequest("Email change mismatch")
	}
	if u.EmailNewTokenExpiresAt == nil || !h.d.Now().Before(*u.EmailNewTokenExpiresAt) ||
		!crypto.CodeMatches(h.d.CodeKey, crypto.PurposeEmailChange, strings.TrimSpace(string(req.Token)), *u.EmailNewToken) {
		// One attempt per code: a wrong guess voids it, so the 6 digits
		// cannot be brute-forced. (Upstream keeps the code until used.)
		u.EmailNew, u.EmailNewToken, u.EmailNewTokenExpiresAt = nil, nil, nil
		if err := h.d.Store.UpdateUser(ctx, u); err != nil {
			return SaveError(err)
		}
		return httpx.BadRequest("Token mismatch")
	}
	if req.NewMasterPasswordHash == "" || len(req.NewMasterPasswordHash) > 1024 || !ValidEncString(req.Key, MaxEncStringLen) {
		return httpx.BadRequest("Invalid request!")
	}
	old := u.Email
	now := h.d.Now()
	u.Email = newEmail
	u.EmailNew, u.EmailNewToken, u.EmailNewTokenExpiresAt = nil, nil, nil
	// The code went to the new address, so it is verified when mail is on.
	if h.d.Config.MailEnabled() {
		u.VerifiedAt = &now
	} else {
		u.VerifiedAt = nil
	}
	SetPassword(h.d.Config, u, req.NewMasterPasswordHash)
	u.AKey = req.Key
	if err := SaveWithNewStamp(ctx, h.d, u); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return httpx.BadRequest("Email already in use")
		}
		return SaveError(err)
	}
	if err := h.d.Hooks.AfterEmailChange(ctx, u, old); err != nil {
		h.d.Log.Error("after email change hooks", "err", err)
	}
	h.d.Notifier.Logout(ctx, u.ID, dev.ID)
	// To the old address: its owner is the one who must hear of the change.
	// The new address is not named; the mail carries no value of the change.
	h.d.NotifySecurityChange(ctx, old, app.SecurityEmailChanged)
	return httpx.NoContent(w)
}

// ---- email verification ----

func (h *handler) postVerifyEmail(w http.ResponseWriter, r *http.Request) error {
	if !h.d.Config.MailEnabled() {
		return httpx.BadRequest("Cannot verify email address")
	}
	ctx := r.Context()
	u := auth.User(ctx)
	if u.VerifiedAt != nil {
		return httpx.NoContent(w) // nothing to verify, nothing to send
	}
	// Same budgets as the other mail routes: per user, and per recipient plus
	// the global hourly cap that every mail anyone can trigger shares.
	if !h.d.Limits.TwoFactor.Allow("mail:"+u.ID) || !h.d.MailAllowed(app.MailKindVerifyEmail, u.Email) {
		return httpx.TooManyRequests()
	}
	tok, err := VerifyEmailToken(h.d, u)
	if err != nil {
		return httpx.Internal(err)
	}
	if err := h.d.Mailer.SendVerifyEmail(ctx, u.Email, u.ID, tok); err != nil {
		h.d.Log.Error("sending verify email", "err", err)
	}
	return httpx.NoContent(w)
}

func (h *handler) postVerifyEmailToken(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		UserID string `json:"userId"`
		Token  string `json:"token"`
	}
	if err := httpx.DecodeJSON(w, r, httpx.MaxUnauthBody, &req); err != nil {
		return err
	}
	ctx := r.Context()
	invalid := httpx.BadRequest("Invalid claim")
	if !crypto.IsUUID(req.UserID) {
		return invalid
	}
	u, err := h.d.Store.GetUser(ctx, strings.ToLower(req.UserID))
	if err != nil || !verifyUserToken(h.d, auth.KindVerifyEmail, req.Token, u) {
		return invalid
	}
	now := h.d.Now()
	u.VerifiedAt, u.LastVerifyingAt, u.LoginVerifyCount = &now, nil, 0
	if err := h.d.Store.UpdateUser(ctx, u); err != nil {
		return SaveError(err)
	}
	return httpx.NoContent(w)
}

// ---- deletion ----

func (h *handler) postDeleteRecover(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Email string `json:"email"`
	}
	if err := httpx.DecodeJSON(w, r, httpx.MaxUnauthBody, &req); err != nil {
		return err
	}
	if !h.d.Config.MailEnabled() {
		// Without mail nobody could prove ownership; deleting needs a login.
		return httpx.BadRequest("Please contact the administrator to delete your account")
	}
	ctx := r.Context()
	u, err := h.d.Store.GetUserByEmail(ctx, req.Email)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return httpx.Internal(err)
	}
	var send func(context.Context) error
	if err == nil && u.HasMasterPassword() {
		tok, err := deleteToken(h.d, u)
		if err != nil {
			return httpx.Internal(err)
		}
		send = func(ctx context.Context) error { return h.d.Mailer.SendDeleteAccount(ctx, u.Email, u.ID, tok) }
	}
	h.d.MailUniformly(ctx, app.MailKindDeleteRecover, req.Email, send)
	return httpx.NoContent(w)
}

func (h *handler) postDeleteRecoverToken(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		UserID string `json:"userId"`
		Token  string `json:"token"`
	}
	if err := httpx.DecodeJSON(w, r, httpx.MaxUnauthBody, &req); err != nil {
		return err
	}
	ctx := r.Context()
	invalid := httpx.BadRequest("Invalid claim")
	if !crypto.IsUUID(req.UserID) {
		return invalid
	}
	u, err := h.d.Store.GetUser(ctx, strings.ToLower(req.UserID))
	if err != nil || !verifyUserToken(h.d, auth.KindDelete, req.Token, u) {
		return invalid
	}
	if err := DeleteUser(ctx, h.d, u); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

func (h *handler) deleteAccount(w http.ResponseWriter, r *http.Request) error {
	u, err := h.checkSecret(w, r)
	if err != nil {
		return err
	}
	if err := DeleteUser(r.Context(), h.d, u); err != nil {
		return err
	}
	return httpx.NoContent(w)
}

// beforeUserRowDelete is a test seam (export_test.go): it runs in the
// delete transaction after the hooks, right before the user row goes, and
// may fail the deletion.
var beforeUserRowDelete atomic.Pointer[func() error]

// DeleteUser runs the before-delete hooks and deletes the user in one
// transaction; foreign keys remove everything the user owns. Used by the
// admin module too.
func DeleteUser(ctx context.Context, d *app.Deps, u *model.User) error {
	// The devices go with the user, so note the push devices first: the
	// relay must still be told to log them out and to forget them.
	devs, derr := d.Store.ListDevices(ctx, u.ID)
	if derr != nil {
		d.Log.Warn("listing devices before user delete", "err", derr)
	}
	// Files on disk cannot be rolled back: the hooks only mark what to
	// remove, and it is removed once the transaction has committed. A failed
	// or refused deletion, or one whose commit result is unknown, keeps them.
	var rs app.Removals
	err := d.Store.Tx(ctx, func(tx *store.Store) error {
		var err error
		if rs, err = d.Hooks.BeforeUserDelete(ctx, tx, u); err != nil {
			return err
		}
		if f := beforeUserRowDelete.Load(); f != nil {
			if err := (*f)(); err != nil {
				return err
			}
		}
		return tx.DeleteUser(ctx, u.ID)
	})
	if err != nil {
		rs.Cancel()
	} else {
		rs.Done()
	}
	if err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			return he
		}
		return httpx.Internal(err)
	}
	d.Notifier.Logout(ctx, u.ID, "")
	// Logout first: the relay needs the devices to deliver it (the queue
	// has several workers, so this is best effort ordering).
	hadPush := false
	for _, dv := range devs {
		hadPush = hadPush || dv.PushToken != nil
	}
	if hadPush {
		d.PushDevices().LogoutUser(ctx, u.ID)
	}
	for _, dv := range devs {
		if dv.PushToken != nil && dv.PushUUID != nil {
			d.PushDevices().UnregisterDevice(ctx, *dv.PushUUID)
		}
	}
	d.Log.Info("user deleted", "user", u.ID)
	return nil
}

// ---- password hint ----

func (h *handler) passwordHint(w http.ResponseWriter, r *http.Request) error {
	const noHint = "Sorry, you have no password hint..."
	cfg := h.d.Config
	if !cfg.PasswordHintsAllowed || (!cfg.MailEnabled() && !cfg.ShowPasswordHint) {
		return httpx.BadRequest("This server is not configured to provide password hints.")
	}
	var req struct {
		Email string `json:"email"`
	}
	if err := httpx.DecodeJSON(w, r, httpx.MaxUnauthBody, &req); err != nil {
		return err
	}
	ctx := r.Context()
	u, err := h.d.Store.GetUserByEmail(ctx, req.Email)
	if err != nil || !u.HasMasterPassword() {
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return httpx.Internal(err)
		}
		if cfg.MailEnabled() {
			// Do not reveal that the account does not exist.
			h.d.MailUniformly(ctx, app.MailKindPasswordHint, req.Email, nil)
			return httpx.NoContent(w)
		}
		return httpx.BadRequest(noHint)
	}
	if cfg.MailEnabled() {
		h.d.MailUniformly(ctx, app.MailKindPasswordHint, req.Email, func(ctx context.Context) error {
			return h.d.Mailer.SendPasswordHint(ctx, u.Email, u.PasswordHint)
		})
		return httpx.NoContent(w)
	}
	if u.PasswordHint != nil {
		return httpx.BadRequest("Your password hint is: " + *u.PasswordHint)
	}
	return httpx.BadRequest(noHint)
}

// ---- API key ----

func (h *handler) apiKey(w http.ResponseWriter, r *http.Request) error { return h.updateAPIKey(w, r) }

func (h *handler) rotateAPIKey(w http.ResponseWriter, r *http.Request) error {
	return h.updateAPIKey(w, r)
}

// updateAPIKey returns a fresh personal API key (client_secret).
//
// Deviation from upstream: the key is stored as a SHA-256 hash, so it can be
// shown only once, when created. "View API key" therefore issues a new key
// (invalidating the old one) instead of displaying the stored one.
func (h *handler) updateAPIKey(w http.ResponseWriter, r *http.Request) error {
	u, err := h.checkSecret(w, r)
	if err != nil {
		return err
	}
	key := crypto.RandomAlnum(30)
	hash := crypto.HashToken(key)
	u.APIKey = &hash
	if err := h.d.Store.UpdateUser(r.Context(), u); err != nil {
		return SaveError(err)
	}
	h.d.NotifySecurityChange(r.Context(), u.Email, app.SecurityAPIKey)
	return httpx.JSON(w, map[string]any{
		"apiKey": key, "revisionDate": FormatDate(u.UpdatedAt), "object": "apiKey",
	})
}

// ---- devices ----

func deviceJSON(dv *model.Device) map[string]any {
	enc := func(s *string) any {
		if s == nil || *s == "" {
			return nil
		}
		return *s
	}
	return map[string]any{
		"id":                       dv.ID,
		"name":                     dv.Name,
		"type":                     dv.Type,
		"identifier":               dv.ID,
		"creationDate":             FormatDate(dv.CreatedAt),
		"lastActivityDate":         FormatDate(dv.UpdatedAt),
		"isTrusted":                dv.IsTrusted(),
		"encryptedUserKey":         enc(dv.EncryptedUserKey),
		"encryptedPublicKey":       enc(dv.EncryptedPublicKey),
		"devicePendingAuthRequest": nil,
		"object":                   "device",
	}
}

// knownDevice answers the unauthenticated question the official clients ask
// before login: has this e-mail address logged in from this device
// identifier? They use the answer only to offer "log in with device". It
// is true only for an identifier the account's own device sent, which is a
// 128-bit random value the client generated: a caller who does not already
// hold that device's identifier learns nothing, in particular not whether
// the address has an account (false either way). The answer costs one
// query whether or not the address exists, and the route is rate limited
// per IP (Unauth), as upstream and vaultwarden answer it.
func (h *handler) knownDevice(w http.ResponseWriter, r *http.Request) error {
	b64 := strings.TrimRight(r.Header.Get("X-Request-Email"), "=")
	devID := r.Header.Get("X-Device-Identifier")
	if b64 == "" || devID == "" || len(b64) > 1024 || len(devID) > 128 {
		return httpx.BadRequest("X-Request-Email and X-Device-Identifier are required")
	}
	email, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return httpx.BadRequest("X-Request-Email value failed to decode as base64url")
	}
	ok, err := h.d.Store.DeviceExists(r.Context(), string(email), devID)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, ok)
}

func (h *handler) listDevices(w http.ResponseWriter, r *http.Request) error {
	devs, err := h.d.Store.ListDevices(r.Context(), auth.User(r.Context()).ID)
	if err != nil {
		return httpx.Internal(err)
	}
	out := make([]any, 0, len(devs))
	for _, dv := range devs {
		out = append(out, deviceJSON(dv))
	}
	return httpx.JSON(w, map[string]any{"data": out, "continuationToken": nil, "object": "list"})
}

func (h *handler) getDevice(w http.ResponseWriter, r *http.Request) error {
	dv, err := h.d.Store.GetDevice(r.Context(), r.PathValue("id"), auth.User(r.Context()).ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return httpx.NotFound("No device found")
		}
		return httpx.Internal(err)
	}
	return httpx.JSON(w, deviceJSON(dv))
}

// putDeviceToken stores the push token of the calling device and registers
// it with the push relay (when configured; best-effort and asynchronous, so
// a relay outage never fails this request). Like upstream, the token always
// goes to the authenticated device, whatever id is in the path. An empty
// token clears the device's token like clear-token does.
func (h *handler) putDeviceToken(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		PushToken string `json:"pushToken"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if len(req.PushToken) > 1024 {
		return httpx.BadRequest("Invalid push token")
	}
	ctx := r.Context()
	dv := auth.Device(ctx)
	if req.PushToken == "" {
		if dv.PushToken != nil {
			if err := h.d.Store.SetDevicePushToken(ctx, dv.ID, dv.UserID, nil); err != nil {
				return httpx.Internal(err)
			}
			if dv.PushUUID != nil {
				h.d.PushDevices().UnregisterDevice(ctx, *dv.PushUUID)
			}
		}
		return httpx.NoContent(w)
	}
	// Upstream skips the registration when the token did not change.
	if dv.PushToken != nil && *dv.PushToken == req.PushToken {
		return httpx.NoContent(w)
	}
	if err := h.d.Store.SetDevicePushToken(ctx, dv.ID, dv.UserID, &req.PushToken); err != nil {
		return httpx.Internal(err)
	}
	cp := *dv
	cp.PushToken = &req.PushToken
	h.d.PushDevices().RegisterDevice(ctx, &cp)
	return httpx.NoContent(w)
}

// clearDeviceToken is called unauthenticated by mobile clients on logout,
// when their access token is already gone. It removes the push token of
// every device row with that client device id and unregisters it from the
// relay, as vaultwarden does. The caller proves nothing but knowing the
// (random, client-chosen) device id, so the effect is limited on purpose:
// it can only switch push off for that device until the app registers
// again, never read or change anything else, and it is rate limited per IP.
// The answer is 200 whether or not such a device exists (upstream answers
// 404 for an unknown one), so it cannot be used to probe identifiers. The
// current official web, desktop and mobile clients do not call it; it stays
// for older apps, as in vaultwarden.
func (h *handler) clearDeviceToken(w http.ResponseWriter, r *http.Request) error {
	id := r.PathValue("id")
	if !crypto.IsUUID(id) {
		return httpx.NoContent(w)
	}
	ctx := r.Context()
	pushIDs, err := h.d.Store.ClearPushTokensByDeviceID(ctx, id)
	if err != nil {
		return httpx.Internal(err)
	}
	for _, p := range pushIDs {
		h.d.PushDevices().UnregisterDevice(ctx, p)
	}
	return httpx.NoContent(w)
}

// removeDevice ends one session: the device row goes, so its access tokens,
// refresh token and remember token stop working at once (the websocket drops
// at the next revalidation), its pending login-with-device requests are
// deleted and its push registration is removed at the relay. Upstream marks
// the device inactive and clears its trust keys; wardend has no inactive
// state and a device that logs in again is simply registered again.
func (h *handler) removeDevice(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	pushID, err := h.d.Store.RemoveDevice(ctx, r.PathValue("id"), auth.User(ctx).ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return httpx.NotFound("No device found")
		}
		return httpx.Internal(err)
	}
	if pushID != "" {
		h.d.PushDevices().UnregisterDevice(ctx, pushID)
	}
	return httpx.NoContent(w)
}

func (h *handler) deviceLostTrust(w http.ResponseWriter, r *http.Request) error {
	dv := auth.Device(r.Context())
	if err := h.d.Store.ClearDeviceKeys(r.Context(), dv.UserID, []string{dv.ID}); err != nil {
		return httpx.Internal(err)
	}
	return httpx.NoContent(w)
}

func (h *handler) devicesUntrust(w http.ResponseWriter, r *http.Request) error {
	var req struct {
		Devices []string `json:"devices"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if len(req.Devices) > 1000 {
		return httpx.BadRequest("Too many devices")
	}
	u := auth.User(r.Context())
	// Scoped to the user's own devices by the query.
	if err := h.d.Store.ClearDeviceKeys(r.Context(), u.ID, req.Devices); err != nil {
		return httpx.Internal(err)
	}
	return httpx.NoContent(w)
}

func (h *handler) tasks(w http.ResponseWriter, _ *http.Request) error {
	return httpx.JSON(w, map[string]any{"data": []any{}, "continuationToken": nil, "object": "list"})
}
