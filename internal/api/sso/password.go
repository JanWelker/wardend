package sso

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// setPasswordReq is the body of POST /api/accounts/set-password: the current
// shape (masterPasswordAuthentication + masterPasswordUnlock + accountKeys)
// or the legacy one (masterPasswordHash, key, keys, kdf*).
type setPasswordReq struct {
	MasterPasswordHash string             `json:"masterPasswordHash"`
	Key                string             `json:"key"`
	Keys               *accounts.KeysJSON `json:"keys"`
	accounts.KDFJSON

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
	AccountKeys *accounts.AccountKeysJSON `json:"accountKeys"`

	MasterPasswordHint *string `json:"masterPasswordHint"`
	OrgIdentifier      string  `json:"orgIdentifier"`
}

var errShape = &httpx.Error{Status: http.StatusUnprocessableEntity, Message: "Unexpected SetPasswordData format"}

// setPassword lets an account created by SSO set its first master password.
// Only an account without a master password and without keys, linked to an
// SSO identity, may: it cannot replace a password, and it is not a way to
// an account that SSO did not create or link.
func (h *handler) setPassword(w http.ResponseWriter, r *http.Request) error {
	if !h.enabled() {
		return errNotAvailable
	}
	ctx := r.Context()
	d := h.d
	u := auth.User(ctx)
	var req setPasswordReq
	if err := httpx.DecodeJSON(w, r, d.Config.MaxJSONBody, &req); err != nil {
		return err
	}
	if u.HasMasterPassword() || u.PrivateKey != nil || u.AKey != "" {
		return httpx.BadRequest("Account already initialized, cannot set password")
	}
	if _, err := d.Store.GetSSOIdentityByUser(ctx, u.ID); errors.Is(err, store.ErrNotFound) {
		return httpx.BadRequest("Account already initialized, cannot set password")
	} else if err != nil {
		return httpx.Internal(err)
	}

	var hash, key string
	var kdf accounts.KDF
	var keyID *string
	switch {
	case req.MasterPasswordAuthentication != nil || req.MasterPasswordUnlock != nil:
		a, un := req.MasterPasswordAuthentication, req.MasterPasswordUnlock
		if a == nil || un == nil || req.Keys != nil || req.MasterPasswordHash != "" || req.Key != "" {
			return errShape
		}
		ak, ok1 := a.Kdf.KDF()
		uk, ok2 := un.Kdf.KDF()
		if !ok1 || !ok2 || !ak.Equal(uk) || a.Salt != u.Email || un.Salt != u.Email {
			return errShape
		}
		hash, key, kdf, keyID = a.MasterPasswordAuthenticationHash, un.MasterKeyWrappedUserKey, ak, un.ContainedKeyID
	default:
		if req.AccountKeys != nil && req.Keys != nil {
			return errShape
		}
		k, ok := req.KDF()
		if !ok {
			return httpx.BadRequest("KDF parameters are missing.")
		}
		hash, key, kdf = req.MasterPasswordHash, req.Key, k
	}
	if strings.TrimSpace(hash) == "" || len(hash) > 300 {
		return httpx.BadRequest("The MasterPasswordHash field is required.")
	}
	if !accounts.ValidEncString(key, accounts.MaxEncStringLen) {
		return httpx.BadRequest("The Key field is required.")
	}
	if err := accounts.ValidateKDF(d.Config, kdf); err != nil {
		return err
	}
	hint := accounts.CleanHint(req.MasterPasswordHint)
	if hint != nil && len([]rune(*hint)) > accounts.MaxHintLen {
		return httpx.BadRequest("The field MasterPasswordHint must be a string with a maximum length of 50.")
	}
	if err := accounts.CheckHint(d.Config, hint); err != nil {
		return err
	}
	keys, err := accounts.ValidateAccountKeys(req.AccountKeys, req.Keys)
	if err != nil {
		return err
	}
	pw := &model.User{}
	accounts.SetPassword(d.Config, pw, hash)
	err = d.Store.Tx(ctx, func(tx *store.Store) error {
		cur, err := tx.GetUser(ctx, u.ID)
		if err != nil {
			return err
		}
		if cur.HasMasterPassword() || cur.PrivateKey != nil || cur.AKey != "" {
			return httpx.BadRequest("Account already initialized, cannot set password")
		}
		now := d.Now()
		accounts.ApplyKDF(cur, kdf)
		cur.Salt, cur.PasswordHash, cur.PasswordIterations = pw.Salt, pw.PasswordHash, pw.PasswordIterations
		cur.AKey, cur.PasswordHint, cur.UpdatedAt = key, hint, now
		if keys.V2 != nil {
			cur.KeyID = keyID
		}
		if err := keys.Apply(ctx, tx, cur, now); err != nil {
			return err
		}
		// The stamp stays: the session that sets the password goes on (as
		// upstream). Every other session of this account is an SSO one too.
		if err := tx.UpdateUser(ctx, cur); err != nil {
			return accounts.SaveError(err)
		}
		u = cur
		return nil
	})
	if err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			return he
		}
		return httpx.Internal(err)
	}
	// Like a registration, but pending organization invitations are not
	// accepted here (InvitationTaken false): joining an organization needs
	// the user's own acceptance through the invitation, not a login at the
	// provider. vaultwarden accepts them. Emergency access invitations are
	// linked as on any registration (the address is verified only when the
	// provider said so). orgIdentifier names wardend's one provider, not an
	// organization to join.
	info := app.RegistrationInfo{EmailVerified: u.VerifiedAt != nil}
	if err := d.Hooks.AfterRegister(ctx, u, info); err != nil {
		d.Log.Error("sso set-password: after-register hooks", "user", u.ID, "err", err)
	}
	if d.Config.MailEnabled() {
		if err := d.Mailer.SendWelcome(ctx, u.Email); err != nil {
			d.Log.Error("sending welcome mail", "err", err)
		}
	}
	d.Log.Info("sso: master password set", "user", u.ID, "ip", httpx.ClientIPString(ctx))
	return httpx.JSON(w, map[string]any{"object": "set-password"})
}

// ---- the fake organization of the SSO flow ----

func (h *handler) fakeAutoEnroll(w http.ResponseWriter, _ *http.Request) error {
	return httpx.JSON(w, map[string]any{"id": FakeOrgID, "identifier": FakeOrgID, "resetPasswordEnabled": false})
}

// fakeMasterPasswordPolicy serves WARDEND_SSO_MASTER_PASSWORD_POLICY to the
// set-password page. Policies of real organizations still apply at login.
func (h *handler) fakeMasterPasswordPolicy(w http.ResponseWriter, _ *http.Request) error {
	p := h.d.Config.SSO.MasterPasswordPolicy
	if !h.enabled() || p == nil {
		return httpx.NotFound("")
	}
	return httpx.JSON(w, map[string]any{
		"id": FakeOrgID, "organizationId": FakeOrgID, "type": int(app.PolicyMasterPassword),
		"data": p, "enabled": true, "object": "policy",
	})
}

var fakeKey struct {
	once sync.Once
	pub  string
	err  error
}

// fakeOrgKey: the set-password flow wraps an account recovery key with the
// organization's public key even for the fake organization; it is never
// sent back, so the key pair is made once and its private half dropped.
func (h *handler) fakeOrgKey(w http.ResponseWriter, _ *http.Request) error {
	if !h.enabled() {
		return httpx.NotFound("")
	}
	fakeKey.once.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			fakeKey.err = err
			return
		}
		der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
		fakeKey.pub, fakeKey.err = base64.StdEncoding.EncodeToString(der), err
	})
	if fakeKey.err != nil {
		return httpx.Internal(fakeKey.err)
	}
	return httpx.JSON(w, map[string]any{"object": "organizationPublicKey", "publicKey": fakeKey.pub})
}
