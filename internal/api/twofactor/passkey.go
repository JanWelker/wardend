package twofactor

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/api/identity"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Passkey login. The WebAuthn state of each ceremony is not stored: it goes
// to the client in a signed token (auth.KindWebAuthn) that comes back with
// the next request. webauthn_credentials.last_challenge_issued_at makes
// every assertion single use: a challenge is accepted only if it was issued
// after the last one this credential answered.

const maxPasskeys = 5

const (
	scopeAuthentication = "authentication"
	scopeUpdateKeySet   = "updatekeyset"
	scopeRegistration   = "registration"
)

func scopeLifetime(scope string) time.Duration {
	if scope == scopeRegistration {
		return 7 * time.Minute
	}
	return 17 * time.Minute
}

type passkeyClaims struct {
	auth.Base
	Scope      string               `json:"scope"`
	IssuedAtMs int64                `json:"issued_at"` // microseconds, see issuedAt
	State      webauthn.SessionData `json:"state"`
}

var errPasskeyUnavailable = httpx.BadRequest("Passkey login is not available.")

// issuedAt returns a strictly increasing challenge time (microseconds), so
// two challenges issued within the same clock tick still differ and a
// replayed one is always recognised.
func (h *handler) issuedAt() int64 {
	now := h.d.Now().UnixMicro()
	for {
		last := h.lastIssued.Load()
		next := max(now, last+1)
		if h.lastIssued.CompareAndSwap(last, next) {
			return next
		}
	}
}

func (h *handler) encodeState(scope, userID string, s *webauthn.SessionData) (string, error) {
	c := &passkeyClaims{Scope: scope, IssuedAtMs: h.issuedAt(), State: *s}
	c.Subject = userID
	return h.d.Auth.Sign(auth.KindWebAuthn, c, scopeLifetime(scope))
}

// decodeState verifies a state token for scope and user ("" for login).
func (h *handler) decodeState(tok, scope, userID string) (*passkeyClaims, error) {
	c := &passkeyClaims{}
	if err := h.d.Auth.Verify(auth.KindWebAuthn, tok, c); err != nil || c.Scope != scope ||
		!crypto.ConstantTimeEqual(c.Subject, userID) {
		return nil, httpx.BadRequest("The token associated with your request is invalid or has expired. A valid token is required to continue.")
	}
	c.State.Expires = time.Time{} // the token's own expiry applies
	return c, nil
}

func (h *handler) assertionOptions(scope, userID string) (map[string]any, error) {
	assertion, session, err := h.waPK.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, httpx.Internal(err)
	}
	tok, err := h.encodeState(scope, userID, session)
	if err != nil {
		return nil, httpx.Internal(err)
	}
	opts, err := optionsJSON(assertion.Response)
	if err != nil {
		return nil, httpx.Internal(err)
	}
	opts["extensions"] = nil // the clients add PRF themselves
	return map[string]any{"options": opts, "token": tok, "object": "webAuthnLoginAssertionOptions"}, nil
}

// GET /identity/accounts/webauthn/assertion-options (unauthenticated, rate limited).
// errPasskeySSOOnly refuses new passkeys under WARDEND_SSO_ONLY.
var errPasskeySSOOnly = httpx.BadRequest("Passkeys cannot be created for your account. SSO login is required.")

func (h *handler) loginAssertionOptions(w http.ResponseWriter, _ *http.Request) error {
	if h.waPK == nil || h.d.Config.SSOOnly() {
		return errPasskeyUnavailable
	}
	out, err := h.assertionOptions(scopeAuthentication, "")
	if err != nil {
		return err
	}
	return httpx.JSON(w, out)
}

var errInvalidCredential = errors.New("invalid credential")

// assertPasskey verifies a discoverable assertion and marks its challenge
// answered. The user is the one named by the authenticator's user handle;
// the credential must belong to that user.
func (h *handler) assertPasskey(ctx context.Context, c *passkeyClaims, raw []byte) (*model.User, *model.WebAuthnCredential, error) {
	parsed, err := parseAssertion(raw)
	if err != nil {
		return nil, nil, errInvalidCredential
	}
	var (
		user *model.User
		row  *model.WebAuthnCredential
	)
	lookup := func(rawID, handle []byte) (webauthn.User, error) {
		uid, ok := userIDFromHandle(handle)
		if !ok {
			return nil, errInvalidCredential
		}
		u, err := h.d.Store.GetUser(ctx, uid)
		if err != nil {
			return nil, errInvalidCredential
		}
		cr, err := h.d.Store.GetWebAuthnCredentialByCredID(ctx, uid, base64.RawURLEncoding.EncodeToString(rawID))
		if err != nil {
			return nil, errInvalidCredential
		}
		var wc webauthn.Credential
		if err := json.Unmarshal([]byte(cr.Credential), &wc); err != nil {
			return nil, errInvalidCredential
		}
		user, row = u, cr
		return &waUser{id: userHandle(uid), name: u.Email, display: u.DisplayName(), creds: []webauthn.Credential{wc}}, nil
	}
	_, cred, err := h.waPK.ValidatePasskeyLogin(lookup, c.State, parsed)
	if err != nil || user == nil || row == nil {
		return nil, nil, errInvalidCredential
	}
	if cred.Authenticator.CloneWarning {
		h.d.Log.Warn("passkey signature counter did not increase", "user", user.ID)
		return nil, nil, errInvalidCredential
	}
	b, err := json.Marshal(cred)
	if err != nil {
		return nil, nil, err
	}
	ok, err := h.d.Store.UseWebAuthnChallenge(ctx, row.ID, user.ID, c.IssuedAtMs, string(b), h.d.Now())
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return nil, nil, errInvalidCredential
	}
	return user, row, nil
}

func prfStatus(c *model.WebAuthnCredential) int {
	switch {
	case !c.SupportsPRF:
		return 2 // unsupported
	case c.PRFEnabled():
		return 0 // enabled
	}
	return 1 // supported
}

func passkeyJSON(c *model.WebAuthnCredential) map[string]any {
	return map[string]any{
		"id":                 c.ID,
		"name":               c.Name,
		"prfStatus":          prfStatus(c),
		"encryptedUserKey":   c.EncryptedUserKey,
		"encryptedPublicKey": c.EncryptedPublicKey,
		"object":             "webauthnCredential",
	}
}

// webAuthnGrant is grant_type=webauthn on /identity/connect/token.
func (h *handler) webAuthnGrant(w http.ResponseWriter, r *http.Request, f httpx.Form) error {
	ctx := r.Context()
	d := h.d
	for _, k := range []string{"client_id", "token", "device_response", "scope", "device_identifier", "device_name", "device_type"} {
		if _, ok := f.Lookup(k); !ok {
			return httpx.IdentityError(http.StatusBadRequest, "invalid_request", k+" cannot be blank")
		}
	}
	if f.Get("scope") != auth.ScopePassword {
		return httpx.IdentityError(http.StatusBadRequest, "invalid_request", "Scope not supported")
	}
	ip, _ := httpx.ClientIP(ctx)
	if !d.Limits.Login.Allow(httpx.IPKey(ip)) {
		return httpx.IdentityError(http.StatusTooManyRequests, "invalid_request", "Too many requests, try again later.")
	}
	if h.waPK == nil {
		return httpx.IdentityError(http.StatusBadRequest, "invalid_grant", "Passkey login is not available")
	}
	invalid := httpx.IdentityError(http.StatusBadRequest, "invalid_grant", "Invalid credential")
	c := &passkeyClaims{}
	if err := d.Auth.Verify(auth.KindWebAuthn, f.Get("token"), c); err != nil || c.Scope != scopeAuthentication || c.Subject != "" {
		return invalid
	}
	c.State.Expires = time.Time{}
	u, cred, err := h.assertPasskey(ctx, c, []byte(f.Get("device_response")))
	if errors.Is(err, errInvalidCredential) {
		d.Log.Info("passkey login failed", "ip", ip.String())
		return invalid
	}
	if err != nil {
		return httpx.Internal(err)
	}
	if !u.Enabled {
		return httpx.IdentityError(http.StatusBadRequest, "invalid_grant", "This user has been disabled")
	}
	if err := identity.CheckClientVersion(u, r, f); err != nil {
		return err
	}
	if u.VerifiedAt == nil && d.Config.MailEnabled() && d.Config.SignupsVerify {
		return httpx.IdentityError(http.StatusBadRequest, "invalid_grant", "Please verify your email before trying again.")
	}
	dev, isNew, err := identity.LookupDevice(ctx, d, u, f)
	if err != nil {
		return err
	}
	// The authenticator's user verification replaces two-step login (as
	// upstream and the official server), but the organizations' two-step
	// policy still applies to users without 2FA.
	if n, err := d.Store.CountTwoFactors(ctx, u.ID); err != nil {
		return httpx.Internal(err)
	} else if n == 0 {
		if err := h.enforcePolicy(ctx, u, false, dev.Type, ip); err != nil {
			return err
		}
	}
	// CompleteLogin writes the response; it is captured so the passkey's PRF
	// unlock option can be added to UserDecryptionOptions.
	rec := httptest.NewRecorder()
	if err := identity.CompleteLogin(rec, r, d, identity.LoginParams{
		User: u, Device: dev, DeviceIsNew: isNew, Method: auth.MethodWebAuthn,
		ClientID: f.Get("client_id"), IssueRefresh: true,
	}); err != nil {
		return err
	}
	body := rec.Body.Bytes()
	if rec.Code == http.StatusOK && prfStatus(cred) == 0 {
		var m map[string]any
		if json.Unmarshal(body, &m) == nil {
			if udo, ok := m["UserDecryptionOptions"].(map[string]any); ok {
				udo["WebAuthnPrfOption"] = map[string]any{
					"EncryptedPrivateKey": cred.EncryptedPrivateKey,
					"EncryptedUserKey":    cred.EncryptedUserKey,
					"CredentialId":        cred.CredentialID,
					"Transports":          []string{},
				}
				return httpx.JSON(w, m)
			}
		}
	}
	for k, v := range rec.Header() {
		w.Header()[k] = v
	}
	w.WriteHeader(rec.Code)
	_, _ = w.Write(body)
	return nil
}

// ---- credential management ----

func (h *handler) listPasskeys(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	creds, err := h.d.Store.ListWebAuthnCredentials(ctx, auth.User(ctx).ID)
	if err != nil {
		return httpx.Internal(err)
	}
	data := make([]any, 0, len(creds))
	for _, c := range creds {
		data = append(data, passkeyJSON(c))
	}
	return httpx.JSON(w, map[string]any{"object": "list", "data": data, "continuationToken": nil})
}

func (h *handler) passkeyAttestationOptions(w http.ResponseWriter, r *http.Request) error {
	if h.waPK == nil {
		return errPasskeyUnavailable
	}
	// Passkey login would bypass the identity provider (as vaultwarden).
	// Existing passkeys stay listed so that they can be removed.
	if h.d.Config.SSOOnly() {
		return errPasskeySSOOnly
	}
	ctx := r.Context()
	u := auth.User(ctx)
	var sd secretData
	if err := h.decode(w, r, &sd); err != nil {
		return err
	}
	if err := h.verifySecret(ctx, u, sd); err != nil {
		return err
	}
	existing, err := h.d.Store.ListWebAuthnCredentials(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	var exclude []protocol.CredentialDescriptor
	for _, c := range existing {
		if id, err := base64.RawURLEncoding.DecodeString(c.CredentialID); err == nil {
			exclude = append(exclude, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: id})
		}
	}
	rrk := true
	creation, session, err := h.waPK.BeginRegistration(
		&waUser{id: userHandle(u.ID), name: u.Email, display: u.DisplayName()},
		webauthn.WithExclusions(exclude),
		// Logging in without a username needs a discoverable credential
		// with user verification.
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			RequireResidentKey: &rrk,
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			UserVerification:   protocol.VerificationRequired,
		}))
	if err != nil {
		return httpx.Internal(err)
	}
	tok, err := h.encodeState(scopeRegistration, u.ID, session)
	if err != nil {
		return httpx.Internal(err)
	}
	opts, err := optionsJSON(creation.Response)
	if err != nil {
		return httpx.Internal(err)
	}
	opts["extensions"] = nil
	return httpx.JSON(w, map[string]any{"options": opts, "token": tok, "object": "webauthnCredentialCreateOptions"})
}

func (h *handler) passkeyAssertionOptions(w http.ResponseWriter, r *http.Request) error {
	if h.waPK == nil {
		return errPasskeyUnavailable
	}
	ctx := r.Context()
	u := auth.User(ctx)
	var sd secretData
	if err := h.decode(w, r, &sd); err != nil {
		return err
	}
	if err := h.verifySecret(ctx, u, sd); err != nil {
		return err
	}
	out, err := h.assertionOptions(scopeUpdateKeySet, u.ID)
	if err != nil {
		return err
	}
	return httpx.JSON(w, out)
}

// validPRFKey: the user key is wrapped with an RSA key (EncString types
// 3-6), the others with a symmetric key (types 0-2, 7).
func validPRFKey(v string, rsa bool) bool {
	if !accounts.ValidEncString(v, 2000) {
		return false
	}
	t, _, _ := strings.Cut(v, ".")
	switch t {
	case "3", "4", "5", "6":
		return rsa
	case "0", "1", "2", "7":
		return !rsa
	}
	return false
}

func (h *handler) createPasskey(w http.ResponseWriter, r *http.Request) error {
	if h.waPK == nil {
		return errPasskeyUnavailable
	}
	// Passkey login would bypass the identity provider (as vaultwarden).
	// Existing passkeys stay listed so that they can be removed.
	if h.d.Config.SSOOnly() {
		return errPasskeySSOOnly
	}
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		DeviceResponse      json.RawMessage `json:"deviceResponse"`
		Name                string          `json:"name"`
		Token               string          `json:"token"`
		SupportsPRF         bool            `json:"supportsPrf"`
		EncryptedUserKey    *string         `json:"encryptedUserKey"`
		EncryptedPublicKey  *string         `json:"encryptedPublicKey"`
		EncryptedPrivateKey *string         `json:"encryptedPrivateKey"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	c, err := h.decodeState(req.Token, scopeRegistration, u.ID)
	if err != nil {
		return err
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || utf8.RuneCountInString(name) > 50 {
		return httpx.BadRequest("The field Name must be a string with a maximum length of 50.")
	}
	for _, k := range []struct {
		v     *string
		field string
		rsa   bool
	}{{req.EncryptedUserKey, "EncryptedUserKey", true}, {req.EncryptedPublicKey, "EncryptedPublicKey", false},
		{req.EncryptedPrivateKey, "EncryptedPrivateKey", false}} {
		if k.v != nil && !validPRFKey(*k.v, k.rsa) {
			return httpx.BadRequest("The field " + k.field + " is not a valid encrypted string.")
		}
	}
	fail := httpx.BadRequest("Unable to complete WebAuthn registration.")
	existing, err := h.d.Store.ListWebAuthnCredentials(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	if len(existing) >= maxPasskeys {
		return fail
	}
	parsed, err := parseAttestation(req.DeviceResponse)
	if err != nil {
		return fail.WithErr(err)
	}
	cred, err := h.waPK.CreateCredential(&waUser{id: userHandle(u.ID), name: u.Email, display: u.DisplayName()}, c.State, parsed)
	if err != nil {
		return fail.WithErr(err)
	}
	credID := base64.RawURLEncoding.EncodeToString(cred.ID)
	if len(credID) > 256 {
		return fail
	}
	b, err := json.Marshal(cred)
	if err != nil {
		return httpx.Internal(err)
	}
	now := h.d.Now()
	row := &model.WebAuthnCredential{ID: crypto.NewUUID(), UserID: u.ID, Name: name, CredentialID: credID,
		Credential: string(b), SupportsPRF: req.SupportsPRF, EncryptedUserKey: req.EncryptedUserKey,
		EncryptedPublicKey: req.EncryptedPublicKey, EncryptedPrivateKey: req.EncryptedPrivateKey,
		CreatedAt: now, UpdatedAt: now}
	if err := h.d.Store.CreateWebAuthnCredential(ctx, row); err != nil {
		if errors.Is(err, store.ErrConflict) {
			return fail
		}
		return httpx.Internal(err)
	}
	h.d.NotifySecurityChange(ctx, u.Email, app.SecurityPasskeyAdded)
	return httpx.JSON(w, passkeyJSON(row))
}

// updatePasskey turns on vault unlock for an existing PRF-capable passkey;
// the caller proves possession with a fresh assertion.
func (h *handler) updatePasskey(w http.ResponseWriter, r *http.Request) error {
	if h.waPK == nil {
		return errPasskeyUnavailable
	}
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		DeviceResponse      json.RawMessage `json:"deviceResponse"`
		Token               string          `json:"token"`
		EncryptedUserKey    string          `json:"encryptedUserKey"`
		EncryptedPublicKey  string          `json:"encryptedPublicKey"`
		EncryptedPrivateKey string          `json:"encryptedPrivateKey"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if !validPRFKey(req.EncryptedUserKey, true) || !validPRFKey(req.EncryptedPublicKey, false) ||
		!validPRFKey(req.EncryptedPrivateKey, false) {
		return httpx.BadRequest("The encrypted keys are not valid encrypted strings.")
	}
	c, err := h.decodeState(req.Token, scopeUpdateKeySet, u.ID)
	if err != nil {
		return err
	}
	fail := httpx.BadRequest("Unable to update credential.")
	owner, cred, err := h.assertPasskey(ctx, c, req.DeviceResponse)
	if errors.Is(err, errInvalidCredential) {
		return fail
	}
	if err != nil {
		return httpx.Internal(err)
	}
	// The assertion names its own user, which must be the caller.
	if owner.ID != u.ID || !cred.SupportsPRF {
		return fail
	}
	if err := h.d.Store.SetWebAuthnPRFKeys(ctx, cred.ID, u.ID, req.EncryptedUserKey, req.EncryptedPublicKey,
		req.EncryptedPrivateKey, h.d.Now()); err != nil {
		return httpx.Internal(err)
	}
	return httpx.NoContent(w)
}

func (h *handler) deletePasskey(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var sd secretData
	if err := h.decode(w, r, &sd); err != nil {
		return err
	}
	if err := h.verifySecret(ctx, u, sd); err != nil {
		return err
	}
	id := r.PathValue("id")
	if !crypto.IsUUID(id) {
		return httpx.NotFound("Credential not found.")
	}
	if err := h.d.Store.DeleteWebAuthnCredential(ctx, strings.ToLower(id), u.ID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return httpx.NotFound("Credential not found.")
		}
		return httpx.Internal(err)
	}
	h.d.NotifySecurityChange(ctx, u.Email, app.SecurityPasskeyRemoved)
	return httpx.NoContent(w)
}
