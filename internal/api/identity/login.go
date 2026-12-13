package identity

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Error messages. Unknown user, wrong password and (for API keys) unknown
// client id all produce the same message, so the endpoint does not reveal
// which accounts exist.
const (
	msgBadCredentials = "Username or password is incorrect. Try again"
	msgBadAccessCode  = "Username or access code is incorrect. Try again"
	msgBadClient      = "Invalid client credentials."
	msgDisabled       = "This user has been disabled"
	msgVerifyEmail    = "Please verify your email before trying again."
	msgSSORequired    = "SSO sign-in is required"
)

func invalidGrant(msg string) *httpx.Error {
	return httpx.IdentityError(http.StatusBadRequest, "invalid_grant", msg)
}
func invalidRequest(msg string) *httpx.Error {
	return httpx.IdentityError(http.StatusBadRequest, "invalid_request", msg)
}

func tooMany() *httpx.Error {
	e := httpx.IdentityError(http.StatusTooManyRequests, "invalid_request", "Too many requests, try again later.")
	return e
}

func requireFields(f httpx.Form, names ...string) error {
	for _, n := range names {
		if _, ok := f.Lookup(n); !ok {
			return invalidRequest(n + " cannot be blank")
		}
	}
	return nil
}

func (h *handler) token(w http.ResponseWriter, r *http.Request) error {
	// Every request is charged to the client IP before its body is read, so
	// an unlimited stream of requests cannot make the server buffer and
	// parse bodies first; the grants apply their own limits on top.
	if !h.d.Limits.Unauth.AllowIP(r) {
		return tooMany()
	}
	f, err := httpx.DecodeForm(w, r, httpx.MaxUnauthBody)
	if err != nil {
		return err
	}
	gt := f.Get("grant_type")
	// SSO-only: every first-factor login other than the identity provider is
	// refused: the password grant (which also carries login with device),
	// passkey login and the personal API key (userAPIKeyLogin). Deliberate
	// difference from vaultwarden, which keeps the API key: it is a
	// long-lived credential the provider never sees, so it would outlive a
	// revocation at the provider and an unlink. The CLI uses `bw login --sso`.
	if h.d.Config.SSOOnly() && (gt == "password" || gt == "webauthn") {
		return invalidGrant(msgSSORequired)
	}
	switch gt {
	case "password":
		return h.passwordLogin(w, r, f)
	case "refresh_token":
		return h.refresh(w, r, f)
	case "client_credentials":
		return h.clientCredentials(w, r, f)
	default:
		if g, ok := h.d.Hooks.Grant(gt); ok {
			return g(w, r, f)
		}
		return httpx.IdentityError(http.StatusBadRequest, "unsupported_grant_type", "Unsupported grant type.")
	}
}

func (h *handler) passwordLogin(w http.ResponseWriter, r *http.Request, f httpx.Form) error {
	ctx := r.Context()
	d := h.d
	if err := requireFields(f, "client_id", "password", "scope", "username", "device_identifier", "device_name", "device_type"); err != nil {
		return err
	}
	if f.Get("scope") != auth.ScopePassword {
		return invalidRequest("Scope not supported")
	}
	email := store.NormalizeEmail(f.Get("username"))
	ip, _ := httpx.ClientIP(ctx)
	// Every attempt is charged per IP. Failures are charged per (account,
	// IP) and to a much larger per-account backstop (app.Limiters.LoginAttempt),
	// so failures from other addresses never lock the owner out.
	acctKey := "acct:" + email
	if !d.Limits.Login.Allow(httpx.IPKey(ip)) {
		return tooMany()
	}
	// Every path below hashes once (the real check or its dummy twin): the
	// server-wide cap of unauthenticated hashing applies.
	// The slot is given back right after the check, not at the end of the
	// request: the second factor that follows can wait on the user.
	release, err := d.Limits.UnauthHashSlot(ctx)
	if err != nil {
		return err
	}
	release = sync.OnceFunc(release)
	defer release()
	u, err := d.Store.GetUserByEmail(ctx, email)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return httpx.Internal(err)
	}
	var account *model.User
	if err == nil {
		account = u
	}
	// A device that completed a login for the account before: exempt from
	// the account-wide in-memory backstop, and counted on its own row of the
	// persistent throttle.
	knownDev := LookupKnownDevice(ctx, d, account, f.Get("device_identifier"))
	known := knownDev != nil
	// Charged before the password is checked and refunded once it is correct:
	// a "blocked?" read first would let parallel guesses all pass it.
	refund, allowed := d.Limits.LoginAttempt(acctKey, ip, known)
	if !allowed {
		return tooMany()
	}
	password := f.Get("password")
	authRequestID, viaAuthRequest := f.Lookup("auth_request")
	// Behind the in-memory limits, a master password check is counted in the
	// database per address (see PasswordThrottle), whether or not the
	// address has an account. A login with device is not: its access code
	// belongs to a request the owner approved on a logged-in device, bound
	// to the requesting IP and device, so it cannot be guessed, and it stays
	// a way in for the owner while their address waits for a window.
	var attempt *PasswordAttempt
	if !viaAuthRequest {
		var terr error
		if attempt, terr = h.throttle.Begin(ctx, email, knownDev, tooMany()); terr != nil {
			refund() // nothing was checked
			return terr
		}
	}
	// The id of the account the address belongs to is logged with a failure,
	// never the address; an address without an account has none.
	fail := func(reason, msg string) error {
		attrs := []any{"reason", reason, "ip", ip.String()}
		if u != nil {
			attrs = append(attrs, "user", u.ID)
			httpx.SetLogUser(ctx, u.ID)
		}
		d.Log.Info("login failed", attrs...)
		return invalidGrant(msg)
	}

	if errors.Is(err, store.ErrNotFound) || (err == nil && !u.HasMasterPassword() && !viaAuthRequest) {
		// Spend the same time as a real check so timing does not reveal accounts.
		crypto.DummyVerify(password, d.Config.PasswordIterations)
		attempt.Failed(ctx, nil)
		return fail("unknown user", msgBadCredentials)
	}

	if viaAuthRequest {
		// With an auth request the "password" field carries the request's
		// access code, not a master password hash.
		accessCode := f.Get("password")
		err := d.Hooks.AuthRequests().VerifyLogin(ctx, u.ID, authRequestID, accessCode, f.Get("device_identifier"), ip)
		if err != nil {
			// Deviation from upstream: same message and the same hashing work
			// as an unknown account, so this path cannot enumerate accounts.
			crypto.DummyVerify(password, d.Config.PasswordIterations)
			return fail("auth request", msgBadCredentials)
		}
	} else if !accounts.CheckPassword(u, password) {
		attempt.Failed(ctx, u)
		return fail("password", msgBadCredentials)
	}
	release()
	refund()
	if err := attempt.Succeeded(ctx); err != nil {
		return err
	}
	if !u.Enabled {
		return invalidGrant(msgDisabled)
	}
	if err := CheckClientVersion(u, r, f); err != nil {
		return err
	}
	if !viaAuthRequest {
		accounts.UpgradePasswordIterations(ctx, d, u, password)
	}
	if u.VerifiedAt == nil && d.Config.MailEnabled() && d.Config.SignupsVerify {
		h.resendVerifyEmail(ctx, u)
		return invalidGrant(msgVerifyEmail)
	}

	dev, isNew, err := LookupDevice(ctx, d, u, f)
	if err != nil {
		return err
	}

	prov := (*int)(nil)
	if s, ok := f.Lookup("two_factor_provider"); ok {
		if p, err := strconv.Atoi(s); err == nil {
			prov = &p
		}
	}
	res, err := d.Hooks.TwoFactor().Login(ctx, app.TwoFactorLogin{
		User: u, Device: dev, DeviceIsNew: isNew, Provider: prov,
		Token:    strings.TrimSpace(f.Get("two_factor_token")),
		Remember: f.Get("two_factor_remember") == "1",
		ClientID: f.Get("client_id"), DeviceIdentifier: dev.ID, IP: ip,
	})
	if err != nil {
		var tfr *app.TwoFactorRequiredError
		if errors.As(err, &tfr) {
			return TwoFactorRequired(ctx, d, u, tfr, nil)
		}
		return err
	}

	// Like upstream, an auth request is consumed only after 2FA passed, so a
	// 2FA prompt does not burn it.
	if viaAuthRequest {
		ok, err := d.Hooks.AuthRequests().MarkUsed(ctx, authRequestID)
		if err != nil {
			return httpx.Internal(err)
		}
		if !ok {
			return invalidGrant(msgBadAccessCode)
		}
	}

	return CompleteLogin(w, r, d, LoginParams{
		User: u, Device: dev, DeviceIsNew: isNew, Method: auth.MethodPassword,
		ClientID: f.Get("client_id"), TwoFactorToken: res.RememberToken, IssueRefresh: true,
	})
}

// TwoFactorRequired renders the "Two factor required." answer of the token
// endpoint; extra adds fields (the SSO grant's SsoEmail2faSessionToken).
func TwoFactorRequired(ctx context.Context, d *app.Deps, u *model.User, e *app.TwoFactorRequiredError, extra map[string]any) error {
	providers := make([]string, len(e.Providers))
	p2 := map[string]any{}
	for i, p := range e.Providers {
		providers[i] = strconv.Itoa(p)
		p2[providers[i]] = nil
	}
	for k, v := range e.Providers2 {
		p2[k] = v
	}
	body := map[string]any{
		"error":                "invalid_grant",
		"error_description":    "Two factor required.",
		"TwoFactorProviders":   providers,
		"TwoFactorProviders2":  p2,
		"MasterPasswordPolicy": accounts.MasterPasswordPolicy(ctx, d, u),
	}
	for k, v := range extra {
		body[k] = v
	}
	return &httpx.Error{Status: http.StatusBadRequest, Message: "Two factor required.", Body: body}
}

func (h *handler) resendVerifyEmail(ctx context.Context, u *model.User) {
	d := h.d
	now := d.Now()
	if u.LastVerifyingAt != nil && now.Sub(*u.LastVerifyingAt) < verifyResendInterval {
		return
	}
	if u.LoginVerifyCount >= verifyResendLimit {
		return
	}
	u.LastVerifyingAt = &now
	u.LoginVerifyCount++
	if err := d.Store.UpdateUser(ctx, u); err != nil {
		d.Log.Error("saving verify state", "err", err)
		return
	}
	tok, err := accounts.VerifyEmailToken(d, u)
	if err != nil {
		d.Log.Error("verify token", "err", err)
		return
	}
	if err := d.Mailer.SendVerifyEmail(ctx, u.Email, u.ID, tok); err != nil {
		d.Log.Error("sending verify email", "err", err)
	}
}

// ---- devices ----

func validDeviceID(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// LookupDevice returns the device named by the form's
// device_identifier/device_name/device_type for u. A device that does not
// exist yet is returned unsaved with isNew=true; CompleteLogin inserts it.
// Like upstream, the row is written only after every check passed:
// nothing is stored for a login that never passes 2FA, so the new-device mail
// goes out on the login that completes, and /api/devices/knowndevice does not
// report devices of password-only attackers as known.
func LookupDevice(ctx context.Context, d *app.Deps, u *model.User, f httpx.Form) (*model.Device, bool, error) {
	id := f.Get("device_identifier")
	if !validDeviceID(id) {
		return nil, false, invalidRequest("Invalid device identifier")
	}
	name := strings.TrimSpace(f.Get("device_name"))
	if name == "" || len(name) > 128 {
		return nil, false, invalidRequest("Invalid device name")
	}
	typ, err := strconv.Atoi(f.Get("device_type"))
	if err != nil || typ < 0 || typ > 1000 {
		// iOS once sent "iOS"; anything unparseable is an unknown browser.
		typ = model.DeviceUnknownBrowser
	}
	dev, err := d.Store.GetDevice(ctx, id, u.ID)
	if err == nil {
		return dev, false, nil
	}
	if !errors.Is(err, store.ErrNotFound) {
		return nil, false, httpx.Internal(err)
	}
	now := d.Now()
	return &model.Device{ID: id, UserID: u.ID, CreatedAt: now, UpdatedAt: now, Name: name, Type: typ}, true, nil
}

// LoginParams describe a successful authentication to finish.
type LoginParams struct {
	User           *model.User
	Device         *model.Device
	DeviceIsNew    bool
	Method         string // auth.MethodPassword, auth.MethodWebAuthn, auth.MethodUserAPIKey, auth.MethodSSO
	ClientID       string
	TwoFactorToken string // remember token to return, if any
	IssueRefresh   bool   // false for API key logins, which re-login instead
}

// CompleteLogin sends the new-device mail, stores a new device and the 2FA
// remember token hash (in that order, so a mail that could not be queued
// under RequireDeviceEmail leaves no device behind), issues the tokens and
// writes the token response. Grant handlers registered with Hooks.RegisterGrant call it
// after authenticating the user themselves.
func CompleteLogin(w http.ResponseWriter, r *http.Request, d *app.Deps, p LoginParams) error {
	ctx := r.Context()
	u, dev := p.User, p.Device
	now := d.Now()
	if p.TwoFactorToken != "" {
		h := crypto.HashToken(p.TwoFactorToken)
		dev.TwoFactorRemember = &h
	}
	// The mail goes out before the device row exists: under
	// RequireDeviceEmail a device whose notification was not accepted must
	// stay unknown, or the retry of a refused login would find it known and
	// get tokens without the owner ever hearing of it.
	if p.DeviceIsNew && d.Config.MailEnabled() {
		err := d.Mailer.SendNewDeviceLoggedIn(ctx, u.Email, httpx.ClientIPString(ctx), now, dev.Name, dev.Type)
		if err != nil {
			d.Log.Error("sending new device email", "err", err)
			if d.Config.RequireDeviceEmail {
				return invalidGrant("Could not send login notification email. Please contact your administrator.")
			}
		}
	}
	if p.DeviceIsNew {
		if err := d.Store.CreateDevice(ctx, dev); err != nil {
			if !errors.Is(err, store.ErrConflict) {
				return httpx.Internal(err)
			}
			// A concurrent login created it first; use that row.
			existing, gerr := d.Store.GetDevice(ctx, dev.ID, u.ID)
			if gerr != nil {
				return httpx.Internal(gerr)
			}
			dev, p.DeviceIsNew = existing, false
		}
	}
	if !p.DeviceIsNew && p.TwoFactorToken != "" {
		h := crypto.HashToken(p.TwoFactorToken)
		if err := d.Store.SetTwoFactorRemember(ctx, dev.ID, u.ID, &h); err != nil {
			return httpx.Internal(err)
		}
	}
	at, err := d.Auth.IssueAccessToken(u, dev, p.Method, p.ClientID, d.EmailVerified(u), d.Config.AccessTokenLifetime)
	if err != nil {
		return httpx.Internal(err)
	}
	res := map[string]any{
		"access_token":         at.Token,
		"expires_in":           at.ExpiresIn,
		"token_type":           "Bearer",
		"Kdf":                  u.ClientKDFType,
		"KdfIterations":        u.ClientKDFIter,
		"KdfMemory":            u.ClientKDFMemory,
		"KdfParallelism":       u.ClientKDFParallelism,
		"ResetMasterPassword":  false,
		"ForcePasswordReset":   false,
		"MasterPasswordPolicy": accounts.MasterPasswordPolicy(ctx, d, u),
		"scope":                auth.ScopeFor(p.Method),
		"unofficialServer":     true,
	}
	if res["UserDecryptionOptions"], err = accounts.UserDecryption(ctx, d.Store, u); err != nil {
		return httpx.Internal(err)
	}
	if u.AKey != "" {
		res["Key"] = u.AKey
	}
	keys, err := accounts.AccountKeys(ctx, d, u)
	if err != nil {
		return httpx.Internal(err)
	}
	// An account without keys yet (first SSO login) gets neither field: with
	// a private key and no master password the clients take the account for
	// a trusted-device one and refuse to log in, instead of asking for a new
	// master password. As upstream.
	if u.PrivateKey != nil {
		res["PrivateKey"] = u.PrivateKey
		res["AccountKeys"] = keys
	}
	if p.TwoFactorToken != "" {
		res["TwoFactorToken"] = p.TwoFactorToken
	}
	if p.IssueRefresh {
		tok, hash := auth.NewRefreshToken()
		life := d.Config.RefreshTokenLifetime
		if model.IsMobileDevice(dev.Type) {
			life = d.Config.MobileRefreshTokenLifetime
		}
		if err := d.Store.SetRefreshToken(ctx, dev.ID, u.ID, hash, p.Method, u.SecurityStamp, now.Add(life), now); err != nil {
			return httpx.Internal(err)
		}
		res["refresh_token"] = tok
	} else {
		dev.UpdatedAt = now
		if err := d.Store.UpdateDevice(ctx, dev); err != nil {
			return httpx.Internal(err)
		}
	}
	// Like upstream, an existing mobile device re-registers with the push
	// relay on login (a new one has no token yet). Best effort and queued.
	if !p.DeviceIsNew && dev.PushToken != nil {
		d.PushDevices().RegisterDevice(ctx, dev)
	}
	d.Log.Info("user logged in", "user", u.ID, "method", p.Method, "ip", httpx.ClientIPString(ctx))
	return httpx.JSON(w, res)
}

// ---- refresh ----

func (h *handler) refresh(w http.ResponseWriter, r *http.Request, f httpx.Form) error {
	ctx := r.Context()
	d := h.d
	// Clients log out on 400 invalid_grant; every failure here is one.
	tok, ok := f.Lookup("refresh_token")
	if !ok {
		return invalidGrant("Invalid refresh token")
	}
	hash := crypto.HashToken(tok)
	dev, err := d.Store.GetDeviceByRefreshHash(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		// A superseded generation: a copy of the chain is in other hands.
		devID, userID, rerr := d.Store.RetiredRefreshOwner(ctx, hash)
		if rerr == nil {
			h.revokeChain(ctx, devID, userID, "retired generation")
			return invalidGrant("Invalid refresh token")
		}
		if !errors.Is(rerr, store.ErrNotFound) {
			return httpx.Internal(rerr)
		}
		ip, _ := httpx.ClientIP(ctx)
		// Unknown refresh tokens are cheap to try; rate limit guessing.
		if !d.Limits.Unauth.Allow(httpx.IPKey(ip)) {
			return tooMany()
		}
		return invalidGrant("Invalid refresh token")
	}
	if err != nil {
		return httpx.Internal(err)
	}
	now := d.Now()
	if dev.RefreshExpiresAt == nil || !now.Before(*dev.RefreshExpiresAt) {
		return invalidGrant("Refresh token expired")
	}
	// Absolute chain lifetime. Chains from before it was recorded count
	// from the device's creation.
	started := dev.CreatedAt
	if dev.RefreshChainStartedAt != nil {
		started = *dev.RefreshChainStartedAt
	}
	if !now.Before(started.Add(d.Config.RefreshChainLifetime)) {
		return invalidGrant("Refresh token expired")
	}
	u, err := d.Store.GetUser(ctx, dev.UserID)
	if err != nil {
		return invalidGrant("Invalid refresh token")
	}
	if !u.Enabled {
		return invalidGrant(msgDisabled)
	}
	// Deviation from upstream: the chain is bound to the stamp it was issued
	// under (see store.SetRefreshToken).
	if !crypto.ConstantTimeEqual(dev.RefreshStamp, u.SecurityStamp) {
		return invalidGrant("Invalid refresh token")
	}
	method := auth.MethodPassword
	if dev.RefreshScope != nil && *dev.RefreshScope != "" {
		method = *dev.RefreshScope
	}
	// The successor of a token is derived from it under a server secret, so
	// every refresh with one token yields the same successor: two client
	// processes refreshing concurrently end up with the same token instead
	// of forking the chain.
	newTok := crypto.DeriveToken(d.CodeKey, crypto.PurposeRefreshRotation, tok)
	newHash := crypto.HashToken(newTok)
	// The auth method decides whether the chain may continue: password and
	// passkey chains end when SSO becomes mandatory, SSO chains when SSO is
	// switched off or (WARDEND_SSO_AUTH_ONLY_NOT_SESSION=false) the
	// provider ends the session. Checked before rotating, as vaultwarden.
	checkMethod := func() error {
		switch method {
		case auth.MethodSSO:
			if !d.Config.SSO.Enabled {
				return invalidGrant("SSO is now disabled, log in again using your email and master password")
			}
			if err := d.Hooks.SSOSessions().Refresh(ctx, u, dev); err != nil {
				if errors.Is(err, app.ErrSSOUnavailable) {
					d.Log.Warn("sso refresh: identity provider unavailable", "user", u.ID, "err", err)
					return &httpx.Error{Status: http.StatusServiceUnavailable, Message: "Unable to refresh login credentials, try again later."}
				}
				d.Log.Info("sso refresh refused, session ended", "user", u.ID, "device", dev.ID, "err", err)
				return invalidGrant("Invalid refresh token")
			}
		case auth.MethodPassword, auth.MethodWebAuthn:
			if d.Config.SSOOnly() {
				return invalidGrant("SSO is now required, log in again")
			}
		}
		return nil
	}
	if !crypto.ConstantTimeEqual(dev.RefreshTokenHash, hash) {
		// The previous generation: accepted only within the grace window
		// after the rotation that superseded it, and only while its
		// successor is still current; then it gets that same successor
		// without another rotation. Later it is reuse.
		if dev.RefreshRotatedAt == nil || now.Sub(*dev.RefreshRotatedAt) > refreshGrace {
			h.revokeChain(ctx, dev.ID, dev.UserID, "previous generation after the grace window")
			return invalidGrant("Invalid refresh token")
		}
		if !crypto.ConstantTimeEqual(dev.RefreshTokenHash, newHash) {
			return invalidGrant("Invalid refresh token")
		}
		if err := checkMethod(); err != nil {
			return err
		}
	} else {
		if err := checkMethod(); err != nil {
			return err
		}
		life := d.Config.RefreshTokenLifetime
		if model.IsMobileDevice(dev.Type) {
			life = d.Config.MobileRefreshTokenLifetime
		}
		// Sliding expiry, bounded by the per-token lifetime.
		rotated, err := d.Store.RotateRefreshToken(ctx, dev.ID, u.ID, hash, newHash, now.Add(life), now)
		if err != nil {
			return httpx.Internal(err)
		}
		if !rotated {
			// A concurrent refresh with the same token rotated first; it
			// stored this same successor unless the chain moved on.
			cur, err := d.Store.GetDevice(ctx, dev.ID, u.ID)
			if err != nil || !crypto.ConstantTimeEqual(cur.RefreshTokenHash, newHash) {
				return invalidGrant("Invalid refresh token")
			}
		}
	}
	at, err := d.Auth.IssueAccessToken(u, dev, method, f.Get("client_id"), d.EmailVerified(u), d.Config.AccessTokenLifetime)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, map[string]any{
		"access_token":  at.Token,
		"expires_in":    at.ExpiresIn,
		"token_type":    "Bearer",
		"refresh_token": newTok,
		"scope":         auth.ScopeFor(method),
	})
}

// refreshGrace is how long after a rotation the previous refresh token is
// still accepted (two client processes refreshing at the same moment).
const refreshGrace = 60 * time.Second

// revokeChain ends a device's session after a superseded refresh token was
// presented: either the legitimate client or a thief holds a copy, and the
// server cannot tell which, so both must log in again. The access tokens
// already issued from the chain end too (see EndDeviceSession); the user's
// other devices are not affected.
func (h *handler) revokeChain(ctx context.Context, deviceID, userID, why string) {
	if err := EndDeviceSession(ctx, h.d, deviceID, userID); err != nil {
		h.d.Log.Error("ending device session", "user", userID, "device", deviceID, "err", err)
		return
	}
	h.d.Log.Warn("refresh token reuse detected, device session ended", "user", userID, "device", deviceID,
		"reason", why, "ip", httpx.ClientIPString(ctx))
}

// EndDeviceSession ends every token of one device of the user: its refresh
// token, its 2FA remember token and the access tokens issued to it, which
// are checked against the device row on every request. It removes the row,
// as DELETE /api/devices/{id} does, and the device's push registration; a
// client on it logs in again as a new device. A device that is already gone
// is not an error. Used when the tokens of a session may be in other hands
// (a reused refresh token, a reused SSO code).
func EndDeviceSession(ctx context.Context, d *app.Deps, deviceID, userID string) error {
	pushID, err := d.Store.RemoveDevice(ctx, deviceID, userID)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if pushID != "" {
		d.PushDevices().UnregisterDevice(ctx, pushID)
	}
	return nil
}

// ---- client credentials (API keys) ----

func (h *handler) clientCredentials(w http.ResponseWriter, r *http.Request, f httpx.Form) error {
	ctx := r.Context()
	d := h.d
	if err := requireFields(f, "client_id", "client_secret", "scope"); err != nil {
		return err
	}
	ip, _ := httpx.ClientIP(ctx)
	if !d.Limits.Login.Allow(httpx.IPKey(ip)) {
		return tooMany()
	}
	switch f.Get("scope") {
	case auth.ScopeAPI:
		return h.userAPIKeyLogin(w, r, f)
	case auth.ScopeOrgAPI:
		return h.orgAPIKeyLogin(w, r, f)
	}
	return invalidRequest("Scope not supported")
}

func (h *handler) userAPIKeyLogin(w http.ResponseWriter, r *http.Request, f httpx.Form) error {
	ctx := r.Context()
	d := h.d
	if d.Config.SSOOnly() {
		return invalidGrant(msgSSORequired) // see token
	}
	if err := requireFields(f, "device_identifier", "device_name", "device_type"); err != nil {
		return err
	}
	userID, ok := strings.CutPrefix(f.Get("client_id"), "user.")
	if !ok || !crypto.IsUUID(userID) {
		return httpx.IdentityError(http.StatusBadRequest, "invalid_client", msgBadClient)
	}
	acctKey := "acct:" + userID
	ip, _ := httpx.ClientIP(ctx)
	u, err := d.Store.GetUser(ctx, userID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return httpx.Internal(err)
	}
	var account *model.User
	if err == nil {
		account = u
	}
	known := LookupKnownDevice(ctx, d, account, f.Get("device_identifier")) != nil
	refund, allowed := d.Limits.LoginAttempt(acctKey, ip, known)
	if !allowed {
		return tooMany()
	}
	if err != nil {
		return httpx.IdentityError(http.StatusBadRequest, "invalid_client", msgBadClient)
	}
	// API keys are stored as SHA-256; compare hashes in constant time.
	if u.APIKey == nil || !crypto.TokenMatchesHash(f.Get("client_secret"), *u.APIKey) {
		d.Log.Info("api key login failed", "user", u.ID, "ip", httpx.ClientIPString(ctx))
		return httpx.IdentityError(http.StatusBadRequest, "invalid_client", msgBadClient)
	}
	refund()
	if !u.Enabled {
		return invalidGrant(msgDisabled)
	}
	if err := CheckClientVersion(u, r, f); err != nil {
		return err
	}
	dev, isNew, err := LookupDevice(ctx, d, u, f)
	if err != nil {
		return err
	}
	// Like upstream, API key logins skip 2FA (the key is a second secret
	// itself) and get no refresh token; the CLI logs in again instead.
	return CompleteLogin(w, r, d, LoginParams{
		User: u, Device: dev, DeviceIsNew: isNew, Method: auth.MethodUserAPIKey, ClientID: f.Get("client_id"),
	})
}

// OrgAPIKeyClaims are the claims of an organization API access token.
type OrgAPIKeyClaims struct {
	auth.Base
	ClientID  string   `json:"client_id"`
	ClientSub string   `json:"client_sub"` // organization id
	Scope     []string `json:"scope"`
}

func (h *handler) orgAPIKeyLogin(w http.ResponseWriter, r *http.Request, f httpx.Form) error {
	ctx := r.Context()
	d := h.d
	orgID, ok := strings.CutPrefix(f.Get("client_id"), "organization.")
	if !ok || !crypto.IsUUID(orgID) {
		return httpx.IdentityError(http.StatusBadRequest, "invalid_client", msgBadClient)
	}
	k, err := d.Store.GetOrgAPIKey(ctx, orgID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			return httpx.Internal(err)
		}
		return httpx.IdentityError(http.StatusBadRequest, "invalid_client", msgBadClient)
	}
	if !crypto.TokenMatchesHash(f.Get("client_secret"), k.APIKeyHash) {
		return httpx.IdentityError(http.StatusBadRequest, "invalid_client", msgBadClient)
	}
	c := &OrgAPIKeyClaims{ClientID: "organization." + orgID, ClientSub: orgID, Scope: []string{auth.ScopeOrgAPI}}
	c.Subject = k.ID
	const life = time.Hour
	tok, err := d.Auth.Sign(auth.KindOrgAPIKey, c, life)
	if err != nil {
		return httpx.Internal(err)
	}
	return httpx.JSON(w, map[string]any{
		"access_token": tok, "expires_in": int64(life.Seconds()), "token_type": "Bearer", "scope": auth.ScopeOrgAPI,
	})
}

// ---- client version ----

// CheckClientVersion: accounts with v2 cryptography need clients new enough
// to handle it (upstream: 2026.10.1, desktop 2026.10.2), identified by the
// Bitwarden-Client-Version header. Upstream requires the header for every
// login; here it is only required for v2 accounts so older third-party
// clients keep working with v1 accounts.
func CheckClientVersion(u *model.User, r *http.Request, f httpx.Form) error {
	if u.SecurityVersion == nil || *u.SecurityVersion != 2 || u.PrivateKey == nil || !strings.HasPrefix(*u.PrivateKey, "7.") {
		return nil
	}
	v := r.Header.Get("Bitwarden-Client-Version")
	if v == "" {
		return httpx.IdentityError(http.StatusBadRequest, "version_header_missing",
			"No client version header found, required to prevent encryption errors. Please confirm your client is supplying the header: \"Bitwarden-Client-Version\"")
	}
	typ, _ := strconv.Atoi(f.Get("device_type"))
	minVer := [3]int{2026, 10, 1}
	if model.IsDesktopDevice(typ) {
		minVer = [3]int{2026, 10, 2}
	}
	if !versionAtLeast(v, minVer) {
		return httpx.IdentityError(http.StatusBadRequest, "invalid_client_version", "Please update your app to continue using this server")
	}
	return nil
}

func versionAtLeast(v string, minVer [3]int) bool {
	v, _, _ = strings.Cut(v, "-")
	parts := strings.Split(v, ".")
	for i := 0; i < 3; i++ {
		n := 0
		if i < len(parts) {
			var err error
			if n, err = strconv.Atoi(parts[i]); err != nil {
				return false
			}
		}
		if n != minVer[i] {
			return n > minVer[i]
		}
	}
	return true
}
