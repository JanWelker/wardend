// Package twofactor implements two-step login: the provider management
// endpoints below /api/two-factor (authenticator app, email, WebAuthn
// security keys, recovery code), the protected-action OTP, passkey login
// (/api/webauthn, /identity/accounts/webauthn/assertion-options and the
// "webauthn" grant) and the 2FA step of password logins through
// Hooks.SetTwoFactor.
//
// Not implemented, by design:
//   - The U2F-to-WebAuthn migration and the U2F appid extension.
//
// Setup flows follow the current official API: a "get-*" call verifies the
// master password (or a protected-action OTP) and returns a short-lived
// userVerificationToken bound to the user, provider and current state; the
// change calls present that token instead of the password again.
package twofactor

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/JanWelker/wardend/internal/api/accounts"
	"github.com/JanWelker/wardend/internal/api/identity"
	"github.com/JanWelker/wardend/internal/app"
	"github.com/JanWelker/wardend/internal/auth"
	"github.com/JanWelker/wardend/internal/config"
	"github.com/JanWelker/wardend/internal/crypto"
	"github.com/JanWelker/wardend/internal/httpx"
	"github.com/JanWelker/wardend/internal/model"
	"github.com/JanWelker/wardend/internal/store"
)

// Provider types as used by clients, and the internal types stored in the
// same table.
const (
	TypeAuthenticator   = 0
	TypeEmail           = 1
	TypeDuo             = 2
	TypeYubiKey         = 3
	TypeU2F             = 4
	TypeRemember        = 5
	TypeOrganizationDuo = 6
	TypeWebAuthn        = 7
	TypeRecoveryCode    = 8

	typeEmailVerificationChallenge = 1002
	typeWebAuthnRegisterChallenge  = 1003
	typeWebAuthnLoginChallenge     = 1004
	typeProtectedActions           = 2000
)

// Event types (Bitwarden EventType numbers).
const (
	eventUserUpdated2fa     = 1002
	eventUserDisabled2fa    = 1003
	eventUserRecovered2fa   = 1004
	eventUserFailedLogIn2fa = 1006
)

const (
	msgVerifyFailed = "User verification failed."
	msgTokenInvalid = "Two-step token is invalid. Try again."
	// verifyTokenTTL bounds how long a userVerificationToken from a get-*
	// call can be used for the following setup calls.
	verifyTokenTTL = 10 * time.Minute
	// challengeTTL bounds server-side WebAuthn 2FA challenges.
	challengeTTL = 10 * time.Minute
)

// settings are the module's configuration.
type settings struct {
	emailEnabled    bool
	emailExpiry     time.Duration
	emailAttempts   int
	emailTokenSize  int
	incompleteAfter time.Duration // 0 disables incomplete-2FA mails
	totpSteps       int64         // accepted time steps before/after the current one

	// Persistent second-factor lockout (see lockout in login.go).
	lockoutThreshold int
	lockoutBase      time.Duration
	lockoutMax       time.Duration
}

func loadSettings(cfg *config.Config) (settings, error) {
	r := config.NewReader(cfg.Lookup)
	s := settings{
		// Email 2FA needs mail; operators can turn it off (or, for setups with
		// an external Mailer, on) explicitly.
		emailEnabled:   r.Bool("WARDEND_EMAIL_2FA_ENABLED", cfg.MailEnabled()),
		emailExpiry:    r.Duration("WARDEND_EMAIL_2FA_EXPIRATION", 10*time.Minute, time.Minute, 24*time.Hour),
		emailAttempts:  r.Int("WARDEND_EMAIL_2FA_ATTEMPTS", 3, 1, 10),
		emailTokenSize: r.Int("WARDEND_EMAIL_2FA_TOKEN_SIZE", 6, 6, 20),
		incompleteAfter: time.Duration(r.Int("WARDEND_INCOMPLETE_2FA_TIME_LIMIT_MINUTES", 3, 0, 24*60)) *
			time.Minute,
		totpSteps:        1,
		lockoutThreshold: r.Int("WARDEND_TWO_FACTOR_LOCKOUT_THRESHOLD", 5, 3, 1000),
		lockoutBase:      r.Duration("WARDEND_TWO_FACTOR_LOCKOUT_BASE", 15*time.Minute, time.Minute, 30*24*time.Hour),
		lockoutMax:       r.Duration("WARDEND_TWO_FACTOR_LOCKOUT_MAX", 24*time.Hour, time.Minute, 365*24*time.Hour),
	}
	if r.Bool("WARDEND_AUTHENTICATOR_DISABLE_TIME_DRIFT", false) {
		s.totpSteps = 0
	}
	if s.lockoutMax < s.lockoutBase {
		r.Fail("WARDEND_TWO_FACTOR_LOCKOUT_MAX", "must be at least WARDEND_TWO_FACTOR_LOCKOUT_BASE (%s), got %s", s.lockoutBase, s.lockoutMax)
	}
	return s, r.Err()
}

type handler struct {
	d     *app.Deps
	yubi  *yubico // nil when YubiKey OTP is not configured
	s     settings
	wa2fa *webauthn.WebAuthn // nil when the domain cannot be a WebAuthn RP
	waPK  *webauthn.WebAuthn // passkey login (also accepts browser extension origins)
	duo   *duoService
	// pw throttles the master password checks of the recovery form and
	// of the e-mail code request, like the password grant.
	pw *identity.PasswordThrottle

	lastIssued atomic.Int64 // see issuedAt
}

func newHandler(d *app.Deps) (*handler, error) {
	s, err := loadSettings(d.Config)
	if err != nil {
		return nil, err
	}
	h := &handler{d: d, s: s}
	if h.pw, err = identity.NewPasswordThrottle(d); err != nil {
		return nil, err
	}
	if h.yubi, err = newYubico(d.Config); err != nil {
		return nil, err
	}
	if h.wa2fa, h.waPK, err = newWebAuthn(d.Config); err != nil {
		// Like upstream: a domain WebAuthn cannot use (an IP address) only
		// disables WebAuthn, the server still starts.
		d.Log.Warn("webauthn disabled: domain is not a valid relying party", "err", err)
		h.wa2fa, h.waPK = nil, nil
	}
	if h.duo, err = newDuo(d.Config); err != nil {
		return nil, err
	}
	return h, nil
}

// Register adds the twofactor routes and installs its hooks.
func Register(r *httpx.Router, d *app.Deps) error {
	h, err := newHandler(d)
	if err != nil {
		return err
	}
	if err := startUpSecrets(context.Background(), d); err != nil {
		return fmt.Errorf("encrypt two-step login secrets: %w", err)
	}
	a := r.With(d.RequireAuth())
	tf := r.With(httpx.RateLimitIP(d.Limits.TwoFactor))
	unauth := r.With(httpx.RateLimitIP(d.Limits.Unauth))

	a.Handle("GET /api/two-factor", h.listProviders)
	a.Handle("POST /api/two-factor/get-recover", h.getRecover)
	// Both forms run PBKDF2 on a submitted master password hash without an
	// access token: the server-wide cap of unauthenticated hashing applies.
	tf.Handle("POST /api/two-factor/recover", h.recover, d.Limits.UnauthHashing())
	a.Handle("POST /api/two-factor/disable", h.disable)
	a.Handle("PUT /api/two-factor/disable", h.disable)
	a.Handle("GET /api/two-factor/get-device-verification-settings", h.deviceVerificationSettings)
	a.Handle("PUT /api/two-factor/device-verification-settings", h.deviceVerificationSettings)

	a.Handle("POST /api/two-factor/get-authenticator", h.getAuthenticator)
	a.Handle("POST /api/two-factor/authenticator", h.activateAuthenticator)
	a.Handle("PUT /api/two-factor/authenticator", h.activateAuthenticator)
	a.Handle("DELETE /api/two-factor/authenticator", h.disableAuthenticator)

	a.Handle("POST /api/two-factor/get-yubikey", h.getYubiKey)
	a.Handle("POST /api/two-factor/yubikey", h.activateYubiKey)
	a.Handle("PUT /api/two-factor/yubikey", h.activateYubiKey)
	a.Handle("DELETE /api/two-factor/yubikey", h.deleteYubiKey)

	a.Handle("POST /api/two-factor/get-email", h.getEmail)
	a.Handle("POST /api/two-factor/send-email", h.sendEmailSetup)
	a.Handle("PUT /api/two-factor/email", h.activateEmail)
	a.Handle("POST /api/two-factor/email", h.activateEmail)
	a.Handle("DELETE /api/two-factor/email", h.disableEmail)
	tf.Handle("POST /api/two-factor/send-email-login", h.sendEmailLogin, d.Limits.UnauthHashing())

	a.Handle("POST /api/two-factor/get-duo", h.getDuo)
	a.Handle("POST /api/two-factor/duo", h.activateDuo)
	a.Handle("PUT /api/two-factor/duo", h.activateDuo)
	a.Handle("DELETE /api/two-factor/duo", h.deleteDuo)

	a.Handle("POST /api/two-factor/get-webauthn", h.getWebAuthn)
	a.Handle("POST /api/two-factor/get-webauthn-challenge", h.webAuthnChallenge)
	a.Handle("POST /api/two-factor/webauthn", h.activateWebAuthn)
	a.Handle("PUT /api/two-factor/webauthn", h.activateWebAuthn)
	a.Handle("DELETE /api/two-factor/webauthn", h.deleteWebAuthn)
	a.Handle("DELETE /api/two-factor/webauthn/all", h.deleteWebAuthnAll)

	a.Handle("POST /api/accounts/request-otp", h.requestOTP)
	a.Handle("POST /api/accounts/verify-otp", h.verifyOTP)

	a.Handle("GET /api/webauthn", h.listPasskeys)
	a.Handle("POST /api/webauthn/attestation-options", h.passkeyAttestationOptions)
	a.Handle("POST /api/webauthn/assertion-options", h.passkeyAssertionOptions)
	a.Handle("POST /api/webauthn", h.createPasskey)
	a.Handle("PUT /api/webauthn", h.updatePasskey)
	a.Handle("POST /api/webauthn/{id}/delete", h.deletePasskey)
	unauth.Handle("GET /identity/accounts/webauthn/assertion-options", h.loginAssertionOptions)

	d.Hooks.SetTwoFactor(&provider{h: h})
	d.Hooks.SetProtectedAction(protectedAction{h: h})
	d.Hooks.RegisterGrant("webauthn", h.webAuthnGrant)
	d.Jobs.Every("twofactor-incomplete-logins", time.Minute, h.notifyIncomplete)
	d.Jobs.Every("twofactor-duo-contexts", 5*time.Minute, h.purgeDuoContexts)
	return nil
}

func (h *handler) decode(w http.ResponseWriter, r *http.Request, v any) error {
	return httpx.DecodeJSON(w, r, h.d.Config.MaxJSONBody, v)
}

// usable reports whether a provider type can currently be used on this server.
func (h *handler) usable(t int) bool {
	switch t {
	case TypeAuthenticator, TypeRecoveryCode:
		return true
	case TypeYubiKey:
		return h.yubi != nil
	case TypeEmail:
		return h.s.emailEnabled
	case TypeWebAuthn:
		return h.wa2fa != nil
	case TypeRemember:
		return !h.d.Config.Disable2FARemember
	}
	// U2F, unknown types and providers this server lacks the config for.
	return false
}

func (h *handler) logEvent(ctx context.Context, typ int, u *model.User, deviceType int) {
	ip, _ := httpx.ClientIP(ctx)
	h.d.Hooks.Events().Log(ctx, app.Event{Type: typ, ActingUserID: u.ID, UserID: u.ID, DeviceType: deviceType, IP: ip})
}

func deviceType(ctx context.Context) int {
	if id := auth.FromContext(ctx); id != nil && id.Device != nil {
		return id.Device.Type
	}
	return model.DeviceUnknownBrowser
}

// ---- secret verification (PasswordOrOtpData / SecretVerificationRequestModel) ----

type secretData struct {
	MasterPasswordHash string `json:"masterPasswordHash"`
	OTP                string `json:"otp"`
}

// verifySecret checks the master password hash or, for accounts without
// one, a protected-action OTP. Every attempt is charged to the per-user
// limit before it is checked (a parallel burst cannot slip past a
// check-then-charge), so a stolen access token cannot be used to guess the
// master password or the OTP.
func (h *handler) verifySecret(ctx context.Context, u *model.User, sd secretData) error {
	if !h.d.Limits.TwoFactor.Allow("secret:" + u.ID) {
		return httpx.TooManyRequests()
	}
	ok := false
	switch {
	case sd.MasterPasswordHash != "":
		err := accounts.CheckPasswordLimited(ctx, h.d, u, sd.MasterPasswordHash)
		var he *httpx.Error
		if errors.As(err, &he) && he.Status == http.StatusTooManyRequests {
			return err
		}
		ok = err == nil
	case sd.OTP != "":
		// Only accounts without a master password may use the OTP instead.
		ok = !u.HasMasterPassword() && h.checkProtectedOTP(ctx, u, sd.OTP, true) == nil
	}
	if !ok {
		return httpx.BadRequest(msgVerifyFailed)
	}
	h.d.Limits.TwoFactor.Refund("secret:" + u.ID) // only failures count against the budget
	return nil
}

// ---- user verification tokens ----

type verifyClaims struct {
	auth.Base
	Provider int    `json:"provider"`
	Enabled  bool   `json:"enabled"`
	Binding  string `json:"binding"`
	Stamp    string `json:"sstamp"`
}

func (h *handler) verifyToken(u *model.User, provider int, enabled bool, binding string) (string, error) {
	c := &verifyClaims{Provider: provider, Enabled: enabled, Binding: binding, Stamp: u.SecurityStamp}
	c.Subject = u.ID
	return h.d.Auth.Sign(auth.KindTwoFactorVerify, c, verifyTokenTTL)
}

// checkVerifyToken verifies a userVerificationToken for u and provider and
// returns its claims. The token is bound to the security stamp, so a
// password change voids pending setup flows.
func (h *handler) checkVerifyToken(u *model.User, tok string, provider int) (*verifyClaims, error) {
	c := &verifyClaims{}
	if err := h.d.Auth.Verify(auth.KindTwoFactorVerify, tok, c); err != nil ||
		!crypto.ConstantTimeEqual(c.Subject, u.ID) || !crypto.ConstantTimeEqual(c.Stamp, u.SecurityStamp) ||
		c.Provider != provider {
		return nil, httpx.BadRequest(msgVerifyFailed)
	}
	return c, nil
}

// ---- provider list, recovery, disable ----

func (h *handler) listProviders(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	tfs, err := h.d.Store.ListTwoFactors(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	data := []any{}
	for _, t := range tfs {
		if !h.usableRow(t) {
			continue
		}
		p := map[string]any{"enabled": t.Enabled, "type": t.Type, "object": "twoFactorProvider"}
		if t.Type == TypeWebAuthn {
			p["webAuthnKeysNeedReview"] = false
		}
		data = append(data, p)
	}
	return httpx.JSON(w, map[string]any{"data": data, "object": "list", "continuationToken": nil})
}

// newRecoveryCode returns a fresh recovery code (32 base32 characters, 160
// bits) and the hash to store.
func newRecoveryCode() (code, hash string) {
	code = base32.StdEncoding.EncodeToString(crypto.RandomBytes(20))
	return code, crypto.HashToken(normalizeRecoveryCode(code))
}

// normalizeRecoveryCode ignores case, spaces and dashes like upstream.
func normalizeRecoveryCode(s string) string {
	s = strings.ToLower(s)
	return strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' || r == '\t' {
			return -1
		}
		return r
	}, s)
}

// Deviation from upstream: the recovery code is stored hashed, so it cannot
// be shown again. Every get-recover call issues a new code and invalidates
// the previous one; the clients show the code returned here.
func (h *handler) getRecover(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var sd secretData
	if err := h.decode(w, r, &sd); err != nil {
		return err
	}
	if err := h.verifySecret(ctx, u, sd); err != nil {
		return err
	}
	code, hash := newRecoveryCode()
	if err := h.d.Store.SetTOTPRecover(ctx, u.ID, &hash); err != nil {
		return httpx.Internal(err)
	}
	h.d.NotifySecurityChange(ctx, u.Email, app.SecurityRecoveryCode)
	return httpx.JSON(w, map[string]any{"code": code, "object": "twoFactorRecover"})
}

// recover is the legacy unauthenticated "recover account" form: email,
// master password hash and recovery code turn off every provider. Current
// clients send the recovery code as provider 8 at login instead; both paths
// end in recoverUser.
func (h *handler) recover(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	var req struct {
		Email              string `json:"email"`
		MasterPasswordHash string `json:"masterPasswordHash"`
		RecoveryCode       string `json:"recoveryCode"`
	}
	if err := httpx.DecodeJSON(w, r, httpx.MaxUnauthBody, &req); err != nil {
		return err
	}
	const msg = "Username, password or recovery code is incorrect. Try again."
	email := store.NormalizeEmail(req.Email)
	acct := "acct:" + email
	ip, _ := httpx.ClientIP(ctx)
	// Same failure accounting as the password login: per (account, IP) plus
	// the account-wide backstop (no device exemption: this form names none).
	// The attempt is charged before anything is compared and given back
	// when both secrets were right.
	refund, allowed := h.d.Limits.LoginAttempt(acct, ip, false)
	if !allowed {
		return httpx.TooManyRequests()
	}
	// The persistent per-address count of the password grant
	// (identity.PasswordThrottle): this form checks the master password too.
	attempt, err := h.pw.Begin(ctx, email, nil, httpx.TooManyRequests())
	if err != nil {
		refund()
		return err
	}
	fail := func() error { return httpx.BadRequest(msg) }
	u, err := h.d.Store.GetUserByEmail(ctx, email)
	if errors.Is(err, store.ErrNotFound) || (err == nil && !u.HasMasterPassword()) {
		crypto.DummyVerify(req.MasterPasswordHash, h.d.Config.PasswordIterations)
		attempt.Failed(ctx, nil)
		return fail()
	}
	if err != nil {
		return httpx.Internal(err)
	}
	// Both checks always run, so timing does not tell which one failed. A
	// wrong recovery code counts as a failure too: resetting the count on
	// the password alone would tell which of the two was right.
	pwOK := accounts.CheckPassword(u, req.MasterPasswordHash)
	codeOK := u.TOTPRecover != nil && crypto.TokenMatchesHash(normalizeRecoveryCode(req.RecoveryCode), *u.TOTPRecover)
	if !pwOK || !codeOK {
		attempt.Failed(ctx, u)
		return fail()
	}
	if err := attempt.Succeeded(ctx); err != nil {
		return err
	}
	if err := h.recoverUser(ctx, u, model.DeviceUnknownBrowser); err != nil {
		return err
	}
	refund()
	return httpx.JSON(w, map[string]any{})
}

// recoverUser removes every second factor after a valid recovery code. The
// code is single use: it is cleared in the same transaction, guarded by its
// hash so two concurrent uses cannot both succeed.
func (h *handler) recoverUser(ctx context.Context, u *model.User, devType int) error {
	if u.TOTPRecover == nil {
		return httpx.BadRequest(msgTokenInvalid)
	}
	used := *u.TOTPRecover
	err := h.d.Store.Tx(ctx, func(tx *store.Store) error {
		cur, err := tx.GetUser(ctx, u.ID)
		if err != nil {
			return err
		}
		if cur.TOTPRecover == nil || !crypto.ConstantTimeEqual(*cur.TOTPRecover, used) {
			return errRecoveryUsed
		}
		if err := tx.SetTOTPRecover(ctx, u.ID, nil); err != nil {
			return err
		}
		if err := tx.DeleteTwoFactors(ctx, u.ID); err != nil {
			return err
		}
		return tx.ClearTwoFactorRemember(ctx, u.ID)
	})
	if errors.Is(err, errRecoveryUsed) {
		return httpx.BadRequest(msgTokenInvalid)
	}
	if err != nil {
		return httpx.Internal(err)
	}
	u.TOTPRecover = nil
	ip, _ := httpx.ClientIP(ctx)
	if err := h.enforcePolicy(ctx, u, true, devType, ip); err != nil {
		return err
	}
	h.logEvent(ctx, eventUserRecovered2fa, u, devType)
	if err := h.d.Mailer.SendRecoverTwoFactor(ctx, u.Email, ip.String(), h.d.Now()); err != nil {
		h.d.Log.Error("sending 2FA recovered mail", "err", err)
	}
	return nil
}

var errRecoveryUsed = errors.New("recovery code already used")

// disable is the legacy generic disable endpoint (type + secret).
func (h *handler) disable(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	u := auth.User(ctx)
	var req struct {
		secretData
		Type httpx.IntOrString `json:"type"`
	}
	if err := h.decode(w, r, &req); err != nil {
		return err
	}
	if err := h.verifySecret(ctx, u, req.secretData); err != nil {
		return err
	}
	t := int(req.Type)
	if t < 0 || t >= store.TwoFactorImplTypes {
		return httpx.BadRequest("Invalid two factor provider.")
	}
	deleted, err := h.d.Store.DeleteTwoFactor(ctx, u.ID, t)
	if err != nil {
		return httpx.Internal(err)
	}
	if deleted {
		h.logEvent(ctx, eventUserDisabled2fa, u, deviceType(ctx))
	}
	if err := h.afterRemoval(ctx, u, deleted); err != nil {
		return err
	}
	return httpx.JSON(w, map[string]any{"enabled": false, "type": t, "object": "twoFactorProvider"})
}

// afterRemoval runs after a provider or key was removed: no remembered
// device may keep skipping the providers that are left, and once the last
// provider is gone the organizations' 2FA policy applies. removed is whether
// a provider was actually deleted; only then the account is mailed.
func (h *handler) afterRemoval(ctx context.Context, u *model.User, removed bool) error {
	if err := h.d.Store.ClearTwoFactorRemember(ctx, u.ID); err != nil {
		return httpx.Internal(err)
	}
	n, err := h.d.Store.CountTwoFactors(ctx, u.ID)
	if err != nil {
		return httpx.Internal(err)
	}
	if removed {
		ev := app.SecurityTwoFactorRemoved
		if n == 0 {
			ev = app.SecurityTwoFactorDisabled
		}
		h.d.NotifySecurityChange(ctx, u.Email, ev)
	}
	if n == 0 {
		ip, _ := httpx.ClientIP(ctx)
		return h.enforcePolicy(ctx, u, true, deviceType(ctx), ip)
	}
	return nil
}

// notifyAdded mails the account that a two-step login method was set up:
// "turned on" when it is the only one, "added" otherwise. Called after the
// method is stored.
func (h *handler) notifyAdded(ctx context.Context, u *model.User) {
	ev := app.SecurityTwoFactorAdded
	if n, err := h.d.Store.CountTwoFactors(ctx, u.ID); err == nil && n <= 1 {
		ev = app.SecurityTwoFactorEnabled
	}
	h.d.NotifySecurityChange(ctx, u.Email, ev)
}

// Upstream's placeholder: new-device verification is not supported.
func (h *handler) deviceVerificationSettings(w http.ResponseWriter, _ *http.Request) error {
	return httpx.JSON(w, map[string]any{
		"isDeviceVerificationSectionEnabled": false,
		"unknownDeviceVerificationEnabled":   false,
		"object":                             "deviceVerificationSettings",
	})
}

// ---- organization 2FA policy ----

func (h *handler) enforcePolicy(ctx context.Context, u *model.User, acceptedToo bool, devType int, ip netip.Addr) error {
	if err := h.d.Hooks.Policies().EnforceTwoFactorPolicy(ctx, u.ID, u.ID, acceptedToo, devType, ip); err != nil {
		return httpx.Internal(err)
	}
	return nil
}

func itoa(i int) string { return strconv.Itoa(i) }
